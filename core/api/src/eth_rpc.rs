// citrate/core/api/src/eth_rpc.rs

use crate::eth_tx_decoder;
use crate::filter::{FilterRegistry, FilterType};
use crate::finalized_tag::{
    is_finality_tag, range_block_hashes, FinalizedAnchor, FinalizedTagSource, RangeReadError,
};
use crate::methods::{mempool::PendingQuery, ChainApi, MempoolApi, StateApi};
use crate::types::request::BlockId;
// PIL-49: route block_on through a shared multi-threaded Tokio runtime so
// futures awaiting tokio::sync::* / tokio::time::* / reqwest can wake.
// `futures::executor::block_on` lacks a Tokio reactor, so any such future
// deadlocks — under chatbot load this stranded the RPC accept queue and
// rpc.citrate.ai went silent while the node was still producing blocks.
use crate::rpc_runtime::block_on;
use citrate_consensus::types::{Hash, Transaction};
use citrate_economics::{
    EstimationParams, InstitutionalOperatorProfile, InstitutionalRewardConfig,
    InstitutionalRewardEstimator, InstitutionalSlashingConfig,
};
use citrate_execution::executor::Executor;
use citrate_execution::types::Address;
use citrate_sequencer::mempool::{Mempool, TxClass};
use citrate_storage::StorageManager;
use hex;
use jsonrpc_core::{IoHandler, Params, Value};
use primitive_types::U256;
use serde_json::json;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

/// CHAIN-B-D002: hard ceiling on the gas limit an unauthenticated `eth_call` /
/// `eth_estimateGas` may drive EVM execution with. `simulate_transaction` funds
/// the sender with `u128::MAX`, so gas is never actually paid out and the ONLY
/// bound on EVM work would otherwise be the caller's own number — four
/// concurrent `gas = 0xffffffffffffffff` calls against an unbounded-loop
/// contract wedged the public endpoint (documented past outage, PIL-49). geth's
/// default `rpc.gascap` is 50M; match it.
pub const RPC_GAS_CAP: u64 = 50_000_000;

/// CHAIN-B-D002: wall-clock deadline for a single simulated call. Defense in
/// depth behind the gas cap: bounds any call that stalls on an await point
/// inside the executor rather than on gas.
pub const RPC_CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The all-zero logs bloom (256 bytes) returned for receipts/blocks that carry
/// no bloom. Extracted to a named constant so the 512-char literal appears once;
/// it also sidesteps a rustfmt internal bug that leaves trailing whitespace when
/// formatting a `json!` macro containing a literal this long.
const EMPTY_LOGS_BLOOM: &str = "0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

/// PBA-L1a-002: the most blocks one `eth_feeHistory` call may span (geth: 1024).
pub const FEE_HISTORY_MAX_BLOCKS: u64 = 1024;

/// PBA-L1a-002: the most `rewardPercentiles` one `eth_feeHistory` call may ask
/// for (geth caps at 100). Each percentile costs one string per block in the
/// response, so this bounds the response at `1024 * 100` entries.
pub const FEE_HISTORY_MAX_PERCENTILES: usize = 100;

/// PBA-L1a-002: method-budget cost of an `eth_feeHistory` call: a base of 10
/// (like `eth_getLogs`) plus one unit per 1024 response entries, so the
/// largest legal call costs 111 of the 1000-unit per-second budget.
pub fn fee_history_cost(block_count: u64, percentiles: usize) -> u32 {
    let entries = block_count.saturating_mul((percentiles as u64).saturating_add(1));
    let extra = entries.div_ceil(1024);
    10u32.saturating_add(u32::try_from(extra).unwrap_or(u32::MAX))
}

/// PBA-L1a-002: parse and validate `eth_feeHistory`'s `rewardPercentiles`.
///
/// Absent/`null` means "no rewards". Otherwise it must be an array of at most
/// [`FEE_HISTORY_MAX_PERCENTILES`] finite numbers in `0..=100`, monotonically
/// non-decreasing (the geth contract). Anything else is `-32602 invalid params`
/// instead of being silently filtered, so an oversized list can never reach the
/// per-block reward loop.
pub fn parse_reward_percentiles(v: Option<&Value>) -> Result<Vec<f64>, jsonrpc_core::Error> {
    let arr = match v {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(arr)) => arr,
        Some(_) => {
            return Err(jsonrpc_core::Error::invalid_params(
                "rewardPercentiles must be an array of numbers",
            ))
        }
    };
    if arr.len() > FEE_HISTORY_MAX_PERCENTILES {
        return Err(jsonrpc_core::Error::invalid_params(format!(
            "rewardPercentiles has {} entries; at most {} are allowed",
            arr.len(),
            FEE_HISTORY_MAX_PERCENTILES
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut prev = 0.0f64;
    for p in arr {
        let pct = p.as_f64().ok_or_else(|| {
            jsonrpc_core::Error::invalid_params("rewardPercentiles entries must be numbers")
        })?;
        if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
            return Err(jsonrpc_core::Error::invalid_params(format!(
                "rewardPercentiles entry {} is outside 0..=100",
                pct
            )));
        }
        if pct < prev {
            return Err(jsonrpc_core::Error::invalid_params(
                "rewardPercentiles must be monotonically non-decreasing",
            ));
        }
        prev = pct;
        out.push(pct);
    }
    Ok(out)
}

/// CHAIN-B-D002: reject a caller-supplied gas limit above the RPC gas cap.
/// Extracted as a seam so the bound is unit-testable without standing up a
/// full RPC server + executor.
pub(crate) fn enforce_rpc_gas_cap(gas_limit: u64) -> Result<(), jsonrpc_core::Error> {
    if gas_limit > RPC_GAS_CAP {
        return Err(jsonrpc_core::Error::invalid_params(format!(
            "gas limit {} exceeds the node RPC gas cap of {}",
            gas_limit, RPC_GAS_CAP
        )));
    }
    Ok(())
}

/// Build EIP-typed fields for a transaction JSON response.
/// Appends `type`, `chainId`, and optionally `accessList`, `maxFeePerGas`,
/// `maxPriorityFeePerGas` to the given serde_json::Map.
#[allow(clippy::type_complexity)]
fn append_eip_fields(
    map: &mut serde_json::Map<String, Value>,
    eth_tx_type: u8,
    chain_id: Option<u64>,
    max_fee_per_gas: Option<u64>,
    max_priority_fee_per_gas: Option<u64>,
    access_list: &Option<Vec<(Vec<u8>, Vec<Vec<u8>>)>>,
) {
    map.insert("type".into(), json!(format!("0x{:x}", eth_tx_type)));
    if let Some(cid) = chain_id {
        map.insert("chainId".into(), json!(format!("0x{:x}", cid)));
    }
    if eth_tx_type >= 1 {
        // Serialize access list as array of {address, storageKeys}
        let al_json: Vec<Value> = access_list
            .as_ref()
            .map(|al| {
                al.iter()
                    .map(|(addr, keys)| {
                        json!({
                            "address": format!("0x{}", hex::encode(addr)),
                            "storageKeys": keys.iter().map(|k| format!("0x{}", hex::encode(k))).collect::<Vec<_>>()
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        map.insert("accessList".into(), json!(al_json));
    }
    if eth_tx_type == 2 {
        if let Some(mf) = max_fee_per_gas {
            map.insert("maxFeePerGas".into(), json!(format!("0x{:x}", mf)));
        }
        if let Some(mp) = max_priority_fee_per_gas {
            map.insert("maxPriorityFeePerGas".into(), json!(format!("0x{:x}", mp)));
        }
    }
}

/// Convert a 32-byte pubkey hex (64 chars) to a 20-byte EVM address (40 chars).
/// If the last 12 bytes are zeros (EVM-style embedded address), returns first 20 bytes.
/// Otherwise returns first 20 bytes as well (truncated pubkey-derived address).
/// The block context a read-only simulation (`eth_call`, `eth_estimateGas`) must
/// execute against: the canonical chain tip's height and timestamp.
///
/// CBF-S1 WP-2 — before this, both handlers built their simulation block with a
/// bare `BlockBuilder::new()`, so every `eth_call` on the network executed with
/// `block.number == 0` and `block.timestamp == 0`. Any contract view reading
/// either opcode returned nonsense at every block tag. Live proof on 40204:
/// `ValidatorRegistry.currentEpoch()` (`block.number / 1000`) returned 0 at
/// `latest`, `138000`, `100000`, `50000` and `2000`, while the pure
/// `epochOf(138235)` correctly returned 138 — so the app could not compute a
/// validator's activation epoch or any countdown at all.
///
/// It survived so long because it is read-path only: `ExecutionContext::new`
/// uses the real `block.header.height` on the write path, so a wrong simulation
/// height never diverged state.
///
/// Falls back to `(0, 0)` — the old behavior — only if the tip is unreadable,
/// which is also the state of a node that has not yet applied a block.
fn simulation_block_context(storage: &Arc<StorageManager>) -> (u64, u64) {
    let height = match storage.blocks.get_latest_height() {
        Ok(h) => h,
        Err(_) => return (0, 0),
    };
    // Latest height, simulation timestamp only.
    let timestamp = storage
        .blocks
        .get_canonical_block_by_height(height)
        .ok()
        .flatten()
        .and_then(|hash| storage.blocks.get_block(&hash).ok().flatten())
        .map(|b| b.header.timestamp)
        .unwrap_or(0);
    (height, timestamp)
}

fn pubkey_hex_to_evm_address(hex_str: &str) -> String {
    // The first 20 bytes (40 hex chars) are the EVM address, whether or not the
    // rest is zero padding. Non-ASCII input has no 40-char prefix and falls through.
    if let Some(prefix) = hex_str.get(..40) {
        format!("0x{}", prefix)
    } else {
        format!("0x{}", hex_str)
    }
}

/// Same as pubkey_hex_to_evm_address but returns None when input is None (for `to` field).
fn pubkey_hex_opt_to_evm_address(hex_opt: Option<&String>) -> Option<String> {
    hex_opt.map(|s| pubkey_hex_to_evm_address(s))
}

/// `extraData` for a block. Block 0 of the r1006 and r1007 geneses carries that genesis's
/// note (the same text block 0's state holds at its `GENESIS_NOTE_ADDRESS`); every other
/// block is `0x`.
fn block_extra_data(height: u64, hash: &[u8; 32]) -> String {
    if height != 0 {
        return "0x".to_string();
    }
    let note = if *hash == citrate_consensus::hardening::R1006_GENESIS {
        citrate_economics::r1006::GENESIS_NOTE
    } else if *hash == citrate_consensus::hardening::R1007_GENESIS {
        citrate_economics::r1007::GENESIS_NOTE
    } else {
        return "0x".to_string();
    };
    format!("0x{}", hex::encode(note.as_bytes()))
}

fn eth_block_json(
    block: &crate::types::response::BlockResponse,
    transactions: Vec<Value>,
) -> Value {
    // PIL-50: GHOSTDAG topology fields. The consensus header already
    // carries blue_score / blue_work / selected_parent_hash /
    // merge_parent_hashes, but the public RPC was stripping them down to
    // pure Ethereum-shape fields, which blocked the explorer + indexer
    // from rendering the DAG. Add them as additional camelCase fields
    // (Ethereum-spec callers ignore unknown fields, so this is
    // backwards-compatible). `selectedParentHash` is the same value as
    // `parentHash` — duplicated under both names so DAG-aware callers
    // don't have to special-case the Citrate spelling.
    let merge_parents_json: Vec<Value> = block
        .merge_parent_hashes
        .iter()
        .map(|h| Value::String(format!("0x{}", hex::encode(h.as_bytes()))))
        .collect();
    json!({
        "number": format!("0x{:x}", block.height),
        "hash": format!("0x{}", hex::encode(block.hash.as_bytes())),
        "parentHash": format!("0x{}", hex::encode(block.parent_hash.as_bytes())),
        "timestamp": format!("0x{:x}", block.timestamp),
        "gasLimit": format!("0x{:x}", block.gas_limit),
        "gasUsed": format!("0x{:x}", block.gas_used),
        "difficulty": "0x0",
        "totalDifficulty": "0x0",
        "transactions": transactions,
        // CBF-S1 WP-3 — `miner` is the block's COINBASE (the registered staker
        // EOA that receives the reward), not the proposer key.
        //
        // It previously ran the 32-byte ed25519 `proposer_pubkey` through
        // `pubkey_hex_to_evm_address`, which simply TRUNCATES to the first 20
        // bytes when the value isn't an embedded EVM address. On 40204 that
        // published `0x25b78e08309e0d4e0a4472512786ca7e1dac6e6a` — the first 20
        // bytes of pubkey `0x25b78e08…8ad9` — as the miner of every block. That
        // is not an address: nobody controls it, it holds no balance, and it is
        // not the account that earned the block. Explorers attributed every
        // block to a phantom account, and the app could not count "blocks I
        // proposed" by wallet address.
        "miner": format!("0x{}", block.coinbase),
        // The consensus identity that signed the block, exposed separately
        // because it is a key, not an account. This is the value that registers
        // in the ValidatorRegistry and the one `validatorInfo(pubkey)` is keyed by.
        "proposerPubkey": format!("0x{}", block.proposer_pubkey),
        "mixHash": format!("0x{}", hex::encode(block.vrf_output.as_bytes())),
        "nonce": "0x0000000000000000",
        "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
        "logsBloom": EMPTY_LOGS_BLOOM,
        // r1007 S3-3b: an accepting block's transaction list is what it
        // executed, so its root is `accepted_root` (spec 06 §5.2).
        "transactionsRoot": format!(
            "0x{}",
            hex::encode(
                if block.accepted_root != Hash::default() {
                    block.accepted_root
                } else {
                    block.tx_root
                }
                .as_bytes()
            )
        ),
        "includedTransactions": block
            .included_transactions
            .iter()
            .map(|h| format!("0x{}", hex::encode(h.as_bytes())))
            .collect::<Vec<_>>(),
        "stateRoot": format!("0x{}", hex::encode(block.state_root.as_bytes())),
        "receiptsRoot": format!("0x{}", hex::encode(block.receipt_root.as_bytes())),
        "size": format!("0x{:x}", 1000),
        "extraData": block_extra_data(block.height, block.hash.as_bytes()),
        "baseFeePerGas": format!("0x{:x}", block.base_fee_per_gas),
        "uncles": [],
        // PIL-50: GHOSTDAG fields (see explorer handoff RPC_DAG_FIELDS_HANDOFF.md).
        "blueScore": format!("0x{:x}", block.blue_score),
        "blueWork": format!("0x{:x}", block.blue_work),
        "selectedParentHash": format!("0x{}", hex::encode(block.parent_hash.as_bytes())),
        "mergeParentHashes": merge_parents_json
    })
}

/// Add Ethereum-compatible RPC methods to the IoHandler
/// Resolve an Ethereum JSON-RPC block tag to a concrete block height.
///
/// Stage 0 of the checkpoint-finality wiring (docs/consensus/CHECKPOINT_FINALITY_WIRING.md
/// §4.6). Factored so all ~8 block-tag parse sites in this module learn the new
/// `finalized`/`safe` tags from one place instead of being patched individually.
///
/// - `"latest" | "pending"` => `current_height`
/// - `"earliest"` => `0`
/// - `"finalized" | "safe"` => `finalized_height` (a BFT gadget treats `safe` == `finalized`)
/// - `"0x..."` hex => the parsed height (`None` on a malformed hex literal)
/// - anything else (including a missing/`None` tag) => `None`
///
/// Before the first finalized checkpoint the node's finalized height is 0, so
/// `finalized`/`safe` resolve to genesis (block 0) and never error.
pub fn resolve_block_tag(
    tag: Option<&str>,
    current_height: u64,
    finalized_height: u64,
) -> Option<u64> {
    match tag {
        Some("latest") | Some("pending") => Some(current_height),
        Some("earliest") => Some(0),
        Some("finalized") | Some("safe") => Some(finalized_height),
        Some(hex_str) => hex_str
            .strip_prefix("0x")
            .and_then(|h| u64::from_str_radix(h, 16).ok()),
        _ => None,
    }
}

/// JSON-RPC error for a log range [`range_block_hashes`] could not list.
fn range_read_error(e: RangeReadError) -> jsonrpc_core::Error {
    match e {
        RangeReadError::TooDeep { .. } => jsonrpc_core::Error::invalid_params(e.to_string()),
        RangeReadError::Storage(msg) => jsonrpc_core::Error {
            code: jsonrpc_core::ErrorCode::InternalError,
            message: format!("log range read failed: {msg}"),
            data: None,
        },
    }
}

/// The block a block-LOOKUP endpoint reads for `tag`, given the resolved
/// finalized anchor. `finalized`/`safe` name the certified block BY HASH when the
/// source carries one: the height index keeps the LAST block written at a height,
/// which can be an uncertified sibling of the certified block, so it is never
/// consulted for them. Every other tag resolves as [`resolve_block_tag`].
pub fn resolve_block_id(
    tag: Option<&str>,
    current_height: u64,
    anchor: FinalizedAnchor,
) -> Option<BlockId> {
    if is_finality_tag(tag) {
        return Some(match anchor.hash {
            Some(hash) => BlockId::Hash(hash),
            None => BlockId::Number(anchor.height),
        });
    }
    resolve_block_tag(tag, current_height, anchor.height).map(BlockId::Number)
}

/// The finalized anchor a log range is bounded by: `Some` only when its
/// `fromBlock` or `toBlock` is a finality tag (resolved once per request).
fn finality_range_anchor(
    filter: &Value,
    finalized: &FinalizedTagSource,
    storage: &StorageManager,
) -> Option<FinalizedAnchor> {
    if is_finality_tag(filter.get("fromBlock").and_then(|v| v.as_str()))
        || is_finality_tag(filter.get("toBlock").and_then(|v| v.as_str()))
    {
        Some(finalized.resolve(storage))
    } else {
        None
    }
}

/// The finalized anchor for one request: resolved only for the finality tags
/// (other tags never read it).
fn anchor_for(
    tag: Option<&str>,
    finalized: &FinalizedTagSource,
    storage: &StorageManager,
) -> FinalizedAnchor {
    if is_finality_tag(tag) {
        finalized.resolve(storage)
    } else {
        FinalizedAnchor::GENESIS
    }
}

/// Stage 0 finality guard for the account-STATE read endpoints
/// (`eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`,
/// `eth_getStorageAt`, `eth_call`, `eth_estimateGas`).
///
/// [`resolve_block_tag`] teaches the block-LOOKUP endpoints the `finalized`/`safe`
/// tags, but the state store (see `methods/state.rs`) holds only the latest
/// committed account state — there is no state-at-height read in Stage 0.
/// Serving that latest state under a `finalized`/`safe` tag hands an RPC client
/// un-finalized data labelled final (the finality Stage 0 state-read tag gap).
///
/// So for the `finalized`/`safe` tags only:
///   * when the finalized height has caught up to the latest committed height,
///     latest state *is* the finalized state — the read is allowed;
///   * otherwise there is no way to serve true finalized-height state, so the
///     read is refused with a clear error rather than silently returning latest.
///
/// Every other tag is left to `state_tag::require_executed_head_state`, which
/// each state read also calls: a number, `earliest` or hash is served only when
/// it names the executed head (chain#425). Returns `Ok(())`
/// when the read may proceed against latest state, or an `Err` to return to the
/// client verbatim.
///
/// Stage 1c (enforcement): when the finalized anchor is a verified
/// `(height, hash)` pair, "caught up" additionally requires the latest committed
/// state to be THAT block's state — the applied tip
/// (`BlockStore::get_applied_tip`, written by the canonical applicator) must be
/// the certified hash. Equal heights alone are not enough: a sibling at the
/// certified height is not the finalized block.
fn require_serviceable_finality_tag(
    tag: Option<&str>,
    finalized: &FinalizedTagSource,
    storage: &StorageManager,
    latest_height: u64,
) -> Result<(), jsonrpc_core::Error> {
    if !is_finality_tag(tag) {
        return Ok(());
    }
    let anchor = finalized.resolve(storage);
    finality_state_guard(tag, anchor, latest_height, || {
        storage
            .blocks
            .get_applied_tip()
            .ok()
            .flatten()
            .map(|(hash, _)| hash)
    })
}

/// Decision half of [`require_serviceable_finality_tag`] (`applied_tip` = the
/// hash whose post-state the state store holds, when known).
fn finality_state_guard(
    tag: Option<&str>,
    anchor: FinalizedAnchor,
    latest_height: u64,
    applied_tip: impl FnOnce() -> Option<Hash>,
) -> Result<(), jsonrpc_core::Error> {
    let finalized_height = anchor.height;
    if !is_finality_tag(tag) {
        return Ok(());
    }
    if finalized_height >= latest_height {
        if let Some(certified) = anchor.hash {
            if applied_tip() != Some(certified) {
                return Err(jsonrpc_core::Error {
                    code: jsonrpc_core::ErrorCode::ServerError(-32000),
                    message: format!(
                        "state at the '{}' block tag is not available: the latest committed \
                         state on this node is not the state of the finalized block {} at \
                         height {finalized_height}, so returning it would mislabel \
                         un-finalized state as finalized. Retry with 'latest'.",
                        tag.unwrap_or("finalized"),
                        certified,
                    ),
                    data: None,
                });
            }
        }
    }
    match tag {
        Some("finalized") | Some("safe") if finalized_height < latest_height => {
            Err(jsonrpc_core::Error {
                code: jsonrpc_core::ErrorCode::ServerError(-32000),
                message: format!(
                    "state at the '{}' block tag is not available: this node serves account \
                     state only at the latest committed height ({latest_height}), and the \
                     finalized height ({finalized_height}) is behind it, so returning latest \
                     state here would mislabel un-finalized state as finalized. Retry with \
                     'latest', or query at the finalized height once state-at-height reads land.",
                    tag.unwrap_or("finalized"),
                ),
                data: None,
            })
        }
        _ => Ok(()),
    }
}

/// `eth_feeHistory` reward row for a block with no transactions (or no stored
/// block): one `0x0` per requested percentile, so every row has exactly
/// `rewardPercentiles.len()` entries (execution-apis `eth_feeHistory`). It used
/// to be a single `0x0` regardless of how many percentiles were asked for.
pub fn zero_rewards(percentiles: usize) -> Vec<String> {
    vec!["0x0".to_string(); percentiles]
}

/// Backwards-compatible entry point that wires the ETH RPC methods without a
/// live finalized-height source (used by tests and any caller that does not yet
/// have the canonical applicator's `finalized_height` handle). `finalized`/`safe`
/// then resolve to genesis (block 0). Prefer [`register_eth_methods_with_finality`].
pub fn register_eth_methods(
    io_handler: &mut IoHandler,
    storage: Arc<StorageManager>,
    mempool: Arc<Mempool>,
    executor: Arc<Executor>,
    chain_id: u64,
    filter_registry: Arc<FilterRegistry>,
    pause_flag: Option<Arc<AtomicBool>>,
) {
    register_eth_methods_with_finality(
        io_handler,
        storage,
        mempool,
        executor,
        chain_id,
        filter_registry,
        pause_flag,
        Arc::new(AtomicU64::new(0)),
    );
}

/// Register the Ethereum-compatible RPC methods, threading the source of the
/// `finalized`/`safe` block tags. A height handle (`Arc<AtomicU64>`, e.g. the
/// canonical applicator's `finalized_height_handle()`) resolves through the
/// height index; a verified-pair source (`FinalizedTagSource::Verified`, the
/// node's floor verifier in Enforced mode) resolves BY HASH so an uncertified
/// sibling at the finalized height is never served. Read-only surface — no
/// change to block acceptance/validity.
#[allow(clippy::too_many_arguments)]
pub fn register_eth_methods_with_finality(
    io_handler: &mut IoHandler,
    storage: Arc<StorageManager>,
    mempool: Arc<Mempool>,
    executor: Arc<Executor>,
    chain_id: u64,
    filter_registry: Arc<FilterRegistry>,
    pause_flag: Option<Arc<AtomicBool>>,
    finalized: impl Into<FinalizedTagSource>,
) {
    register_eth_methods_with_options(
        io_handler,
        storage,
        mempool,
        executor,
        chain_id,
        filter_registry,
        pause_flag,
        finalized,
        EthRpcOptions::default(),
    );
}

/// Node-operator options for the eth namespace.
#[derive(Debug, Clone, Copy, Default)]
pub struct EthRpcOptions {
    /// Which block tags the account-state reads serve
    /// (see [`crate::state_tag::StateTagPolicy`]). Default: strict.
    pub state_tags: crate::state_tag::StateTagPolicy,
}

/// [`register_eth_methods_with_finality`] with operator options.
#[allow(clippy::too_many_arguments)]
pub fn register_eth_methods_with_options(
    io_handler: &mut IoHandler,
    storage: Arc<StorageManager>,
    mempool: Arc<Mempool>,
    executor: Arc<Executor>,
    chain_id: u64,
    filter_registry: Arc<FilterRegistry>,
    pause_flag: Option<Arc<AtomicBool>>,
    finalized: impl Into<FinalizedTagSource>,
    options: EthRpcOptions,
) {
    let finalized: FinalizedTagSource = finalized.into();
    let state_tags = options.state_tags;
    // S3-7: verified full states after past blocks (historical eth_call), shared
    // by the state-read handlers registered here.
    let historical = Arc::new(crate::historical_state::HistoricalStates::new());
    // eth_blockNumber - Returns the latest block number
    let storage_bn = storage.clone();
    io_handler.add_sync_method("eth_blockNumber", move |_params: Params| {
        let api = ChainApi::new(storage_bn.clone());
        match block_on(api.get_height()) {
            Ok(height) => {
                // Return as hex string as per Ethereum JSON-RPC spec
                Ok(Value::String(format!("0x{:x}", height)))
            }
            Err(_) => Ok(Value::String("0x0".to_string())),
        }
    });

    // eth_getBlockByNumber - Returns block by number
    let storage_gbn = storage.clone();
    let finalized_gbn = finalized.clone();
    io_handler.add_sync_method("eth_getBlockByNumber", move |params: Params| {
        let api = ChainApi::new(storage_gbn.clone());

        // Parse params: [blockNumber, includeTransactions]
        let params: Vec<Value> = match params.parse() {
            Ok(p) => p,
            Err(e) => return Err(jsonrpc_core::Error::invalid_params(e.to_string())),
        };

        if params.is_empty() {
            return Err(jsonrpc_core::Error::invalid_params("Missing block number"));
        }

        // Parse includeTransactions flag (default false)
        let include_transactions = params.get(1).and_then(|v| v.as_bool()).unwrap_or(false);

        // Parse block number from a block tag / hex string.
        // "latest"/"pending" keep their existing height-bookkeeping-race
        // behaviour (fall back to Null when the height lookup errors); every
        // other tag (earliest / finalized / safe / hex) goes through the shared
        // resolver so `finalized`/`safe` are honoured uniformly (Stage 0).
        // `finalized`/`safe` resolve to the certified block BY HASH when the
        // source is a verified pair (never a sibling via the height index).
        let is_latest = arg(&params, 0).as_str() == Some("latest");
        let block_id = match arg(&params, 0).as_str() {
            Some("latest") | Some("pending") => match block_on(api.get_height()) {
                Ok(h) => BlockId::Number(h),
                Err(_) => return Ok(Value::Null),
            },
            other => {
                let anchor = anchor_for(other, &finalized_gbn, &storage_gbn);
                match resolve_block_id(other, 0, anchor) {
                    Some(id) => id,
                    None => {
                        return Err(jsonrpc_core::Error::invalid_params(
                            "Invalid block number format",
                        ))
                    }
                }
            }
        };

        // Get block from storage.
        // For "latest", if the block at the reported height is missing (race
        // between height bookkeeping and block storage), fall back to height-1.
        let block_result = match block_id {
            BlockId::Number(block_number) => {
                let mut try_height = block_number;
                loop {
                    match block_on(api.get_block(BlockId::Number(try_height))) {
                        Ok(block) => break Ok(block),
                        Err(_) if is_latest && try_height > 0 => {
                            try_height = try_height.saturating_sub(1);
                            continue;
                        }
                        Err(e) => break Err(e),
                    }
                }
            }
            other => block_on(api.get_block(other)),
        };
        match block_result {
            Ok(block) => {
                // Build transactions array based on includeTransactions flag
                let transactions =
                    if include_transactions {
                        // Return full transaction objects
                        block.transactions.iter().enumerate().map(|(index, tx)| {
                        json!({
                            "hash": format!("0x{}", hex::encode(tx.hash.as_bytes())),
                            "from": pubkey_hex_to_evm_address(&tx.from),
                            "to": pubkey_hex_opt_to_evm_address(tx.to.as_ref()),
                            "value": format!("0x{:x}", tx.value),
                            "gas": format!("0x{:x}", tx.gas_limit),
                            "gasPrice": format!("0x{:x}", tx.gas_price),
                            "nonce": format!("0x{:x}", tx.nonce),
                            "input": format!("0x{}", hex::encode(&tx.data)),
                            "blockHash": format!("0x{}", hex::encode(block.hash.as_bytes())),
                            "blockNumber": format!("0x{:x}", block.height),
                            "transactionIndex": format!("0x{:x}", index)
                        })
                    }).collect::<Vec<_>>()
                    } else {
                        // Return just transaction hashes
                        block
                            .transactions
                            .iter()
                            .map(|tx| {
                                Value::String(format!("0x{}", hex::encode(tx.hash.as_bytes())))
                            })
                            .collect::<Vec<_>>()
                    };

                Ok(eth_block_json(&block, transactions))
            }
            Err(_) => Ok(Value::Null),
        }
    });

    // eth_getBlockByHash - Returns block by hash
    let storage_gbh = storage.clone();
    io_handler.add_sync_method("eth_getBlockByHash", move |params: Params| {
        let api = ChainApi::new(storage_gbh.clone());

        let params: Vec<Value> = match params.parse() {
            Ok(p) => p,
            Err(e) => return Err(jsonrpc_core::Error::invalid_params(e.to_string())),
        };

        if params.is_empty() {
            return Err(jsonrpc_core::Error::invalid_params("Missing block hash"));
        }

        // Parse includeTransactions flag (default false)
        let include_transactions = params.get(1).and_then(|v| v.as_bool()).unwrap_or(false);

        // Parse block hash
        let hash_str = match arg(&params, 0).as_str() {
            Some(h) if h.starts_with("0x") => h.get(2..).unwrap_or_default(),
            Some(h) => h,
            None => return Err(jsonrpc_core::Error::invalid_params("Invalid hash format")),
        };

        let hash_bytes = match hex::decode(hash_str) {
            Ok(b) if b.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&b);
                arr
            }
            _ => return Err(jsonrpc_core::Error::invalid_params("Invalid hash length")),
        };

        match block_on(api.get_block(crate::types::request::BlockId::Hash(Hash::new(hash_bytes)))) {
            // r1007 S3-3b (spec 06 §5.1): the accepting view is the applied
            // chain; a DAG block off it is served by the citrate_* DAG methods.
            Ok(block)
                if block.accepted_root != Hash::default()
                    && !api.is_on_applied_chain(&block.hash, block.height) =>
            {
                Ok(Value::Null)
            }
            Ok(block) => {
                // Build transactions array based on includeTransactions flag
                let transactions =
                    if include_transactions {
                        // Return full transaction objects
                        block.transactions.iter().enumerate().map(|(index, tx)| {
                        json!({
                            "hash": format!("0x{}", hex::encode(tx.hash.as_bytes())),
                            "from": pubkey_hex_to_evm_address(&tx.from),
                            "to": pubkey_hex_opt_to_evm_address(tx.to.as_ref()),
                            "value": format!("0x{:x}", tx.value),
                            "gas": format!("0x{:x}", tx.gas_limit),
                            "gasPrice": format!("0x{:x}", tx.gas_price),
                            "nonce": format!("0x{:x}", tx.nonce),
                            "input": format!("0x{}", hex::encode(&tx.data)),
                            "blockHash": format!("0x{}", hex::encode(block.hash.as_bytes())),
                            "blockNumber": format!("0x{:x}", block.height),
                            "transactionIndex": format!("0x{:x}", index)
                        })
                    }).collect::<Vec<_>>()
                    } else {
                        // Return just transaction hashes
                        block
                            .transactions
                            .iter()
                            .map(|tx| {
                                Value::String(format!("0x{}", hex::encode(tx.hash.as_bytes())))
                            })
                            .collect::<Vec<_>>()
                    };

                Ok(eth_block_json(&block, transactions))
            }
            Err(_) => Ok(Value::Null),
        }
    });

    // eth_getTransactionByHash - Returns transaction by hash
    let storage_tx = storage.clone();
    let mempool_tx_lookup = mempool.clone();
    io_handler.add_sync_method("eth_getTransactionByHash", move |params: Params| {
        let api = ChainApi::new(storage_tx.clone());

        let params: Vec<Value> = match params.parse() {
            Ok(p) => p,
            Err(e) => return Err(jsonrpc_core::Error::invalid_params(e.to_string())),
        };

        if params.is_empty() {
            return Err(jsonrpc_core::Error::invalid_params(
                "Missing transaction hash",
            ));
        }

        let hash_str = match arg(&params, 0).as_str() {
            Some(h) if h.starts_with("0x") => h.get(2..).unwrap_or_default(),
            Some(h) => h,
            None => return Err(jsonrpc_core::Error::invalid_params("Invalid hash format")),
        };

        let hash_bytes = match hex::decode(hash_str) {
            Ok(b) if b.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&b);
                arr
            }
            _ => return Err(jsonrpc_core::Error::invalid_params("Invalid hash length")),
        };

        let h = Hash::new(hash_bytes);
        match block_on(api.get_transaction(h)) {
            Ok(tx) => {
                let from_hex = pubkey_hex_to_evm_address(&tx.from);
                let to_hex_opt = pubkey_hex_opt_to_evm_address(tx.to.as_ref());
                let mut obj = serde_json::Map::new();
                obj.insert(
                    "hash".into(),
                    json!(format!("0x{}", hex::encode(tx.hash.as_bytes()))),
                );
                obj.insert("nonce".into(), json!(format!("0x{:x}", tx.nonce)));
                // The block this tx was mined in, from its receipt. These were
                // hard-coded to block 0 / zero hash, which made every mined tx look
                // like it sat in genesis to explorers, wallets and audit tooling.
                match mined_tx_location(&api, h) {
                    Some((block_hash, block_number, index)) => {
                        // r1007 S3-3b (spec 06 §5.1): the block that INCLUDED
                        // it, next to the accepting block above. Source: the
                        // stored receipt's acceptance record.
                        if let Ok(Some(a)) = block_on(api.get_receipt(h)).map(|r| r.acceptance) {
                            obj.insert(
                                "includingBlockHash".into(),
                                json!(format!(
                                    "0x{}",
                                    hex::encode(a.including_block_hash.as_bytes())
                                )),
                            );
                        }
                        obj.insert(
                            "blockHash".into(),
                            json!(format!("0x{}", hex::encode(block_hash.as_bytes()))),
                        );
                        obj.insert("blockNumber".into(), json!(format!("0x{:x}", block_number)));
                        obj.insert(
                            "transactionIndex".into(),
                            index.map_or(Value::Null, |i| json!(format!("0x{:x}", i))),
                        );
                    }
                    None => {
                        obj.insert("blockHash".into(), Value::Null);
                        obj.insert("blockNumber".into(), Value::Null);
                        obj.insert("transactionIndex".into(), Value::Null);
                    }
                }
                obj.insert("from".into(), json!(from_hex));
                obj.insert("to".into(), json!(to_hex_opt));
                obj.insert("value".into(), json!(format!("0x{:x}", tx.value)));
                obj.insert("gasPrice".into(), json!(format!("0x{:x}", tx.gas_price)));
                obj.insert("gas".into(), json!(format!("0x{:x}", tx.gas_limit)));
                obj.insert(
                    "input".into(),
                    json!(format!("0x{}", hex::encode(&tx.data))),
                );
                obj.insert("v".into(), json!("0x1b"));
                obj.insert(
                    "r".into(),
                    json!("0x0000000000000000000000000000000000000000000000000000000000000000"),
                );
                obj.insert(
                    "s".into(),
                    json!("0x0000000000000000000000000000000000000000000000000000000000000000"),
                );
                append_eip_fields(
                    &mut obj,
                    tx.eth_tx_type,
                    tx.chain_id,
                    tx.max_fee_per_gas,
                    tx.max_priority_fee_per_gas,
                    &tx.access_list,
                );
                Ok(Value::Object(obj))
            }
            Err(_) => {
                // Fallback: check mempool for pending transaction
                if let Some(tx) = block_on(mempool_tx_lookup.get_transaction(&h)) {
                    let from_addr = citrate_execution::address_utils::normalize_address(&tx.from);
                    let to_addr_opt = tx
                        .to
                        .as_ref()
                        .map(citrate_execution::address_utils::normalize_address);
                    let mut obj = serde_json::Map::new();
                    obj.insert(
                        "hash".into(),
                        json!(format!("0x{}", hex::encode(tx.hash.as_bytes()))),
                    );
                    obj.insert("nonce".into(), json!(format!("0x{:x}", tx.nonce)));
                    obj.insert("blockHash".into(), Value::Null);
                    obj.insert("blockNumber".into(), Value::Null);
                    obj.insert("transactionIndex".into(), Value::Null);
                    obj.insert(
                        "from".into(),
                        json!(format!("0x{}", hex::encode(from_addr.0))),
                    );
                    obj.insert(
                        "to".into(),
                        json!(to_addr_opt.map(|a| format!("0x{}", hex::encode(a.0)))),
                    );
                    obj.insert("value".into(), json!(format!("0x{:x}", tx.value)));
                    obj.insert("gasPrice".into(), json!(format!("0x{:x}", tx.gas_price)));
                    obj.insert("gas".into(), json!(format!("0x{:x}", tx.gas_limit)));
                    obj.insert(
                        "input".into(),
                        json!(format!("0x{}", hex::encode(&tx.data))),
                    );
                    obj.insert("v".into(), json!("0x1b"));
                    obj.insert(
                        "r".into(),
                        json!("0x0000000000000000000000000000000000000000000000000000000000000000"),
                    );
                    obj.insert(
                        "s".into(),
                        json!("0x0000000000000000000000000000000000000000000000000000000000000000"),
                    );
                    append_eip_fields(
                        &mut obj,
                        tx.eth_tx_type,
                        tx.chain_id,
                        tx.max_fee_per_gas,
                        tx.max_priority_fee_per_gas,
                        &tx.access_list,
                    );
                    Ok(Value::Object(obj))
                } else {
                    Ok(Value::Null)
                }
            }
        }
    });

    // eth_getTransactionReceipt - Returns transaction receipt
    let storage_rcpt = storage.clone();
    io_handler.add_sync_method("eth_getTransactionReceipt", move |params: Params| {
        let api = ChainApi::new(storage_rcpt.clone());

        let params: Vec<Value> = match params.parse() {
            Ok(p) => p,
            Err(e) => return Err(jsonrpc_core::Error::invalid_params(e.to_string())),
        };

        if params.is_empty() {
            return Err(jsonrpc_core::Error::invalid_params(
                "Missing transaction hash",
            ));
        }

        let hash_str = match arg(&params, 0).as_str() {
            Some(h) if h.starts_with("0x") => h.get(2..).unwrap_or_default(),
            Some(h) => h,
            None => return Err(jsonrpc_core::Error::invalid_params("Invalid hash format")),
        };

        let hash_bytes = match hex::decode(hash_str) {
            Ok(b) if b.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&b);
                arr
            }
            _ => return Err(jsonrpc_core::Error::invalid_params("Invalid hash length")),
        };

        match block_on(api.get_receipt(Hash::new(hash_bytes))) {
            Ok(receipt) => {
                let tx_index = mined_tx_location(&api, receipt.tx_hash)
                    .and_then(|(_, _, i)| i)
                    .map_or(Value::Null, |i| json!(format!("0x{:x}", i)));
                // Derive contractAddress if deployment output encodes address
                let contract_address = if receipt.to.is_none() && receipt.output.len() == 20 {
                    Some(format!("0x{}", hex::encode(&receipt.output)))
                } else {
                    None
                };

                // r1007 S3-3b (spec 06 §3.11, §5.1): blockHash / blockNumber
                // name the ACCEPTING block; cumulativeGasUsed and logIndex
                // are within it; the including block is an extension field.
                let (cumulative, first_log) = match &receipt.acceptance {
                    Some(a) => (a.cumulative_gas_used, a.first_log_index),
                    None => (receipt.gas_used, 0),
                };
                let mut out = json!({
                    "transactionHash": format!("0x{}", hex::encode(receipt.tx_hash.as_bytes())),
                    "transactionIndex": tx_index.clone(),
                    "blockHash": format!("0x{}", hex::encode(receipt.block_hash.as_bytes())),
                    "blockNumber": format!("0x{:x}", receipt.block_number),
                    "from": format!("0x{}", hex::encode(receipt.from.0)),
                    "to": receipt.to.as_ref().map(|t| format!("0x{}", hex::encode(t.0))),
                    "cumulativeGasUsed": format!("0x{:x}", cumulative),
                    "gasUsed": format!("0x{:x}", receipt.gas_used),
                    "contractAddress": contract_address,
                    "logs": receipt.logs.iter().enumerate().map(|(i, log)| json!({
                        "address": format!("0x{}", hex::encode(log.address.0)),
                        "topics": log.topics.iter()
                            .map(|t| format!("0x{}", hex::encode(t.as_bytes())))
                            .collect::<Vec<_>>(),
                        "data": format!("0x{}", hex::encode(&log.data)),
                        "logIndex": format!("0x{:x}", first_log.saturating_add(i as u64)),
                        "transactionIndex": tx_index.clone(),
                        "transactionHash": format!("0x{}", hex::encode(receipt.tx_hash.as_bytes())),
                        "blockHash": format!("0x{}", hex::encode(receipt.block_hash.as_bytes())),
                        "blockNumber": format!("0x{:x}", receipt.block_number),
                        "removed": false
                    })).collect::<Vec<_>>(),
                    "status": if receipt.status { "0x1" } else { "0x0" },
                    "logsBloom": EMPTY_LOGS_BLOOM,
                    "type": format!("0x{:x}", receipt.eth_tx_type),
                    "effectiveGasPrice": format!("0x{:x}", receipt.effective_gas_price)
                });
                if let (Some(a), Some(obj)) = (&receipt.acceptance, out.as_object_mut()) {
                    obj.insert(
                        "includingBlockHash".into(),
                        json!(format!(
                            "0x{}",
                            hex::encode(a.including_block_hash.as_bytes())
                        )),
                    );
                    obj.insert(
                        "includingBlockHeight".into(),
                        json!(format!("0x{:x}", a.including_block_height)),
                    );
                    obj.insert("inclusionColor".into(), json!(a.inclusion_color.as_str()));
                }
                Ok(out)
            }
            Err(_) => Ok(Value::Null),
        }
    });

    // eth_chainId - Returns the chain ID
    io_handler.add_sync_method("eth_chainId", move |_params: Params| {
        // Return configured chain ID in hex
        Ok(Value::String(format!("0x{:x}", chain_id)))
    });

    // eth_syncing - default stub (fully-synced `false`). A truthful implementation
    // that knows the node's highest-seen network height is registered by
    // `RpcServer::with_economics_and_pause` and OVERRIDES this (last registration
    // wins) when the node wires its sync driver in; standalone/test callers of
    // register_eth_methods keep this simple default.
    io_handler.add_sync_method("eth_syncing", move |_params: Params| Ok(Value::Bool(false)));

    // net_peerCount handled in server.rs with NetworkApi to reflect real peers

    // eth_gasPrice - Returns current gas price
    io_handler.add_sync_method("eth_gasPrice", move |_params: Params| {
        // Return 1 gwei
        Ok(Value::String("0x3b9aca00".to_string()))
    });

    // eth_getBalance - Returns account balance
    let storage_bal = storage.clone();
    let executor_bal = executor.clone();
    let finalized_bal = finalized.clone();
    io_handler.add_sync_method("eth_getBalance", move |params: Params| {
        let state_api = StateApi::new(storage_bal.clone(), executor_bal.clone());

        let params: Vec<Value> = match params.parse() {
            Ok(p) => p,
            Err(e) => return Err(jsonrpc_core::Error::invalid_params(e.to_string())),
        };

        if params.is_empty() {
            return Err(jsonrpc_core::Error::invalid_params("Missing address"));
        }

        // finality Stage 0 state-read tag: refuse `finalized`/`safe` when the
        // finalized height is behind the tip rather than mislabel latest state.
        let tag = crate::state_tag::finality_tag_str(params.get(1));
        let latest_height = block_on(ChainApi::new(storage_bal.clone()).get_height()).unwrap_or(0);
        require_serviceable_finality_tag(tag, &finalized_bal, &storage_bal, latest_height)?;
        // S3-7: a block of the applied chain below the head is served from the
        // undo records (historical_state); every other tag keeps chain#425.
        let read =
            crate::historical_state::resolve_state_read(params.get(1), &storage_bal, state_tags)?;

        let addr_str = match arg(&params, 0).as_str() {
            Some(a) if a.starts_with("0x") => a.get(2..).unwrap_or_default(),
            Some(a) => a,
            None => {
                return Err(jsonrpc_core::Error::invalid_params(
                    "Invalid address format",
                ))
            }
        };

        let addr_bytes = match hex::decode(addr_str) {
            Ok(b) if b.len() == 20 => {
                let mut arr = [0u8; 20];
                arr.copy_from_slice(&b);
                arr
            }
            _ => {
                return Err(jsonrpc_core::Error::invalid_params(
                    "Invalid address length",
                ))
            }
        };

        if let crate::historical_state::StateRead::At { hash, height } = read {
            crate::rate_limit::check_method_budget(
                crate::historical_state::HISTORICAL_POINT_READ_COST,
            )?;
            match crate::historical_state::account_at(
                &storage_bal,
                (hash, height),
                &Address(addr_bytes),
            ) {
                Ok(account) => {
                    let balance = account.map(|a| a.balance).unwrap_or_default();
                    return Ok(Value::String(format!("0x{:x}", balance)));
                }
                Err(e) => crate::historical_state::fall_back_to_head_rule(
                    e,
                    params.get(1),
                    &storage_bal,
                    state_tags,
                )?,
            }
        }

        match block_on(state_api.get_balance(Address(addr_bytes))) {
            Ok(balance) => Ok(Value::String(format!("0x{:x}", balance))),
            Err(_) => Ok(Value::String("0x0".to_string())),
        }
    });

    // eth_getCode - Returns contract code
    let storage_code = storage.clone();
    let executor_code = executor.clone();
    let finalized_code = finalized.clone();
    io_handler.add_sync_method("eth_getCode", move |params: Params| {
        let state_api = StateApi::new(storage_code.clone(), executor_code.clone());

        let params: Vec<Value> = match params.parse() {
            Ok(p) => p,
            Err(e) => return Err(jsonrpc_core::Error::invalid_params(e.to_string())),
        };

        if params.is_empty() {
            return Err(jsonrpc_core::Error::invalid_params("Missing address"));
        }

        // finality Stage 0 state-read tag: refuse `finalized`/`safe` when the
        // finalized height is behind the tip rather than mislabel latest state.
        let tag = crate::state_tag::finality_tag_str(params.get(1));
        let latest_height = block_on(ChainApi::new(storage_code.clone()).get_height()).unwrap_or(0);
        require_serviceable_finality_tag(tag, &finalized_code, &storage_code, latest_height)?;
        // S3-7: historical code from the undo records (historical_state).
        let read =
            crate::historical_state::resolve_state_read(params.get(1), &storage_code, state_tags)?;

        let addr_str = match arg(&params, 0).as_str() {
            Some(a) if a.starts_with("0x") => a.get(2..).unwrap_or_default(),
            Some(a) => a,
            None => {
                return Err(jsonrpc_core::Error::invalid_params(
                    "Invalid address format",
                ))
            }
        };

        let addr_bytes = match hex::decode(addr_str) {
            Ok(b) if b.len() == 20 => {
                let mut arr = [0u8; 20];
                arr.copy_from_slice(&b);
                arr
            }
            _ => {
                return Err(jsonrpc_core::Error::invalid_params(
                    "Invalid address length",
                ))
            }
        };

        if let crate::historical_state::StateRead::At { hash, height } = read {
            crate::rate_limit::check_method_budget(
                crate::historical_state::HISTORICAL_POINT_READ_COST,
            )?;
            match crate::historical_state::code_at(
                &storage_code,
                (hash, height),
                &Address(addr_bytes),
            ) {
                Ok(code) => return Ok(Value::String(format!("0x{}", hex::encode(code)))),
                Err(e) => crate::historical_state::fall_back_to_head_rule(
                    e,
                    params.get(1),
                    &storage_code,
                    state_tags,
                )?,
            }
        }

        match block_on(state_api.get_code(Address(addr_bytes))) {
            Ok(code) => Ok(Value::String(format!("0x{}", hex::encode(code)))),
            Err(_) => Ok(Value::String("0x".to_string())),
        }
    });

    // eth_getTransactionCount - Returns account nonce
    let storage_nonce = storage.clone();
    let executor_nonce = executor.clone();
    let mempool_nonce = mempool.clone();
    let finalized_nonce = finalized.clone();
    io_handler.add_sync_method("eth_getTransactionCount", move |params: Params| {
        let state_api = StateApi::new(storage_nonce.clone(), executor_nonce.clone());

        let params: Vec<Value> = match params.parse() {
            Ok(p) => p,
            Err(e) => return Err(jsonrpc_core::Error::invalid_params(e.to_string())),
        };

        if params.is_empty() {
            return Err(jsonrpc_core::Error::invalid_params("Missing address"));
        }

        let addr_str = match arg(&params, 0).as_str() {
            Some(a) if a.starts_with("0x") => a.get(2..).unwrap_or_default(),
            Some(a) => a,
            None => {
                return Err(jsonrpc_core::Error::invalid_params(
                    "Invalid address format",
                ))
            }
        };

        let addr_bytes = match hex::decode(addr_str) {
            Ok(b) if b.len() == 20 => {
                let mut arr = [0u8; 20];
                arr.copy_from_slice(&b);
                arr
            }
            _ => {
                return Err(jsonrpc_core::Error::invalid_params(
                    "Invalid address length",
                ))
            }
        };

        // Optional second param: block tag ("latest" | "pending" | "earliest"
        // | "finalized" | "safe"). Stage 0 note: `get_nonce` reads the current
        // committed account state, not per-height historical state. For the
        // `finalized`/`safe` tags, `require_serviceable_finality_tag` refuses the
        // read when the finalized height is behind the tip rather than mislabel
        // latest state as finalized; when finalized has caught up to the tip, or
        // for any other tag, we serve the latest committed nonce as before.
        let raw_tag = crate::state_tag::finality_tag_str(params.get(1));
        let latest_height =
            block_on(ChainApi::new(storage_nonce.clone()).get_height()).unwrap_or(0);
        require_serviceable_finality_tag(raw_tag, &finalized_nonce, &storage_nonce, latest_height)?;
        // S3-7: historical nonce from the undo records (historical_state).
        let read =
            crate::historical_state::resolve_state_read(params.get(1), &storage_nonce, state_tags)?;
        if let crate::historical_state::StateRead::At { hash, height } = read {
            crate::rate_limit::check_method_budget(
                crate::historical_state::HISTORICAL_POINT_READ_COST,
            )?;
            match crate::historical_state::account_at(
                &storage_nonce,
                (hash, height),
                &Address(addr_bytes),
            ) {
                Ok(account) => {
                    return Ok(Value::String(format!(
                        "0x{:x}",
                        account.map(|a| a.nonce).unwrap_or_default()
                    )))
                }
                Err(e) => crate::historical_state::fall_back_to_head_rule(
                    e,
                    params.get(1),
                    &storage_nonce,
                    state_tags,
                )?,
            }
        }
        let tag = raw_tag.unwrap_or("latest");

        let base_nonce = block_on(state_api.get_nonce(Address(addr_bytes))).unwrap_or_default();

        if tag.eq_ignore_ascii_case("pending") {
            // Include pending mempool transactions from this sender.
            // PBA-L1a-021: walk the mempool's per-sender nonce index instead
            // of cloning every pending transaction per call; the successor is
            // computed with `checked_add` inside `pending_nonce_matching`.
            let pending = block_on(mempool_nonce.pending_nonce_matching(|pk| {
                citrate_execution::address_utils::normalize_address(pk).0 == addr_bytes
            }));
            let pending_nonce = match pending {
                Some(next) if next > base_nonce => next,
                _ => base_nonce,
            };
            return Ok(Value::String(format!("0x{:x}", pending_nonce)));
        }

        Ok(Value::String(format!("0x{:x}", base_nonce)))
    });

    // eth_sendTransaction - DISABLED by default (C-02 defense-in-depth).
    // The server.rs handler overrides this with a config-gated version for devnet.
    // This stub ensures that if the override is ever removed, unsigned tx creation
    // is still rejected rather than silently re-enabled.
    io_handler.add_sync_method("eth_sendTransaction", move |_params: Params| {
        Err(jsonrpc_core::Error {
            code: jsonrpc_core::ErrorCode::MethodNotFound,
            message: "eth_sendTransaction is disabled. Use eth_sendRawTransaction with a signed transaction.".into(),
            data: None,
        })
    });

    // eth_sendRawTransaction - Submit signed transaction
    let mempool_send = mempool.clone();
    let executor_raw_tx = executor.clone();
    let raw_tx_chain_id = chain_id;
    io_handler.add_sync_method("eth_sendRawTransaction", move |params: Params| {
        let mempool = mempool_send.clone();
        let exec = executor_raw_tx.clone();

        tracing::info!("eth_sendRawTransaction called");

        let params: Vec<Value> = match params.parse() {
            Ok(p) => p,
            Err(e) => {
                tracing::error!("Failed to parse params: {}", e);
                return Err(jsonrpc_core::Error::invalid_params(e.to_string()));
            }
        };

        if params.is_empty() {
            tracing::error!("Missing transaction data");
            return Err(jsonrpc_core::Error::invalid_params(
                "Missing transaction data",
            ));
        }

        let tx_data = match arg(&params, 0).as_str() {
            Some(d) if d.starts_with("0x") => d.get(2..).unwrap_or_default(),
            Some(d) => d,
            None => {
                tracing::error!("Invalid transaction format");
                return Err(jsonrpc_core::Error::invalid_params(
                    "Invalid transaction format",
                ));
            }
        };

        tracing::debug!(
            "Raw tx data (first 100 bytes): {}",
            tx_data.get(..tx_data.len().min(200)).unwrap_or(tx_data)
        );

        let tx_bytes = match hex::decode(tx_data) {
            Ok(b) => b,
            Err(e) => {
                tracing::error!("Failed to decode hex: {}", e);
                return Err(jsonrpc_core::Error::invalid_params("Invalid hex data"));
            }
        };

        tracing::debug!("Decoded {} bytes of transaction data", tx_bytes.len());

        // Parse transaction - handles both Ethereum RLP and Citrate bincode formats
        let tx: Transaction = match eth_tx_decoder::decode_eth_transaction(&tx_bytes) {
            Ok(t) => {
                tracing::info!("Successfully decoded transaction");
                t
            }
            Err(e) => {
                tracing::error!("Failed to decode transaction: {}", e);
                return Err(jsonrpc_core::Error::invalid_params(format!(
                    "Failed to parse transaction: {}",
                    e
                )));
            }
        };

        // Validate chain ID if the transaction includes one
        if let Some(tx_chain_id) = tx.chain_id {
            if tx_chain_id != raw_tx_chain_id {
                tracing::error!(
                    "Chain ID mismatch: tx has {}, node expects {}",
                    tx_chain_id,
                    raw_tx_chain_id
                );
                return Err(jsonrpc_core::Error {
                    code: jsonrpc_core::ErrorCode::InvalidParams,
                    message: format!(
                        "Invalid chain ID: transaction has {}, expected {}",
                        tx_chain_id, raw_tx_chain_id
                    ),
                    data: None,
                });
            }
        }

        // Check sender has sufficient balance for value + gas cost
        {
            let sender_addr = citrate_execution::address_utils::normalize_address(&tx.from);
            let sender_balance = exec.get_canonical_account(&sender_addr).balance; // SRP-S4 WP-2.2: non-warming (committed) read — never mutate the shared resident map from RPC
            let tx_cost = U256::from(tx.value)
                .saturating_add(U256::from(tx.gas_limit).saturating_mul(U256::from(tx.gas_price)));
            if sender_balance < tx_cost {
                tracing::error!(
                    "Insufficient balance: sender has {}, tx requires {}",
                    sender_balance,
                    tx_cost
                );
                return Err(jsonrpc_core::Error {
                    code: jsonrpc_core::ErrorCode::InvalidParams,
                    message: "insufficient funds for gas * price + value".to_string(),
                    data: None,
                });
            }
        }

        // Get transaction hash (now always properly set by decoder)
        let tx_hash = tx.hash;
        tracing::info!("Transaction hash: 0x{}", hex::encode(tx_hash.as_bytes()));

        // Submit to mempool using block_on to execute async function
        match block_on(mempool.add_transaction_from(
            tx,
            TxClass::Standard,
            crate::rpc_client::source(),
        )) {
            Ok(_) => {
                tracing::info!(
                    "✓ Transaction {} successfully added to mempool",
                    hex::encode(tx_hash.as_bytes())
                );
                Ok(Value::String(format!(
                    "0x{}",
                    hex::encode(tx_hash.as_bytes())
                )))
            }
            Err(e) => {
                tracing::error!("✗ Failed to submit transaction to mempool: {:?}", e);
                Err(jsonrpc_core::Error::invalid_params(format!(
                    "Failed to submit transaction: {:?}",
                    e
                )))
            }
        }
    });

    // eth_call - Execute call without creating transaction
    let executor_call = executor.clone();
    let storage_call = storage.clone();
    let finalized_call = finalized.clone();
    let historical_call = historical.clone();
    io_handler.add_sync_method("eth_call", move |params: Params| {
        // WP-I.4: eth_call costs 10 budget units
        crate::rate_limit::check_method_budget(10)?;

        use citrate_consensus::types::{PublicKey, Signature};

        let exec = executor_call.clone();

        // Parse params: [callObject, blockTag]
        let params: Vec<Value> = match params.parse() {
            Ok(p) => p,
            Err(e) => return Err(jsonrpc_core::Error::invalid_params(e.to_string())),
        };

        if params.is_empty() {
            return Err(jsonrpc_core::Error::invalid_params("Missing call object"));
        }

        // RPC-AA: the third parameter (geth state overrides), applied to the
        // simulation's isolated copy only. Parsed and bounded before any work.
        let overrides = crate::state_override::parse_state_overrides(params.get(2))?;

        // finality Stage 0 state-read tag: this simulation runs against the
        // latest committed state, so refuse a `finalized`/`safe` tag when the
        // finalized height is behind the tip rather than simulate on latest
        // state and label it finalized.
        let tag = crate::state_tag::finality_tag_str(params.get(1));
        let latest_height = block_on(ChainApi::new(storage_call.clone()).get_height()).unwrap_or(0);
        require_serviceable_finality_tag(tag, &finalized_call, &storage_call, latest_height)?;
        // S3-7: a block of the applied chain below the head runs on its verified
        // rebuilt state (historical_state); every other tag keeps chain#425.
        let read =
            crate::historical_state::resolve_state_read(params.get(1), &storage_call, state_tags)?;
        let historical_at = match read {
            crate::historical_state::StateRead::At { hash, height } => {
                crate::rate_limit::check_method_budget(
                    crate::historical_state::HISTORICAL_FULL_STATE_COST,
                )?;
                match historical_call.executor_at(&storage_call, &exec, (hash, height)) {
                    Ok(replay) => {
                        let timestamp = storage_call
                            .blocks
                            .get_header(&hash)
                            .ok()
                            .flatten()
                            .map(|h| h.timestamp)
                            .unwrap_or_default();
                        Some((Arc::new(replay), height, timestamp))
                    }
                    Err(e) => {
                        crate::historical_state::fall_back_to_head_rule(
                            e,
                            params.get(1),
                            &storage_call,
                            state_tags,
                        )?;
                        None
                    }
                }
            }
            crate::historical_state::StateRead::Head => None,
        };
        let exec = match &historical_at {
            Some((replay, _, _)) => replay.clone(),
            None => exec,
        };

        // call object
        let obj = match &arg(&params, 0) {
            Value::Object(map) => map,
            _ => return Err(jsonrpc_core::Error::invalid_params("Invalid call object")),
        };

        // to (optional, as in geth: absent = simulate a contract creation with
        // `data` as init code; deployless scripts read their result from the
        // creation's revert data, RPC-AA)
        let to_pk = match obj.get("to") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let to_str = match v.as_str() {
                    Some(s) => s.trim().trim_start_matches("0x"),
                    None => {
                        return Err(jsonrpc_core::Error::invalid_params("Invalid 'to' address"))
                    }
                };
                let to_bytes = match hex::decode(to_str) {
                    Ok(b) if b.len() == 20 => b,
                    _ => return Err(jsonrpc_core::Error::invalid_params("Invalid 'to' address")),
                };
                let mut to_pk_bytes = [0u8; 32];
                to_pk_bytes[..20].copy_from_slice(&to_bytes);
                Some(citrate_consensus::types::PublicKey::new(to_pk_bytes))
            }
        };

        // from (optional)
        let from_pk = if let Some(from_s) = obj.get("from").and_then(|v| v.as_str()) {
            let fs = from_s.trim().trim_start_matches("0x");
            let fbytes = match hex::decode(fs) {
                Ok(b) if b.len() == 20 => b,
                _ => {
                    return Err(jsonrpc_core::Error::invalid_params(
                        "Invalid 'from' address",
                    ))
                }
            };
            let mut pkb = [0u8; 32];
            pkb[..20].copy_from_slice(&fbytes);
            PublicKey::new(pkb)
        } else {
            PublicKey::new([0u8; 32])
        };

        // data (optional but usually required)
        let data = if let Some(d) = obj.get("data").and_then(|v| v.as_str()) {
            let ds = d.trim();
            let ds = ds.strip_prefix("0x").unwrap_or(ds);
            match hex::decode(ds) {
                Ok(b) => b,
                Err(_) => return Err(jsonrpc_core::Error::invalid_params("Invalid data hex")),
            }
        } else {
            Vec::new()
        };
        if to_pk.is_none() && data.is_empty() {
            return Err(jsonrpc_core::Error::invalid_params(
                "Missing 'to' address (and no init code to simulate a creation)",
            ));
        }

        // value (optional)
        let value_u128: u128 = if let Some(vs) = obj.get("value").and_then(|v| v.as_str()) {
            let s = vs.trim();
            if let Some(hexs) = s.strip_prefix("0x") {
                u128::from_str_radix(hexs, 16).map_err(|_| {
                    jsonrpc_core::Error::invalid_params(format!("Invalid hex value: {}", vs))
                })?
            } else {
                s.parse::<u128>().map_err(|_| {
                    jsonrpc_core::Error::invalid_params(format!("Invalid value: {}", vs))
                })?
            }
        } else {
            0u128
        };

        // gas and gasPrice (optional)
        let gas_limit: u64 = if let Some(gs) = obj.get("gas").and_then(|v| v.as_str()) {
            let s = gs.trim();
            if let Some(hexs) = s.strip_prefix("0x") {
                u64::from_str_radix(hexs, 16).map_err(|_| {
                    jsonrpc_core::Error::invalid_params(format!("Invalid hex gas: {}", gs))
                })?
            } else {
                s.parse::<u64>().map_err(|_| {
                    jsonrpc_core::Error::invalid_params(format!("Invalid gas: {}", gs))
                })?
            }
        } else {
            1_000_000
        };

        // CHAIN-B-D002: bound EVM work by rejecting an over-cap gas limit.
        enforce_rpc_gas_cap(gas_limit)?;

        let gas_price: u64 = if let Some(gps) = obj.get("gasPrice").and_then(|v| v.as_str()) {
            let s = gps.trim();
            if let Some(hexs) = s.strip_prefix("0x") {
                u64::from_str_radix(hexs, 16).map_err(|_| {
                    jsonrpc_core::Error::invalid_params(format!("Invalid hex gasPrice: {}", gps))
                })?
            } else {
                s.parse::<u64>().map_err(|_| {
                    jsonrpc_core::Error::invalid_params(format!("Invalid gasPrice: {}", gps))
                })?
            }
        } else {
            1
        };

        // Build the simulation block context AT THE CANONICAL TIP (CBF-S1 WP-2),
        // so `block.number` / `block.timestamp` are real inside the EVM.
        // A historical call runs in the context of the named block (height and
        // timestamp of that block, as geth does).
        let (sim_height, sim_timestamp) = match &historical_at {
            Some((_, height, timestamp)) => (*height, *timestamp),
            None => simulation_block_context(&storage_call),
        };
        let blk = citrate_consensus::types::BlockBuilder::new()
            .base_fee_per_gas(1_000_000_000)
            .height(sim_height)
            .timestamp(sim_timestamp)
            .build_unhashed();

        // For eth_call, use the sender's current nonce so execution doesn't fail
        // on nonce validation (both in executor and REVM).
        let sender_addr = citrate_execution::address_utils::normalize_address(&from_pk);
        let sender_nonce = exec.get_canonical_account(&sender_addr).nonce; // SRP-S4 WP-2.2: non-warming committed read

        // Create a pseudo-transaction
        let mut tx = citrate_consensus::types::Transaction {
            hash: citrate_consensus::types::Hash::default(),
            nonce: sender_nonce,
            from: from_pk,
            to: to_pk,
            value: value_u128,
            gas_limit,
            gas_price,
            data,
            signature: Signature::new([0u8; 64]),
            tx_type: None,
            ..Default::default()
        };

        // Determine transaction type from data
        tx.determine_type();

        // WP-Z.4: Set block context with latest VRF output for eth_call simulation.
        // This ensures `block.prevrandao` returns a real value (matching mainnet behavior).
        // The block context persists from the last produced block, so prevrandao
        // reflects the most recent VRF output.

        // Simulate without persisting state — avoids race condition where
        // the block producer could persist the inflated balance to RocksDB.
        // CHAIN-B-D002: bound the call by a wall-clock deadline in addition to
        // the gas cap, so a single request cannot occupy an RPC worker forever.
        let res = match block_on(tokio::time::timeout(
            RPC_CALL_TIMEOUT,
            exec.simulate_rpc_call(&blk, &tx, &overrides),
        )) {
            Ok(r) => r,
            Err(_) => {
                return Err(jsonrpc_core::Error {
                    code: jsonrpc_core::ErrorCode::ServerError(-32000),
                    message: format!(
                        "call exceeded the {}s execution deadline",
                        RPC_CALL_TIMEOUT.as_secs()
                    ),
                    data: None,
                });
            }
        };

        match res {
            Ok(receipt) => {
                // DPF-VM-1 WP-8 — surface in-EVM halts and reverts as
                // JSON-RPC errors instead of returning `0x` with no
                // signal. The CANCUN/MCOPY bug stayed undiagnosed for
                // months because eth_call swallowed REVM's
                // `InvalidOpcode` halt into an empty Ok response. Now
                // any `status: false` receipt with a populated
                // `revert_reason` propagates here as
                // jsonrpc_core::Error code -32000 ("execution
                // reverted") with the reason in the message.
                if !receipt.status {
                    return Err(execution_reverted(receipt.revert_reason.as_deref()));
                }
                Ok(Value::String(format!("0x{}", hex::encode(receipt.output))))
            }
            Err(e) => Err(jsonrpc_core::Error::invalid_params(format!(
                "eth_call failed: {}",
                e
            ))),
        }
    });

    // eth_estimateGas - Estimate gas for transaction by dry-running execution
    let executor_estimate = executor.clone();
    let storage_estimate = storage.clone();
    let finalized_estimate = finalized.clone();
    io_handler.add_sync_method("eth_estimateGas", move |params: Params| {
        // WP-I.4: eth_estimateGas costs 10 budget units
        crate::rate_limit::check_method_budget(10)?;

        use citrate_consensus::types::{PublicKey, Signature};

        let exec = executor_estimate.clone();

        // Parse params: [callObject, blockTag (optional)]
        let params: Vec<Value> = match params.parse() {
            Ok(p) => p,
            Err(_) => {
                // No params - return default gas for simple transfer
                return Ok(Value::String("0x5208".to_string())); // 21000 gas
            }
        };

        if params.is_empty() {
            // No call object - return default gas for simple transfer
            return Ok(Value::String("0x5208".to_string())); // 21000 gas
        }

        // RPC-AA: the third parameter (geth state overrides), applied to the
        // simulation's isolated copy only. Parsed and bounded before any work.
        let overrides = crate::state_override::parse_state_overrides(params.get(2))?;

        // finality Stage 0 state-read tag: the estimate dry-runs against the
        // latest committed state, so refuse a `finalized`/`safe` tag when the
        // finalized height is behind the tip rather than estimate on latest
        // state and label it finalized.
        let tag = crate::state_tag::finality_tag_str(params.get(1));
        let latest_height =
            block_on(ChainApi::new(storage_estimate.clone()).get_height()).unwrap_or(0);
        require_serviceable_finality_tag(
            tag,
            &finalized_estimate,
            &storage_estimate,
            latest_height,
        )?;
        crate::state_tag::require_executed_head_state(
            params.get(1),
            &storage_estimate,
            state_tags,
        )?;

        // call object
        let obj = match &arg(&params, 0) {
            Value::Object(map) => map,
            _ => {
                // Invalid params - return default
                return Ok(Value::String("0x5208".to_string()));
            }
        };

        // to (optional for contract deployment)
        let to_pk = if let Some(to_s) = obj.get("to").and_then(|v| v.as_str()) {
            let ts = to_s.trim().trim_start_matches("0x");
            if let Ok(to_bytes) = hex::decode(ts) {
                if to_bytes.len() == 20 {
                    let mut to_pk_bytes = [0u8; 32];
                    to_pk_bytes[..20].copy_from_slice(&to_bytes);
                    Some(PublicKey::new(to_pk_bytes))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        // from (optional)
        let from_pk = if let Some(from_s) = obj.get("from").and_then(|v| v.as_str()) {
            let fs = from_s.trim().trim_start_matches("0x");
            if let Ok(fbytes) = hex::decode(fs) {
                if fbytes.len() == 20 {
                    let mut pkb = [0u8; 32];
                    pkb[..20].copy_from_slice(&fbytes);
                    PublicKey::new(pkb)
                } else {
                    PublicKey::new([0u8; 32])
                }
            } else {
                PublicKey::new([0u8; 32])
            }
        } else {
            PublicKey::new([0u8; 32])
        };

        // data (optional)
        let data = if let Some(d) = obj.get("data").and_then(|v| v.as_str()) {
            let ds = d.trim().trim_start_matches("0x");
            hex::decode(ds).map_err(|_| {
                jsonrpc_core::Error::invalid_params(format!("Invalid hex data: {}", d))
            })?
        } else {
            Vec::new()
        };

        // value (optional)
        let value_u128: u128 = if let Some(vs) = obj.get("value").and_then(|v| v.as_str()) {
            let s = vs.trim();
            if let Some(hexs) = s.strip_prefix("0x") {
                u128::from_str_radix(hexs, 16).map_err(|_| {
                    jsonrpc_core::Error::invalid_params(format!("Invalid hex value: {}", vs))
                })?
            } else {
                s.parse::<u128>().map_err(|_| {
                    jsonrpc_core::Error::invalid_params(format!("Invalid value: {}", vs))
                })?
            }
        } else {
            0
        };

        // Use a high gas limit for estimation (will return actual used)
        let gas_limit: u64 = if let Some(gs) = obj.get("gas").and_then(|v| v.as_str()) {
            let s = gs.trim();
            if let Some(hexs) = s.strip_prefix("0x") {
                u64::from_str_radix(hexs, 16).map_err(|_| {
                    jsonrpc_core::Error::invalid_params(format!("Invalid hex gas: {}", gs))
                })?
            } else {
                s.parse::<u64>().map_err(|_| {
                    jsonrpc_core::Error::invalid_params(format!("Invalid gas: {}", gs))
                })?
            }
        } else {
            15_000_000 // Default to block gas limit for estimation
        };

        // CHAIN-B-D002: bound EVM work by rejecting an over-cap gas limit.
        enforce_rpc_gas_cap(gas_limit)?;

        // Check if this is a simple transfer (no data, has to address). With
        // overrides the target may have been given code, so it is simulated.
        if data.is_empty() && to_pk.is_some() && overrides.is_empty() {
            // Simple value transfer - return 21000 gas
            return Ok(Value::String("0x5208".to_string()));
        }

        let calldata_floor = 21_000u64.saturating_add(
            data.iter()
                .map(|byte| if *byte == 0 { 4u64 } else { 16u64 })
                .sum::<u64>(),
        );
        let deployment_floor = if to_pk.is_none() && !data.is_empty() {
            let init_code_len = data.len() as u64;
            let init_code_words = init_code_len.saturating_add(31) / 32;
            Some(
                21_000u64
                    .saturating_add(32_000)
                    .saturating_add(init_code_words.saturating_mul(2))
                    // Use init-code length as a conservative proxy for code deposit cost.
                    .saturating_add(init_code_len.saturating_mul(200)),
            )
        } else {
            None
        };

        // Build the simulation block context AT THE CANONICAL TIP (CBF-S1 WP-2).
        // The previous wall-clock timestamp + implicit height 0 meant a gas
        // estimate could take a different branch than the real transaction will
        // (any `block.number`-dependent path), under-estimating and stranding the
        // user's tx out-of-gas.
        let (sim_height, sim_timestamp) = simulation_block_context(&storage_estimate);
        let blk = citrate_consensus::types::BlockBuilder::new()
            .height(sim_height)
            .timestamp(sim_timestamp)
            .base_fee_per_gas(1_000_000_000)
            .build_unhashed();

        // For gas estimation, use sender's current nonce to pass nonce validation
        let sender_addr = citrate_execution::address_utils::normalize_address(&from_pk);
        let sender_nonce = exec.get_canonical_account(&sender_addr).nonce; // SRP-S4 WP-2.2: non-warming committed read

        // PIL-47b: capture whether this is a contract call before `data`
        // gets moved into the pseudo-transaction. Needed below for the
        // SSTORE-refund-aware buffer logic on the estimate result.
        let data_is_empty = data.is_empty();

        // Create a pseudo-transaction for estimation
        let mut tx = citrate_consensus::types::Transaction {
            hash: citrate_consensus::types::Hash::default(),
            nonce: sender_nonce,
            from: from_pk,
            to: to_pk,
            value: value_u128,
            gas_limit,
            gas_price: 1, // Minimal gas price for estimation
            data,
            signature: Signature::new([0u8; 64]),
            tx_type: None,
            ..Default::default()
        };

        // Determine transaction type from data
        tx.determine_type();

        // Simulate without persisting state — avoids race condition where
        // the block producer could persist the inflated balance to RocksDB.
        // CHAIN-B-D002: bound the call by a wall-clock deadline in addition to
        // the gas cap, so a single request cannot occupy an RPC worker forever.
        let res = match block_on(tokio::time::timeout(
            RPC_CALL_TIMEOUT,
            exec.simulate_rpc_call(&blk, &tx, &overrides),
        )) {
            Ok(r) => r,
            Err(_) => {
                return Err(jsonrpc_core::Error {
                    code: jsonrpc_core::ErrorCode::ServerError(-32000),
                    message: format!(
                        "call exceeded the {}s execution deadline",
                        RPC_CALL_TIMEOUT.as_secs()
                    ),
                    data: None,
                });
            }
        };

        match res {
            Ok(receipt) => {
                // R2-RES-04 side-effect guard: since a failed tx's receipt now
                // reports the full charged `gas_limit` (not the gas actually
                // consumed), a reverting simulation would otherwise make the
                // estimate below balloon to the whole simulation limit
                // (e.g. 30M for a 15M-default sim). A wallet trusting that would
                // submit a max-gas tx and burn `gas_limit * gas_price` on the
                // revert, and low-balance senders would be refused at admission.
                // Mirror `eth_call`: surface a reverting/failed simulation as a
                // JSON-RPC "execution reverted" error instead of a gas number.
                // Only a SUCCESSFUL simulation yields an estimate.
                if !receipt.status {
                    return Err(execution_reverted(receipt.revert_reason.as_deref()));
                }
                // PIL-47b: `simulate_transaction` returns the *net*
                // gas_used after EIP-2200 SSTORE refunds. The REAL tx
                // front-loads the gross SSTORE charge (up to ~42k for a
                // cold-slot write) before any refunds apply, so a tx
                // whose gas-limit equals the net estimate hits OOG before
                // reaching the SSTORE — observed in the wild as
                // `updateProviderStatus(true→false)` returning
                // `status=0, gasUsed=700` with a 10%-buffered estimate.
                //
                // For any state-mutating call (`!data.is_empty()` and
                // `to_pk.is_some()`), we need enough headroom upfront for
                // the worst-case un-refunded SSTORE plus the cold-access
                // surcharge. Doubling the simulated net cost is the
                // simplest formula that covers all SSTORE refund cases
                // without a binary-search re-simulation loop; the cost
                // is just a slightly inflated gas-limit on the tx (the
                // EVM still bills only what was actually used).
                //
                // Simple transfers and pure view calls keep the tight
                // +10% margin so block-gas-budgeting stays useful for
                // ordinary value sends.
                let is_state_mutating_call = to_pk.is_some() && !data_is_empty;
                let gas_with_buffer = if is_state_mutating_call {
                    receipt
                        .gas_used
                        .saturating_mul(2)
                        .max(receipt.gas_used.saturating_add(50_000))
                } else {
                    receipt.gas_used.saturating_add(receipt.gas_used / 10)
                };
                let final_gas = gas_with_buffer
                    .max(calldata_floor)
                    .max(deployment_floor.unwrap_or(21_000));
                Ok(Value::String(format!("0x{:x}", final_gas)))
            }
            Err(_) => {
                let fallback_gas = deployment_floor.unwrap_or(calldata_floor.max(21_000));
                Ok(Value::String(format!("0x{:x}", fallback_gas)))
            }
        }
    });

    // eth_feeHistory - Get fee history for EIP-1559
    let storage_fee = storage.clone();
    let finalized_fee = finalized.clone();
    io_handler.add_sync_method("eth_feeHistory", move |params: Params| {
        // Parse params: [blockCount, newestBlock, rewardPercentiles]
        let params: Vec<Value> = match params.parse() {
            Ok(p) => p,
            Err(_) => {
                // Return default if no params
                return Ok(json!({
                    "oldestBlock": "0x1",
                    "reward": [],
                    "baseFeePerGas": ["0x3b9aca00"],
                    "gasUsedRatio": []
                }));
            }
        };

        // Parse block count (default 1)
        let block_count: u64 = params
            .first()
            .and_then(|v| v.as_str())
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(1)
            .min(FEE_HISTORY_MAX_BLOCKS);

        // PBA-L1a-002: validate `rewardPercentiles` before touching storage,
        // and charge the method budget in proportion to the response it can
        // produce (blocks x (1 + percentiles)).
        let percentiles = parse_reward_percentiles(params.get(2))?;
        crate::rate_limit::check_method_budget(fee_history_cost(block_count, percentiles.len()))?;

        // PBA-L1a-020: `blockCount = 0` used to reach `block_count - 1` and
        // underflow (panic under overflow-checks). geth answers an empty history.
        if block_count == 0 {
            return Ok(json!({
                "oldestBlock": "0x0",
                "reward": [],
                "baseFeePerGas": [],
                "gasUsedRatio": []
            }));
        }

        // Determine the newest block of the requested window. `newestBlock`
        // (arg(&params, 1)) is a block tag; the finality Stage 0 state-read tag work
        // honours `finalized`/`safe` here by anchoring the window at the
        // finalized height. Fee history reads persisted block headers, so this
        // is a real historical read (not latest state mislabelled as finalized).
        // Any other value keeps the prior behaviour of ending the window at the
        // latest committed height.
        let api = ChainApi::new(storage_fee.clone());
        let committed_height = block_on(api.get_height()).unwrap_or_default();
        // A window ending at `finalized`/`safe` is read along the CERTIFIED
        // CHAIN: every height at or below the certified height comes from the
        // selected-parent ancestry of the certified block (`range_block_hashes`),
        // never from the height index, which may hold a sibling at any of them.
        let newest_tag = params.get(1).and_then(|v| v.as_str());
        let (current_height, window_anchor) = if is_finality_tag(newest_tag) {
            let anchor = finalized_fee.resolve(&storage_fee);
            (anchor.height.min(committed_height), Some(anchor))
        } else {
            (committed_height, None)
        };

        if current_height == 0 {
            return Ok(json!({
                "oldestBlock": "0x0",
                "reward": [],
                "baseFeePerGas": ["0x3b9aca00"],
                "gasUsedRatio": []
            }));
        }

        // Calculate start height
        // block_count >= 1 (the zero case returned above).
        let start_height = current_height.saturating_sub(block_count.saturating_sub(1));

        // The block read at each height of the window. A height the certified
        // chain steps over has none and gets the empty-slot defaults below.
        let window: std::collections::HashMap<u64, Hash> =
            range_block_hashes(&storage_fee, window_anchor, start_height, current_height)
                .map_err(range_read_error)?
                .into_iter()
                .collect();

        // Collect fee data from blocks
        let mut base_fees: Vec<String> = Vec::new();
        let mut gas_used_ratios: Vec<f64> = Vec::new();
        let mut rewards: Vec<Vec<String>> = Vec::new();

        for height in start_height..=current_height {
            if let Some(block_hash) = window.get(&height).copied() {
                // Get block data
                if let Ok(Some(block)) = storage_fee.blocks.get_block(&block_hash) {
                    // Use persisted gas_used and gas_limit from block header (EIP-1559 fields)
                    // These are set during block building and represent actual execution results
                    let block_gas_limit = if block.header.gas_limit > 0 {
                        block.header.gas_limit
                    } else {
                        30_000_000 // Default 30M for older blocks without this field
                    };

                    let total_gas_used = if block.header.gas_used > 0 {
                        // Use persisted gas_used from block header (best source)
                        block.header.gas_used
                    } else {
                        // Fallback: calculate from receipts or estimate
                        let mut gas_from_receipts: u64 = 0;
                        let mut has_receipt_data = false;

                        for tx in &block.transactions {
                            if let Ok(Some(receipt)) =
                                storage_fee.transactions.get_receipt(&tx.hash)
                            {
                                gas_from_receipts =
                                    gas_from_receipts.saturating_add(receipt.gas_used);
                                has_receipt_data = true;
                            }
                        }

                        if has_receipt_data {
                            gas_from_receipts
                        } else {
                            // Last resort: estimate from transactions
                            block
                                .transactions
                                .iter()
                                .map(|tx| {
                                    if tx.to.is_none() {
                                        tx.gas_limit.min(100_000) // Contract creation
                                    } else if tx.data.is_empty() {
                                        21000 // Simple transfer
                                    } else {
                                        tx.gas_limit.min(50_000) // Contract call
                                    }
                                })
                                .sum()
                        }
                    };

                    let gas_ratio = total_gas_used as f64 / block_gas_limit as f64;
                    gas_used_ratios.push(gas_ratio.min(1.0));

                    // Use persisted base_fee_per_gas from block header (EIP-1559)
                    let base_fee = if block.header.base_fee_per_gas > 0 {
                        // Use the persisted value (best source - set during block building)
                        block.header.base_fee_per_gas
                    } else {
                        // Fallback: calculate from block fullness (older blocks)
                        let target_gas = block_gas_limit / 2;
                        if total_gas_used > target_gas {
                            let delta = total_gas_used.saturating_sub(target_gas);
                            1_000_000_000_u64.saturating_add(
                                (delta as f64 / target_gas as f64 * 125_000_000.0) as u64,
                            )
                        } else {
                            let delta = target_gas.saturating_sub(total_gas_used);
                            1_000_000_000_u64.saturating_sub(
                                (delta as f64 / target_gas as f64 * 125_000_000.0) as u64,
                            )
                        }
                        .max(1_000_000_000)
                    };
                    base_fees.push(format!("0x{:x}", base_fee));

                    // Calculate reward percentiles from transactions (priority fees)
                    // For legacy transactions, tip = gas_price - base_fee
                    if !percentiles.is_empty() && !block.transactions.is_empty() {
                        let mut tips: Vec<u64> = block
                            .transactions
                            .iter()
                            .map(|tx| tx.gas_price.saturating_sub(base_fee))
                            .collect();
                        tips.sort();

                        let mut block_rewards: Vec<String> = Vec::new();
                        for pct in &percentiles {
                            // tips is non-empty here.
                            let idx = ((pct / 100.0) * tips.len().saturating_sub(1) as f64).floor()
                                as usize;
                            let tip = tips.get(idx).copied().unwrap_or(0);
                            block_rewards.push(format!("0x{:x}", tip));
                        }
                        rewards.push(block_rewards);
                    } else {
                        // EIP-1559 / execution-apis: one reward per requested
                        // percentile; an empty block's rewards are all zero.
                        rewards.push(zero_rewards(percentiles.len()));
                    }
                } else {
                    // Block not found, use defaults
                    base_fees.push("0x3b9aca00".to_string()); // 1 gwei
                    gas_used_ratios.push(0.0);
                    rewards.push(zero_rewards(percentiles.len()));
                }
            } else {
                // No block at height, use defaults
                base_fees.push("0x3b9aca00".to_string());
                gas_used_ratios.push(0.0);
                rewards.push(zero_rewards(percentiles.len()));
            }
        }

        // Add one more base fee for the next block
        base_fees.push(
            base_fees
                .last()
                .cloned()
                .unwrap_or_else(|| "0x3b9aca00".to_string()),
        );

        Ok(json!({
            "oldestBlock": format!("0x{:x}", start_height),
            "reward": rewards,
            "baseFeePerGas": base_fees,
            "gasUsedRatio": gas_used_ratios
        }))
    });

    // eth_maxPriorityFeePerGas - Get max priority fee
    io_handler.add_sync_method("eth_maxPriorityFeePerGas", move |_params: Params| {
        // Return 1 gwei max priority fee
        Ok(Value::String("0x3b9aca00".to_string()))
    });

    // The executed-chain resolver (and its settled-checkpoint cache), shared by
    // eth_getLogs and citrate_isExecuted so both answer from the same walk.
    let executed_chain = Arc::new(crate::canonical_logs::ExecutedChainIndex::new());

    // citrate_isExecuted - Whether a block hash is on the persisted applied
    // (executed selected-parent) chain eth_getLogs serves:
    // {"executed": bool, "number": "0x…" | null}. eth_getBlockByHash serves any
    // stored block, including ones a reorg abandoned, so it only proves storage.
    let storage_is_exec = storage.clone();
    let executed_chain_is_exec = executed_chain.clone();
    io_handler.add_sync_method(
        crate::canonical_logs::IS_EXECUTED_METHOD,
        move |params: Params| {
            // Walks up to SETTLED_DEPTH + CHECKPOINT_STRIDE headers: priced like eth_getLogs.
            crate::rate_limit::check_method_budget(10)?;
            let params: Vec<Value> = match params {
                Params::None => Vec::new(),
                p => p
                    .parse()
                    .map_err(|e| jsonrpc_core::Error::invalid_params(e.to_string()))?,
            };
            crate::canonical_logs::is_executed_json(
                &executed_chain_is_exec,
                &storage_is_exec,
                &params,
            )
        },
    );

    // eth_getLogs - Get logs matching filter criteria
    let storage_logs = storage.clone();
    let finalized_logs = finalized.clone();
    let executed_chain_logs = executed_chain.clone();
    let legacy_clamp_logs = crate::canonical_logs::legacy_clamp_from_env();
    io_handler.add_sync_method("eth_getLogs", move |params: Params| {
        // WP-I.4: eth_getLogs costs 10 budget units
        crate::rate_limit::check_method_budget(10)?;

        let params: Vec<Value> = match params.parse() {
            Ok(p) => p,
            Err(e) => return Err(jsonrpc_core::Error::invalid_params(e.to_string())),
        };

        if params.is_empty() {
            return Err(jsonrpc_core::Error::invalid_params("Missing filter object"));
        }

        let filter = &arg(&params, 0);
        // PBA-L1a-010: bound the criteria before parsing or retaining them.
        crate::filter::validate_log_filter_criteria(filter)
            .map_err(jsonrpc_core::Error::invalid_params)?;

        // ONE read of the tip the walk follows; `latest`/`pending` resolve to
        // its height, never to the stored-header height (which can be ahead of
        // execution and put `latest..latest` above every executed block).
        let tip = crate::canonical_logs::log_tip(&storage_logs).map_err(|e| e.to_rpc_error())?;
        let current_height = tip.map_or(0, |(_, h)| h);
        // A finality-tag bound resolves to the verified anchor: its HEIGHT
        // bounds the range, and its HASH (Enforced mode) names the certified
        // chain that heights at or below it are read from.
        let anchor = finality_range_anchor(filter, &finalized_logs, &storage_logs);
        let finalized = anchor.map_or(0, |a| a.height);
        let (from_block, to_block, criteria) = parse_log_filter(filter, current_height, finalized)?;

        // Over the range limit is a -32005 error, not a silent clamp (a clamped
        // answer reads as "no logs after fromBlock+1000"); the legacy clamp is
        // an operator opt-in (`canonical_logs::LEGACY_CLAMP_ENV`).
        let read = read_executed_logs(
            "eth_getLogs",
            &storage_logs,
            &executed_chain_logs,
            Ok(tip),
            LogRead {
                from: from_block,
                to: to_block,
                after: None,
                range: LogRange::Query {
                    legacy_clamp: legacy_clamp_logs,
                },
                receipts: ReceiptPolicy::SkipMissing,
                anchor,
            },
            &criteria,
        )?;
        Ok(Value::Array(read.logs))
    });

    // citrate_getLogs - eth_getLogs plus `through`, the executed block the
    // answer is complete through, both from ONE read of the applied tip. With
    // `afterBlockHash` (the caller's previous `through`) the range must sit on
    // a chain holding it at fromBlock-1, else -32001. A transaction with no
    // receipt for its executed block is a retryable -32002, never an answer
    // that claims completeness. See core/api/README.md, "Log scanner protocol".
    let storage_clogs = storage.clone();
    let finalized_clogs = finalized.clone();
    let executed_chain_clogs = executed_chain.clone();
    io_handler.add_sync_method(
        crate::canonical_logs::GET_LOGS_METHOD,
        move |params: Params| {
            // The same walk and per-block reads as eth_getLogs.
            crate::rate_limit::check_method_budget(10)?;
            let params: Vec<Value> = match params {
                Params::None => Vec::new(),
                p => p
                    .parse()
                    .map_err(|e| jsonrpc_core::Error::invalid_params(e.to_string()))?,
            };
            let filter = arg(&params, 0);
            if !filter.is_object() {
                return Err(jsonrpc_core::Error::invalid_params(format!(
                    "{}: expected params [filter]",
                    crate::canonical_logs::GET_LOGS_METHOD
                )));
            }
            crate::filter::validate_log_filter_criteria(filter)
                .map_err(jsonrpc_core::Error::invalid_params)?;
            // ONE read of the executed head: `latest`/`pending` resolve to it
            // and the walk follows it, so `latest..latest` is never above the
            // tip served. A missing tip is reported after the params check.
            let head = crate::canonical_logs::executed_head(&storage_clogs);
            let current_height = head.as_ref().map_or(0, |(_, h)| *h);
            let anchor = finality_range_anchor(filter, &finalized_clogs, &storage_clogs);
            let finalized = anchor.map_or(0, |a| a.height);
            let (from_block, to_block, criteria) =
                parse_log_filter(filter, current_height, finalized)?;
            let after = match filter.get("afterBlockHash") {
                None | Some(Value::Null) => None,
                Some(v) => {
                    if from_block == 0 {
                        return Err(jsonrpc_core::Error::invalid_params(format!(
                            "{}: afterBlockHash needs fromBlock >= 1",
                            crate::canonical_logs::GET_LOGS_METHOD
                        )));
                    }
                    Some(crate::canonical_logs::parse_block_hash_for(
                        crate::canonical_logs::GET_LOGS_METHOD,
                        Some(v),
                    )?)
                }
            };
            // Never the legacy clamp: a clamped range is not complete through
            // its toBlock. A missing tip is reported after the range check.
            let head = head
                .map(Some)
                .map_err(|m| crate::canonical_logs::LogIndexError::Unavailable(m).to_rpc_error());
            let read = read_executed_logs(
                crate::canonical_logs::GET_LOGS_METHOD,
                &storage_clogs,
                &executed_chain_clogs,
                head,
                LogRead {
                    from: from_block,
                    to: to_block,
                    after: after.as_ref(),
                    range: LogRange::Query {
                        legacy_clamp: false,
                    },
                    receipts: ReceiptPolicy::RequireAll,
                    anchor,
                },
                &criteria,
            )?;
            let through = read
                .through
                .map(|(n, h)| crate::canonical_logs::block_ref_json(n, &h))
                .unwrap_or(Value::Null);
            Ok(json!({ "logs": read.logs, "through": through }))
        },
    );

    // eth_newFilter - Create a new log filter
    let storage_new_filter = storage.clone();
    let finalized_new_filter = finalized.clone();
    let filter_registry_new = filter_registry.clone();
    io_handler.add_sync_method("eth_newFilter", move |params: Params| {
        let params: Vec<Value> = match params.parse() {
            Ok(p) => p,
            Err(e) => return Err(jsonrpc_core::Error::invalid_params(e.to_string())),
        };

        if params.is_empty() {
            return Err(jsonrpc_core::Error::invalid_params("Missing filter object"));
        }

        let filter = &arg(&params, 0);
        // PBA-L1a-010: bound the criteria before parsing or retaining them.
        crate::filter::validate_log_filter_criteria(filter)
            .map_err(jsonrpc_core::Error::invalid_params)?;
        // `latest` (and the first poll's start) is the applied tip the filter's
        // log reads walk, not the stored-header height (see `log_tip`).
        let current_height = crate::canonical_logs::log_tip(&storage_new_filter)
            .map_err(|e| e.to_rpc_error())?
            .map_or(0, |(_, h)| h);
        // Anchor resolved once, at creation (see eth_getLogs); the filter keeps
        // it so its range reads follow the certified chain.
        let anchor = finality_range_anchor(filter, &finalized_new_filter, &storage_new_filter);
        let finalized = anchor.map_or(0, |a| a.height);

        // Parse fromBlock (None on absent/unrecognised, unchanged; adds finalized/safe).
        let from_block = resolve_block_tag(
            filter.get("fromBlock").and_then(|v| v.as_str()),
            current_height,
            finalized,
        );

        // Parse toBlock (None on absent/unrecognised, unchanged; adds finalized/safe).
        let to_block = resolve_block_tag(
            filter.get("toBlock").and_then(|v| v.as_str()),
            current_height,
            finalized,
        );

        // Parse address filter
        let addresses: Vec<Address> = match filter.get("address") {
            Some(Value::String(addr_str)) => {
                let addr_hex = addr_str.trim_start_matches("0x");
                if let Ok(bytes) = hex::decode(addr_hex) {
                    if bytes.len() == 20 {
                        let mut arr = [0u8; 20];
                        arr.copy_from_slice(&bytes);
                        vec![Address(arr)]
                    } else {
                        vec![]
                    }
                } else {
                    vec![]
                }
            }
            Some(Value::Array(addrs)) => addrs
                .iter()
                .filter_map(|v| v.as_str())
                .filter_map(|addr_str| {
                    let addr_hex = addr_str.trim_start_matches("0x");
                    hex::decode(addr_hex).ok().and_then(|bytes| {
                        if bytes.len() == 20 {
                            let mut arr = [0u8; 20];
                            arr.copy_from_slice(&bytes);
                            Some(Address(arr))
                        } else {
                            None
                        }
                    })
                })
                .collect(),
            _ => vec![],
        };

        // Parse topics filter
        let topics: Vec<Option<Vec<Hash>>> = match filter.get("topics") {
            Some(Value::Array(topics)) => topics
                .iter()
                .map(|topic_entry| match topic_entry {
                    Value::Null => None,
                    Value::String(hash_str) => {
                        let hash_hex = hash_str.trim_start_matches("0x");
                        hex::decode(hash_hex).ok().and_then(|bytes| {
                            if bytes.len() == 32 {
                                let mut arr = [0u8; 32];
                                arr.copy_from_slice(&bytes);
                                Some(vec![Hash::new(arr)])
                            } else {
                                None
                            }
                        })
                    }
                    Value::Array(hashes) => {
                        let parsed: Vec<Hash> = hashes
                            .iter()
                            .filter_map(|v| v.as_str())
                            .filter_map(|hash_str| {
                                let hash_hex = hash_str.trim_start_matches("0x");
                                hex::decode(hash_hex).ok().and_then(|bytes| {
                                    if bytes.len() == 32 {
                                        let mut arr = [0u8; 32];
                                        arr.copy_from_slice(&bytes);
                                        Some(Hash::new(arr))
                                    } else {
                                        None
                                    }
                                })
                            })
                            .collect();
                        if parsed.is_empty() {
                            None
                        } else {
                            Some(parsed)
                        }
                    }
                    _ => None,
                })
                .collect(),
            _ => vec![],
        };

        let filter_id = filter_registry_new
            .new_log_filter_anchored(
                from_block,
                to_block,
                addresses,
                topics,
                current_height,
                anchor,
            )
            .ok_or_else(|| jsonrpc_core::Error {
                // CHAIN-B-D003: registry at capacity — refuse rather than grow.
                code: jsonrpc_core::ErrorCode::ServerError(-32005),
                message: "filter limit reached".to_string(),
                data: None,
            })?;

        Ok(Value::String(format!("0x{:x}", filter_id)))
    });

    // eth_newBlockFilter - Create a new block filter
    let storage_block_filter = storage.clone();
    let filter_registry_block = filter_registry.clone();
    io_handler.add_sync_method("eth_newBlockFilter", move |_params: Params| {
        let current_height = storage_block_filter.blocks.get_latest_height().unwrap_or(0);
        let filter_id = filter_registry_block
            .new_block_filter(current_height)
            .ok_or_else(|| jsonrpc_core::Error {
                code: jsonrpc_core::ErrorCode::ServerError(-32005),
                message: "filter limit reached".to_string(),
                data: None,
            })?;
        Ok(Value::String(format!("0x{:x}", filter_id)))
    });

    // eth_newPendingTransactionFilter - Create a new pending transaction filter
    let filter_registry_pending = filter_registry.clone();
    io_handler.add_sync_method("eth_newPendingTransactionFilter", move |_params: Params| {
        let filter_id = filter_registry_pending
            .new_pending_transaction_filter()
            .ok_or_else(|| jsonrpc_core::Error {
                code: jsonrpc_core::ErrorCode::ServerError(-32005),
                message: "filter limit reached".to_string(),
                data: None,
            })?;
        Ok(Value::String(format!("0x{:x}", filter_id)))
    });

    // eth_uninstallFilter - Remove a filter
    let filter_registry_uninstall = filter_registry.clone();
    io_handler.add_sync_method("eth_uninstallFilter", move |params: Params| {
        let params: Vec<Value> = match params.parse() {
            Ok(p) => p,
            Err(e) => return Err(jsonrpc_core::Error::invalid_params(e.to_string())),
        };

        if params.is_empty() {
            return Err(jsonrpc_core::Error::invalid_params("Missing filter ID"));
        }

        let filter_id = match arg(&params, 0).as_str() {
            Some(hex_str) => {
                let hex = hex_str.trim_start_matches("0x");
                u64::from_str_radix(hex, 16).map_err(|_| {
                    jsonrpc_core::Error::invalid_params(format!(
                        "Invalid hex filter ID: {}",
                        hex_str
                    ))
                })?
            }
            None => return Err(jsonrpc_core::Error::invalid_params("Invalid filter ID")),
        };

        let removed = filter_registry_uninstall.uninstall_filter(filter_id);
        Ok(Value::Bool(removed))
    });

    // eth_getFilterChanges - Get changes since last poll
    let storage_filter_changes = storage.clone();
    let filter_registry_changes = filter_registry.clone();
    let executed_chain_changes = executed_chain.clone();
    io_handler.add_sync_method("eth_getFilterChanges", move |params: Params| {
        let params: Vec<Value> = match params.parse() {
            Ok(p) => p,
            Err(e) => return Err(jsonrpc_core::Error::invalid_params(e.to_string())),
        };

        if params.is_empty() {
            return Err(jsonrpc_core::Error::invalid_params("Missing filter ID"));
        }

        let filter_id = match arg(&params, 0).as_str() {
            Some(hex_str) => {
                let hex = hex_str.trim_start_matches("0x");
                u64::from_str_radix(hex, 16).map_err(|_| {
                    jsonrpc_core::Error::invalid_params(format!(
                        "Invalid hex filter ID: {}",
                        hex_str
                    ))
                })?
            }
            None => return Err(jsonrpc_core::Error::invalid_params("Invalid filter ID")),
        };

        let filter = match filter_registry_changes.get_filter(filter_id) {
            Some(f) => f,
            None => {
                return Err(jsonrpc_core::Error {
                    code: jsonrpc_core::ErrorCode::InvalidRequest,
                    message: "Filter not found".to_string(),
                    data: None,
                })
            }
        };

        let last_poll_block = filter.last_poll_block;

        match filter.filter_type {
            FilterType::Block => {
                // A block filter announces stored blocks, named by the executed chain
                // at and below the applied tip (chain#421).
                let current_height = storage_filter_changes
                    .blocks
                    .get_latest_height()
                    .unwrap_or(0);
                // Return new block hashes since last poll
                let mut block_hashes = Vec::new();
                for height in last_poll_block.saturating_add(1)..=current_height {
                    if let Ok(Some(hash)) = storage_filter_changes
                        .blocks
                        .get_canonical_block_by_height(height)
                    {
                        block_hashes
                            .push(Value::String(format!("0x{}", hex::encode(hash.as_bytes()))));
                    }
                }
                filter_registry_changes.update_last_poll_block(filter_id, current_height);
                Ok(Value::Array(block_hashes))
            }
            FilterType::PendingTransaction => {
                // For pending transactions, we'd need to track which ones are new
                // This is a simplified implementation that returns empty array
                Ok(Value::Array(vec![]))
            }
            FilterType::Log {
                from_block,
                to_block,
                ref addresses,
                ref topics,
                finalized_anchor,
            } => {
                // Logs come from the EXECUTED chain of ONE read of the applied
                // tip, like eth_getLogs; the height index can name a sibling
                // whose transactions never executed, and the stored-header
                // height can be ahead of execution.
                let Some((tip_hash, tip_height)) =
                    crate::canonical_logs::log_tip(&storage_filter_changes)
                        .map_err(|e| e.to_rpc_error())?
                else {
                    return Ok(Value::Array(vec![]));
                };
                // Next unseen height, but never below the filter's fromBlock
                // (a tip that jumps past fromBlock between polls must not skip
                // the heights from fromBlock up to the jump).
                let start = last_poll_block
                    .saturating_add(1)
                    .max(from_block.unwrap_or(0));
                let end = to_block.map_or(tip_height, |t| t.min(tip_height));
                if start > end {
                    // Nothing new (or the tip rewound below the last poll):
                    // keep the poll position, so nothing is re-sent or skipped.
                    return Ok(Value::Array(vec![]));
                }
                let criteria = LogCriteria {
                    addresses: addresses.clone(),
                    topics: topics.clone(),
                };
                // One window per poll; the rest is served by the next poll. A
                // block in the window without its receipts (the producer
                // commits the tip just before it writes them) is a retryable
                // -32002 and the filter does not move, so the next poll reads
                // the same window again instead of skipping that block.
                let read = read_executed_logs(
                    "eth_getFilterChanges",
                    &storage_filter_changes,
                    &executed_chain_changes,
                    Ok(Some((tip_hash, tip_height))),
                    LogRead {
                        from: start,
                        to: end,
                        after: None,
                        range: LogRange::Poll,
                        receipts: ReceiptPolicy::RequireAll,
                        anchor: finalized_anchor,
                    },
                    &criteria,
                )?;
                filter_registry_changes.update_last_poll_block(filter_id, read.to);
                Ok(Value::Array(read.logs))
            }
        }
    });

    // eth_getFilterLogs - Get all logs matching filter (for log filters only)
    let storage_filter_logs = storage.clone();
    let filter_registry_logs = filter_registry.clone();
    let executed_chain_filter_logs = executed_chain.clone();
    let legacy_clamp_filter_logs = legacy_clamp_logs;
    io_handler.add_sync_method("eth_getFilterLogs", move |params: Params| {
        let params: Vec<Value> = match params.parse() {
            Ok(p) => p,
            Err(e) => return Err(jsonrpc_core::Error::invalid_params(e.to_string())),
        };

        if params.is_empty() {
            return Err(jsonrpc_core::Error::invalid_params("Missing filter ID"));
        }

        let filter_id = match arg(&params, 0).as_str() {
            Some(hex_str) => {
                let hex = hex_str.trim_start_matches("0x");
                u64::from_str_radix(hex, 16).map_err(|_| {
                    jsonrpc_core::Error::invalid_params(format!(
                        "Invalid hex filter ID: {}",
                        hex_str
                    ))
                })?
            }
            None => return Err(jsonrpc_core::Error::invalid_params("Invalid filter ID")),
        };

        let filter = match filter_registry_logs.get_filter(filter_id) {
            Some(f) => f,
            None => {
                return Err(jsonrpc_core::Error {
                    code: jsonrpc_core::ErrorCode::InvalidRequest,
                    message: "Filter not found".to_string(),
                    data: None,
                })
            }
        };

        match filter.filter_type {
            FilterType::Log {
                from_block,
                to_block,
                ref addresses,
                ref topics,
                finalized_anchor,
            } => {
                // The executed chain of ONE read of the applied tip, as in
                // eth_getLogs and eth_getFilterChanges.
                let Some((tip_hash, tip_height)) =
                    crate::canonical_logs::log_tip(&storage_filter_logs)
                        .map_err(|e| e.to_rpc_error())?
                else {
                    return Ok(Value::Array(vec![]));
                };
                let effective_from = from_block.unwrap_or(0);
                let effective_to = to_block.unwrap_or(tip_height).min(tip_height);
                let criteria = LogCriteria {
                    addresses: addresses.clone(),
                    topics: topics.clone(),
                };
                // The same range limit and receipt rule as eth_getLogs: wider
                // than the limit is -32005, never a truncated list.
                let read = read_executed_logs(
                    "eth_getFilterLogs",
                    &storage_filter_logs,
                    &executed_chain_filter_logs,
                    Ok(Some((tip_hash, tip_height))),
                    LogRead {
                        from: effective_from,
                        to: effective_to,
                        after: None,
                        range: LogRange::Query {
                            legacy_clamp: legacy_clamp_filter_logs,
                        },
                        receipts: ReceiptPolicy::SkipMissing,
                        anchor: finalized_anchor,
                    },
                    &criteria,
                )?;
                Ok(Value::Array(read.logs))
            }
            _ => Err(jsonrpc_core::Error {
                code: jsonrpc_core::ErrorCode::InvalidRequest,
                message: "eth_getFilterLogs only works with log filters".to_string(),
                data: None,
            }),
        }
    });

    // citrate_getMempoolSnapshot - Get bounded pending transaction summaries
    //
    // RM-B1 / WP-C1.1 (audit H-API-01): operator-auth gated. Pre-fix
    // any unauthenticated caller could dump the full mempool — sender,
    // target, value, calldata, gas price — enabling generalised front-
    // running and deanonymisation. Post-fix the method requires the
    // same `operator_token` that `setOperator` etc. require, gated by
    // `CITRATE_OPERATOR_TOKEN`. Without that env var set, the endpoint
    // is fail-closed (returns 401-equivalent JSON-RPC error). WP-J1.7
    // additionally routes the response through the bounded/redacted
    // pending-summary path so operator requests cannot produce an
    // unbounded calldata dump.
    let mempool_snapshot = mempool.clone();
    io_handler.add_sync_method("citrate_getMempoolSnapshot", move |params: Params| {
        // Parse params as an object for the operator_token field.
        let params_map = match params {
            Params::Map(map) => map,
            Params::None => serde_json::Map::new(),
            Params::Array(arr) => {
                // Some clients send `params: [{ "operator_token": "..." }]`.
                // Accept the first object element if present.
                if let Some(serde_json::Value::Object(map)) = arr.into_iter().next() {
                    map
                } else {
                    serde_json::Map::new()
                }
            }
        };

        // H-API-01 fix: operator-auth gate.
        crate::server::require_operator_auth(&params_map)?;

        let query = PendingQuery::from_params_map(&params_map)?;
        let api = MempoolApi::new(mempool_snapshot.clone());
        match block_on(api.get_pending(query)) {
            Ok(snapshot) => Ok(serde_json::to_value(snapshot).unwrap_or(Value::Null)),
            Err(err) => Err(err.into()),
        }
    });

    // citrate_getTransactionStatus - Check if transaction is in mempool or mined
    let mempool_status = mempool.clone();
    let storage_status = storage.clone();
    io_handler.add_sync_method("citrate_getTransactionStatus", move |params: Params| {
        let params: Vec<Value> = match params.parse() {
            Ok(p) => p,
            Err(e) => return Err(jsonrpc_core::Error::invalid_params(e.to_string())),
        };

        if params.is_empty() {
            return Err(jsonrpc_core::Error::invalid_params("Missing transaction hash"));
        }

        let tx_hash_str = match arg(&params, 0).as_str() {
            Some(s) => s,
            None => return Err(jsonrpc_core::Error::invalid_params("Invalid transaction hash")),
        };

        // Parse transaction hash
        let tx_hash_hex = tx_hash_str.trim_start_matches("0x");
        let tx_hash_bytes = match hex::decode(tx_hash_hex) {
            Ok(b) => b,
            Err(_) => return Err(jsonrpc_core::Error::invalid_params("Invalid hex format")),
        };

        if tx_hash_bytes.len() != 32 {
            return Err(jsonrpc_core::Error::invalid_params("Transaction hash must be 32 bytes"));
        }

        let mut hash_array = [0u8; 32];
        hash_array.copy_from_slice(&tx_hash_bytes);
        let tx_hash = Hash::new(hash_array);

        let mp = mempool_status.clone();
        let storage = storage_status.clone();

        // Check if transaction is mined
        if let Ok(Some(_receipt)) = storage.transactions.get_receipt(&tx_hash) {
            return Ok(json!({
                "status": "mined",
                "location": "blockchain",
                "hash": tx_hash_str
            }));
        }

        // Check if transaction is in mempool
        if let Some(tx) = block_on(mp.get_transaction(&tx_hash)) {
            let stats = block_on(mp.stats());
            return Ok(json!({
                "status": "pending",
                "location": "mempool",
                "hash": tx_hash_str,
                "nonce": tx.nonce,
                "from": format!("0x{}", hex::encode(citrate_execution::address_utils::normalize_address(&tx.from).0)),
                "gasPrice": format!("0x{:x}", tx.gas_price),
                "mempoolSize": stats.total_transactions
            }));
        }

        // Transaction not found
        Ok(json!({
            "status": "not_found",
            "location": null,
            "hash": tx_hash_str
        }))
    });

    // =========================================================================
    // PIL-12.5: Foundry / forge tooling compatibility.
    //
    // Methods that forge script, cast, hardhat, and common SDK probes
    // expect at connection time. Before this commit:
    //   * `forge script --broadcast` failed in the simulation phase with
    //     `-32601: Method not found` on eth_getStorageAt; that's how
    //     PIL-03 originally landed via `cast send` instead of forge.
    //   * Hardhat / ethers / viem startup probes emitted noisy errors
    //     for eth_accounts / eth_mining / eth_protocolVersion even
    //     though they don't actually need the result.
    //   * `cast block --index N` could not introspect tx-by-index.
    //
    // What we don't add here (intentionally):
    //   * debug_traceTransaction / debug_traceCall — heavy, requires REVM
    //     tracing wiring; tracked as a follow-up sprint.
    //   * trace_call / trace_block — Parity-style; same reasoning.
    //   * anvil_* — testnet RPC is not a dev simulator.
    //   * eth_getProof — state-proof generation needs trie wiring we
    //     don't have yet.
    // =========================================================================

    // eth_getStorageAt(address, slot, blockTag) — read a storage slot.
    //
    // forge script uses this in its simulation phase to compute state
    // diffs before broadcast. Returns a left-padded 32-byte hex value;
    // cast call decodes a `uint256` from it directly.
    //
    // Only the executed head's state is served; a tag naming any other
    // block is refused (`state_tag::require_executed_head_state`, chain#425).
    // Historical state requires pruning-point-aware storage that we don't
    // have yet.
    let storage_gsat = storage.clone();
    let executor_gsat = executor.clone();
    let finalized_gsat = finalized.clone();
    io_handler.add_sync_method("eth_getStorageAt", move |params: Params| {
        let state_api = StateApi::new(storage_gsat.clone(), executor_gsat.clone());

        let parsed: Vec<Value> = params
            .parse()
            .map_err(|e: jsonrpc_core::Error| jsonrpc_core::Error::invalid_params(e.to_string()))?;
        if parsed.len() < 2 {
            return Err(jsonrpc_core::Error::invalid_params(
                "eth_getStorageAt: expected [address, slot, blockTag]",
            ));
        }

        // finality Stage 0 state-read tag: refuse `finalized`/`safe` when the
        // finalized height is behind the tip rather than mislabel latest state.
        let tag = crate::state_tag::finality_tag_str(parsed.get(2));
        let latest_height = block_on(ChainApi::new(storage_gsat.clone()).get_height()).unwrap_or(0);
        require_serviceable_finality_tag(tag, &finalized_gsat, &storage_gsat, latest_height)?;
        // S3-7: historical slot from the undo records (historical_state).
        let read =
            crate::historical_state::resolve_state_read(parsed.get(2), &storage_gsat, state_tags)?;

        // address (required, 20 bytes)
        let addr_str = arg(&parsed, 0)
            .as_str()
            .ok_or_else(|| jsonrpc_core::Error::invalid_params("address must be a hex string"))?;
        let addr_hex = addr_str.trim_start_matches("0x");
        let addr_bytes = hex::decode(addr_hex)
            .map_err(|e| jsonrpc_core::Error::invalid_params(format!("bad address hex: {e}")))?;
        if addr_bytes.len() != 20 {
            return Err(jsonrpc_core::Error::invalid_params(
                "address must be 20 bytes",
            ));
        }
        let mut addr_arr = [0u8; 20];
        addr_arr.copy_from_slice(&addr_bytes);
        let address = Address(addr_arr);

        // slot (required, up to 32 bytes — left-pad if shorter). Foundry
        // sends both `"0x0"` and `"0x00000…0001"` interchangeably.
        let slot_str = arg(&parsed, 1)
            .as_str()
            .ok_or_else(|| jsonrpc_core::Error::invalid_params("slot must be a hex string"))?;
        let slot_hex = slot_str.trim_start_matches("0x");
        let slot_padded_hex = if slot_hex.len() % 2 == 1 {
            format!("0{slot_hex}")
        } else {
            slot_hex.to_string()
        };
        let mut slot_bytes = hex::decode(&slot_padded_hex)
            .map_err(|e| jsonrpc_core::Error::invalid_params(format!("bad slot hex: {e}")))?;
        if slot_bytes.len() > 32 {
            return Err(jsonrpc_core::Error::invalid_params(
                "slot must be ≤ 32 bytes",
            ));
        }
        // slot_bytes.len() <= 32 (checked above).
        let mut slot_key = vec![0u8; 32usize.saturating_sub(slot_bytes.len())];
        slot_key.append(&mut slot_bytes);

        // The 3rd param (blockTag) was resolved above: the executed head, or a
        // block of the applied chain below it (S3-7); anything else was refused.
        let value = match read {
            crate::historical_state::StateRead::At { hash, height } => {
                crate::rate_limit::check_method_budget(
                    crate::historical_state::HISTORICAL_POINT_READ_COST,
                )?;
                match crate::historical_state::storage_at(
                    &storage_gsat,
                    (hash, height),
                    &address,
                    &slot_key,
                ) {
                    Ok(v) => Ok(v.unwrap_or_default()),
                    Err(e) => {
                        crate::historical_state::fall_back_to_head_rule(
                            e,
                            parsed.get(2),
                            &storage_gsat,
                            state_tags,
                        )?;
                        block_on(state_api.get_storage(address, slot_key))
                    }
                }
            }
            crate::historical_state::StateRead::Head => {
                block_on(state_api.get_storage(address, slot_key))
            }
        };
        match value {
            Ok(value) => {
                // Always return left-padded 32-byte hex.
                // Left-pad the last (up to) 32 bytes.
                let tail = value
                    .get(value.len().saturating_sub(32)..)
                    .unwrap_or_default();
                let mut padded = vec![0u8; 32usize.saturating_sub(tail.len())];
                padded.extend_from_slice(tail);
                Ok(Value::String(format!("0x{}", hex::encode(padded))))
            }
            Err(_) => Ok(Value::String(format!("0x{}", "0".repeat(64)))),
        }
    });

    // eth_getBlockTransactionCountByNumber(blockTag) — uint count.
    let storage_btcbn = storage.clone();
    let finalized_btcbn = finalized.clone();
    io_handler.add_sync_method(
        "eth_getBlockTransactionCountByNumber",
        move |params: Params| {
            let api = ChainApi::new(storage_btcbn.clone());
            let parsed: Vec<Value> = params.parse().map_err(|e: jsonrpc_core::Error| {
                jsonrpc_core::Error::invalid_params(e.to_string())
            })?;
            if parsed.is_empty() {
                return Err(jsonrpc_core::Error::invalid_params("missing block tag"));
            }
            let current = block_on(api.get_height()).unwrap_or(0);
            let tag = arg(&parsed, 0).as_str();
            let anchor = anchor_for(tag, &finalized_btcbn, &storage_btcbn);
            let block_id = match resolve_block_id(tag, current, anchor) {
                Some(id) => id,
                None => return Err(jsonrpc_core::Error::invalid_params("bad block tag")),
            };
            match block_on(api.get_block(block_id)) {
                Ok(block) => Ok(Value::String(format!("0x{:x}", block.transactions.len()))),
                Err(_) => Ok(Value::Null),
            }
        },
    );

    // eth_getBlockTransactionCountByHash(blockHash) — uint count.
    let storage_btcbh = storage.clone();
    io_handler.add_sync_method(
        "eth_getBlockTransactionCountByHash",
        move |params: Params| {
            let api = ChainApi::new(storage_btcbh.clone());
            let parsed: Vec<Value> = params.parse().map_err(|e: jsonrpc_core::Error| {
                jsonrpc_core::Error::invalid_params(e.to_string())
            })?;
            if parsed.is_empty() {
                return Err(jsonrpc_core::Error::invalid_params("missing block hash"));
            }
            let hex_str = arg(&parsed, 0)
                .as_str()
                .map(|s| s.trim_start_matches("0x"))
                .ok_or_else(|| jsonrpc_core::Error::invalid_params("hash must be a string"))?;
            let bytes = hex::decode(hex_str)
                .map_err(|e| jsonrpc_core::Error::invalid_params(format!("bad hash hex: {e}")))?;
            if bytes.len() != 32 {
                return Err(jsonrpc_core::Error::invalid_params("hash must be 32 bytes"));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            let hash = Hash::new(arr);
            match block_on(api.get_block(crate::types::request::BlockId::Hash(hash))) {
                Ok(block) => Ok(Value::String(format!("0x{:x}", block.transactions.len()))),
                Err(_) => Ok(Value::Null),
            }
        },
    );

    // eth_getTransactionByBlockNumberAndIndex(blockTag, index) — full tx
    // object at position `index` of the block. Used by `cast block --index`
    // and Foundry's broadcast verification.
    let storage_tbni = storage.clone();
    let finalized_tbni = finalized.clone();
    io_handler.add_sync_method(
        "eth_getTransactionByBlockNumberAndIndex",
        move |params: Params| {
            let api = ChainApi::new(storage_tbni.clone());
            let parsed: Vec<Value> = params.parse().map_err(|e: jsonrpc_core::Error| {
                jsonrpc_core::Error::invalid_params(e.to_string())
            })?;
            if parsed.len() < 2 {
                return Err(jsonrpc_core::Error::invalid_params(
                    "expected [blockTag, index]",
                ));
            }
            let current = block_on(api.get_height()).unwrap_or(0);
            let tag = arg(&parsed, 0).as_str();
            let anchor = anchor_for(tag, &finalized_tbni, &storage_tbni);
            let block_id = match resolve_block_id(tag, current, anchor) {
                Some(id) => id,
                None => return Err(jsonrpc_core::Error::invalid_params("bad block tag")),
            };
            let idx_str = arg(&parsed, 1)
                .as_str()
                .ok_or_else(|| jsonrpc_core::Error::invalid_params("index must be hex string"))?;
            let idx = usize::from_str_radix(idx_str.trim_start_matches("0x"), 16)
                .map_err(|_| jsonrpc_core::Error::invalid_params("bad hex index"))?;
            let block = match block_on(api.get_block(block_id)) {
                Ok(b) => b,
                Err(_) => return Ok(Value::Null),
            };
            if let Some(tx) = block.transactions.get(idx) {
                Ok(json!({
                    "hash": format!("0x{}", hex::encode(tx.hash.as_bytes())),
                    "from": pubkey_hex_to_evm_address(&tx.from),
                    "to": pubkey_hex_opt_to_evm_address(tx.to.as_ref()),
                    "value": format!("0x{:x}", tx.value),
                    "gas": format!("0x{:x}", tx.gas_limit),
                    "gasPrice": format!("0x{:x}", tx.gas_price),
                    "nonce": format!("0x{:x}", tx.nonce),
                    "input": format!("0x{}", hex::encode(&tx.data)),
                    "blockHash": format!("0x{}", hex::encode(block.hash.as_bytes())),
                    "blockNumber": format!("0x{:x}", block.height),
                    "transactionIndex": format!("0x{:x}", idx),
                }))
            } else {
                Ok(Value::Null)
            }
        },
    );

    // eth_getTransactionByBlockHashAndIndex(blockHash, index) — same
    // shape, address by block hash.
    let storage_tbhi = storage.clone();
    io_handler.add_sync_method(
        "eth_getTransactionByBlockHashAndIndex",
        move |params: Params| {
            let api = ChainApi::new(storage_tbhi.clone());
            let parsed: Vec<Value> = params.parse().map_err(|e: jsonrpc_core::Error| {
                jsonrpc_core::Error::invalid_params(e.to_string())
            })?;
            if parsed.len() < 2 {
                return Err(jsonrpc_core::Error::invalid_params(
                    "expected [blockHash, index]",
                ));
            }
            let hex_str = arg(&parsed, 0)
                .as_str()
                .map(|s| s.trim_start_matches("0x"))
                .ok_or_else(|| jsonrpc_core::Error::invalid_params("hash must be a string"))?;
            let bytes = hex::decode(hex_str)
                .map_err(|e| jsonrpc_core::Error::invalid_params(format!("bad hash hex: {e}")))?;
            if bytes.len() != 32 {
                return Err(jsonrpc_core::Error::invalid_params("hash must be 32 bytes"));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            let hash = Hash::new(arr);
            let idx_str = arg(&parsed, 1)
                .as_str()
                .ok_or_else(|| jsonrpc_core::Error::invalid_params("index must be hex string"))?;
            let idx = usize::from_str_radix(idx_str.trim_start_matches("0x"), 16)
                .map_err(|_| jsonrpc_core::Error::invalid_params("bad hex index"))?;
            let block = match block_on(api.get_block(crate::types::request::BlockId::Hash(hash))) {
                Ok(b) => b,
                Err(_) => return Ok(Value::Null),
            };
            if let Some(tx) = block.transactions.get(idx) {
                Ok(json!({
                    "hash": format!("0x{}", hex::encode(tx.hash.as_bytes())),
                    "from": pubkey_hex_to_evm_address(&tx.from),
                    "to": pubkey_hex_opt_to_evm_address(tx.to.as_ref()),
                    "value": format!("0x{:x}", tx.value),
                    "gas": format!("0x{:x}", tx.gas_limit),
                    "gasPrice": format!("0x{:x}", tx.gas_price),
                    "nonce": format!("0x{:x}", tx.nonce),
                    "input": format!("0x{}", hex::encode(&tx.data)),
                    "blockHash": format!("0x{}", hex::encode(block.hash.as_bytes())),
                    "blockNumber": format!("0x{:x}", block.height),
                    "transactionIndex": format!("0x{:x}", idx),
                }))
            } else {
                Ok(Value::Null)
            }
        },
    );

    // eth_accounts — read-only RPC always returns []. Wallets that
    // expect "the node has unlocked accounts" should look elsewhere
    // (and shouldn't — partners sign client-side and submit raw).
    io_handler.add_sync_method("eth_accounts", |_params: Params| Ok(Value::Array(vec![])));

    // eth_mining — block production is internal; RPC doesn't expose it.
    // Returning false stops tools from probing eth_hashrate / pendingWork.
    io_handler.add_sync_method("eth_mining", |_params: Params| Ok(Value::Bool(false)));

    // eth_hashrate — we're not PoW; canonical zero.
    io_handler.add_sync_method("eth_hashrate", |_params: Params| {
        Ok(Value::String("0x0".to_string()))
    });

    // eth_protocolVersion — Ethereum wire-protocol version. 0x41 = 65,
    // the modern post-merge eth/68 number. Cosmetic; some old clients
    // refuse to connect if this is missing.
    io_handler.add_sync_method("eth_protocolVersion", |_params: Params| {
        Ok(Value::String("0x41".to_string()))
    });

    // eth_coinbase — current block producer's address. Read from the
    // executor's block context (set by the producer on each block).
    let executor_cb = executor.clone();
    io_handler.add_sync_method("eth_coinbase", move |_params: Params| {
        let cb = executor_cb.get_block_context().coinbase;
        Ok(Value::String(format!("0x{}", hex::encode(cb))))
    });

    // web3_sha3(data) — keccak256(data). Pure utility; some scripts
    // use it instead of computing locally.
    io_handler.add_sync_method("web3_sha3", |params: Params| {
        use sha3::{Digest, Keccak256};
        let parsed: Vec<Value> = params
            .parse()
            .map_err(|e: jsonrpc_core::Error| jsonrpc_core::Error::invalid_params(e.to_string()))?;
        if parsed.is_empty() {
            return Err(jsonrpc_core::Error::invalid_params("missing data"));
        }
        let hex_str = arg(&parsed, 0)
            .as_str()
            .map(|s| s.trim_start_matches("0x"))
            .ok_or_else(|| jsonrpc_core::Error::invalid_params("data must be hex string"))?;
        let bytes = hex::decode(hex_str)
            .map_err(|e| jsonrpc_core::Error::invalid_params(format!("bad hex: {e}")))?;
        let hash = Keccak256::digest(&bytes);
        Ok(Value::String(format!("0x{}", hex::encode(hash))))
    });

    // citrate_executedHead - The persisted applied tip `{number, hash}`: the tip
    // eth_getLogs serves up to. eth_blockNumber can be ahead of it (stored
    // headers). Errors (-32603) when no applied tip is persisted; never a guess.
    let storage_exec_head = storage.clone();
    io_handler.add_sync_method(
        crate::canonical_logs::EXECUTED_HEAD_METHOD,
        move |_params: Params| crate::canonical_logs::executed_head_json(&storage_exec_head),
    );

    // citrate_getDagStats is registered by `crate::node_rpc::register_node_methods`
    // (it reports the running GhostDAG parameters, which the node supplies).

    // citrate_emergencyPause - Pause block production
    // SECREM-01 API-1: these methods authenticate INSIDE the handler via
    // the env-token path (`require_operator_auth`, CITRATE_OPERATOR_TOKEN).
    // The previous gate read a `thread_local!` flag set by the rate-limit
    // middleware — on a multi-threaded tokio runtime the handler can run
    // on a different worker than `on_request`, so the flag reflected
    // whichever request last touched that thread: a concurrent
    // unauthenticated `citrate_emergencyPause` could observe a stale
    // `true` and HALT BLOCK PRODUCTION. Request-scoped authz must never
    // ride a thread-local across an async boundary.
    if let Some(ref flag) = pause_flag {
        fn emergency_params_map(params: Params) -> serde_json::Map<String, serde_json::Value> {
            match params {
                Params::Map(map) => map,
                Params::None => serde_json::Map::new(),
                Params::Array(arr) => {
                    if let Some(serde_json::Value::Object(map)) = arr.into_iter().next() {
                        map
                    } else {
                        serde_json::Map::new()
                    }
                }
            }
        }

        let pause_flag_pause = flag.clone();
        io_handler.add_sync_method("citrate_emergencyPause", move |params: Params| {
            crate::server::require_operator_auth(&emergency_params_map(params))?;
            pause_flag_pause.store(true, Ordering::Relaxed);
            tracing::warn!("EMERGENCY: Block production PAUSED via RPC");
            Ok(json!({"status": "paused", "message": "Block production paused"}))
        });

        let pause_flag_resume = flag.clone();
        io_handler.add_sync_method("citrate_emergencyResume", move |params: Params| {
            crate::server::require_operator_auth(&emergency_params_map(params))?;
            pause_flag_resume.store(false, Ordering::Relaxed);
            tracing::info!("Block production RESUMED via RPC");
            Ok(json!({"status": "resumed", "message": "Block production resumed"}))
        });

        let pause_flag_status = flag.clone();
        io_handler.add_sync_method("citrate_emergencyStatus", move |params: Params| {
            crate::server::require_operator_auth(&emergency_params_map(params))?;
            let paused = pause_flag_status.load(Ordering::Relaxed);
            Ok(json!({"paused": paused}))
        });

        // ---------------------------------------------------------------
        // Institutional economics RPC methods (Sprint T)
        // ---------------------------------------------------------------

        // citrate_estimateInstitutionalRewards — project monthly rewards
        io_handler.add_sync_method(
            "citrate_estimateInstitutionalRewards",
            move |params: Params| {
                let params: Vec<Value> = params.parse().unwrap_or_default();

                let expected_uptime = params.first().and_then(|v| v.as_f64()).unwrap_or(0.95);
                let models_to_host = params.get(1).and_then(|v| v.as_u64()).unwrap_or(2) as u32;
                let adapters_per_month = params.get(2).and_then(|v| v.as_u64()).unwrap_or(3) as u32;
                let datasets_per_month = params.get(3).and_then(|v| v.as_u64()).unwrap_or(5) as u32;
                // CHAIN-B-F002: clamp the attacker-controlled projection horizon at
                // the RPC boundary (defense in depth; `estimate()` also clamps).
                // Pre-fix an unauthenticated caller could pass u32::MAX here and the
                // handler looped that many times (~315 GB / ~28,741 s CPU).
                let projection_months = (params.get(4).and_then(|v| v.as_u64()).unwrap_or(12)
                    as u32)
                    .min(citrate_economics::estimator::MAX_PROJECTION_MONTHS);

                let config = InstitutionalRewardConfig::default();
                let estimator = InstitutionalRewardEstimator::new(config);
                let est_params = EstimationParams {
                    expected_uptime,
                    models_to_host,
                    adapters_per_month,
                    datasets_per_month,
                    projection_months,
                };

                let result = estimator.estimate(&est_params);

                let monthly: Vec<Value> = result
                    .monthly_projections
                    .iter()
                    .map(|m| {
                        json!({
                            "month": m.month,
                            "blockValidationSalt": m.block_validation_salt,
                            "modelHostingSalt": m.model_hosting_salt,
                            "adapterCreationSalt": m.adapter_creation_salt,
                            "dataProvisionSalt": m.data_provision_salt,
                            "totalSalt": m.total_salt,
                            "cumulativeSalt": m.cumulative_salt,
                        })
                    })
                    .collect();

                Ok(json!({
                    "monthlyProjections": monthly,
                    "totalProjectedSalt": result.total_projected_salt,
                    "averageMonthlySalt": result.average_monthly_salt,
                    "minMonthlySalt": result.min_monthly_salt,
                    "maxMonthlySalt": result.max_monthly_salt,
                }))
            },
        );

        // citrate_getInstitutionalConfig — return current reward + slashing config
        io_handler.add_sync_method("citrate_getInstitutionalConfig", move |_params: Params| {
            let reward_config = InstitutionalRewardConfig::default();
            let slashing_config = InstitutionalSlashingConfig::default();

            Ok(json!({
                "rewards": {
                    "blockValidationMonthlySalt": reward_config.block_validation_monthly_salt,
                    "uptimeBonusMultiplier": reward_config.uptime_bonus_multiplier,
                    "modelHostingPerModelSalt": reward_config.model_hosting_per_model_salt,
                    "adapterCreationSalt": reward_config.adapter_creation_salt,
                    "dataProvisionPerDatasetSalt": reward_config.data_provision_per_dataset_salt,
                    "minUptimeThreshold": reward_config.min_uptime_threshold,
                    "maxRewardedModels": reward_config.max_rewarded_models,
                    "maxRewardedAdaptersPerEpoch": reward_config.max_rewarded_adapters_per_epoch,
                    "maxRewardedDatasetsPerEpoch": reward_config.max_rewarded_datasets_per_epoch,
                },
                "slashing": {
                    "equivocationPenaltyPct": slashing_config.equivocation_penalty_pct,
                    "invalidStatePenaltyPct": slashing_config.invalid_state_penalty_pct,
                    "censorshipPenaltyPct": slashing_config.censorship_penalty_pct,
                    "firstOffenseGraceEpochs": slashing_config.first_offense_grace_epochs,
                    "cooldownEpochs": slashing_config.cooldown_epochs,
                    "maxCumulativeSlashPct": slashing_config.max_cumulative_slash_pct,
                    "penalizeDowntime": slashing_config.penalize_downtime,
                }
            }))
        });

        // citrate_registerSchoolNode — register a new institutional operator
        io_handler.add_sync_method("citrate_registerSchoolNode", move |params: Params| {
            let params: Vec<Value> = match params.parse() {
                Ok(p) => p,
                Err(e) => return Err(jsonrpc_core::Error::invalid_params(e.to_string())),
            };

            let institution_name = params
                .first()
                .and_then(|v| v.as_str())
                .ok_or_else(|| jsonrpc_core::Error::invalid_params("Missing institution_name"))?
                .to_string();

            let contact_email = params
                .get(1)
                .and_then(|v| v.as_str())
                .ok_or_else(|| jsonrpc_core::Error::invalid_params("Missing contact_email"))?
                .to_string();

            let operator_address_hex = params
                .get(2)
                .and_then(|v| v.as_str())
                .ok_or_else(|| jsonrpc_core::Error::invalid_params("Missing operator_address"))?;

            let addr_hex = operator_address_hex
                .strip_prefix("0x")
                .unwrap_or(operator_address_hex);
            let addr_bytes = hex::decode(addr_hex).map_err(|e| {
                jsonrpc_core::Error::invalid_params(format!("Invalid address hex: {}", e))
            })?;

            if addr_bytes.len() < 20 {
                return Err(jsonrpc_core::Error::invalid_params(
                    "Address must be at least 20 bytes",
                ));
            }

            let Some(addr_arr) = addr_bytes.first_chunk::<20>() else {
                return Err(jsonrpc_core::Error::invalid_params(
                    "Address must be at least 20 bytes",
                ));
            };
            let address = Address(*addr_arr);

            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            let profile = InstitutionalOperatorProfile::new(
                address,
                institution_name.clone(),
                contact_email.clone(),
                now,
            );

            // This method validates its inputs but does NOT persist anything —
            // there is no institutional-operator registry on the node. Returning
            // "registered"/"isActive: true" for a no-op let callers believe an
            // (unauthenticated) onboarding had happened. Report the request as
            // accepted-but-not-persisted so no downstream system treats it as a
            // confirmed registration.
            // OWNER: persist behind require_operator_auth, or remove the method.
            Ok(json!({
                "status": "not_persisted",
                "persisted": false,
                "note": "input validated only; no institutional-operator registry is implemented on this node",
                "institutionName": profile.institution_name,
                "contactEmail": profile.contact_email,
                "operatorAddress": format!("0x{}", hex::encode(addr_arr)),
            }))
        });
    }

    // S3-7 (CNV-RPC): the read-only explorer methods and the tracers, served
    // wherever eth_* is (02 §3, spec 06 §5).
    crate::explorer_rpc::register_explorer_methods(
        io_handler,
        storage.clone(),
        finalized.clone(),
        chain_id,
    );
    crate::trace_rpc::register_trace_methods(io_handler, storage, executor, historical, state_tags);
}

/// Positional JSON-RPC argument `i`, or `null` when absent, so a short params
/// array flows into each method's existing "invalid params" path instead of
/// panicking the handler.
/// RPC-AA: the JSON-RPC error of a reverted `eth_call` / `eth_estimateGas`
/// simulation: code -32000, "execution reverted: <reason>", and, like geth,
/// `data` = the revert bytes when the revert carried any. ERC-4337 bundlers
/// decode every simulation failure (FailedOp, AA codes) and deployless
/// scripts from `data`; without it they cannot report or read anything.
fn execution_reverted(reason: Option<&str>) -> jsonrpc_core::Error {
    let mut err = jsonrpc_core::Error::new(jsonrpc_core::ErrorCode::ServerError(-32000));
    err.message = match reason {
        Some(r) => format!("execution reverted: {r}"),
        None => "execution reverted (no reason)".to_string(),
    };
    err.data = reason.and_then(revert_data_hex).map(Value::String);
    err
}

/// The revert bytes the executor records in a revert reason
/// (`revm_adapter`: "Contract call reverted: 0x<bytes> (gas used: N)" and
/// "Contract creation reverted: 0x<bytes> ..."), as `0x`-hex. `None` when the
/// revert carried no bytes (or the failure was not a revert).
fn revert_data_hex(reason: &str) -> Option<String> {
    const CALL: &str = "Contract call reverted: 0x";
    const CREATE: &str = "Contract creation reverted: 0x";
    let start = reason
        .rfind(CALL)
        .map(|i| i.saturating_add(CALL.len()))
        .or_else(|| reason.rfind(CREATE).map(|i| i.saturating_add(CREATE.len())))?;
    let rest = reason.get(start..)?;
    let hex_len = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
    if hex_len == 0 || hex_len % 2 != 0 {
        return None;
    }
    Some(format!("0x{}", rest.get(..hex_len)?))
}

pub(crate) fn arg(params: &[Value], i: usize) -> &Value {
    static NULL: Value = Value::Null;
    params.get(i).unwrap_or(&NULL)
}

/// Address and topic criteria of a log filter (`eth_getLogs`, `citrate_getLogs`).
struct LogCriteria {
    addresses: Vec<Address>,
    topics: Vec<Option<Vec<Hash>>>,
}

impl LogCriteria {
    fn matches(&self, log: &citrate_execution::types::Log) -> bool {
        if !self.addresses.is_empty() && !self.addresses.contains(&log.address) {
            return false;
        }
        self.topics
            .iter()
            .enumerate()
            .all(|(i, topic_filter)| match topic_filter {
                None => true, // null means any
                Some(allowed) => log.topics.get(i).is_some_and(|t| allowed.contains(t)),
            })
    }
}

/// A 20-byte address from `0x`-prefixed (or bare) hex; `None` otherwise.
fn parse_filter_address(s: &str) -> Option<Address> {
    let bytes = hex::decode(s.trim_start_matches("0x")).ok()?;
    let arr: [u8; 20] = bytes.try_into().ok()?;
    Some(Address(arr))
}

/// A 32-byte topic from `0x`-prefixed (or bare) hex; `None` otherwise.
fn parse_filter_topic(s: &str) -> Option<Hash> {
    let bytes = hex::decode(s.trim_start_matches("0x")).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(Hash::new(arr))
}

/// `fromBlock` (default 0), `toBlock` (default the stored head) and the
/// address/topic criteria of a log filter. A present block tag is resolved via
/// the shared resolver (adds finalized/safe); an unparseable one is -32602.
/// Unparseable addresses and topics are ignored, as `eth_getLogs` always did.
fn parse_log_filter(
    filter: &Value,
    current_height: u64,
    finalized: u64,
) -> Result<(u64, u64, LogCriteria), jsonrpc_core::Error> {
    let block = |field: &str, default: u64| -> Result<u64, jsonrpc_core::Error> {
        match filter.get(field).and_then(|v| v.as_str()) {
            None => Ok(default),
            Some(tag) => resolve_block_tag(Some(tag), current_height, finalized).ok_or_else(|| {
                jsonrpc_core::Error::invalid_params(format!("Invalid {field}: {tag}"))
            }),
        }
    };
    let from_block = block("fromBlock", 0)?;
    let to_block = block("toBlock", current_height)?;

    // Single address or array.
    let addresses: Vec<Address> = match filter.get("address") {
        Some(Value::String(a)) => parse_filter_address(a).into_iter().collect(),
        Some(Value::Array(addrs)) => addrs
            .iter()
            .filter_map(|v| v.as_str())
            .filter_map(parse_filter_address)
            .collect(),
        _ => vec![],
    };

    // Array of positions; each null (any), one topic, or an array (OR).
    let topics: Vec<Option<Vec<Hash>>> = match filter.get("topics") {
        Some(Value::Array(entries)) => entries
            .iter()
            .map(|entry| match entry {
                Value::String(t) => parse_filter_topic(t).map(|h| vec![h]),
                Value::Array(hashes) => {
                    let parsed: Vec<Hash> = hashes
                        .iter()
                        .filter_map(|v| v.as_str())
                        .filter_map(parse_filter_topic)
                        .collect();
                    if parsed.is_empty() {
                        None
                    } else {
                        Some(parsed)
                    }
                }
                _ => None,
            })
            .collect(),
        _ => vec![],
    };
    Ok((from_block, to_block, LogCriteria { addresses, topics }))
}

/// What to do with a transaction of an executed block that has no receipt
/// recorded for that block.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReceiptPolicy {
    /// Skip it (`eth_getLogs`, `eth_getFilterLogs`: stateless, the caller can
    /// ask again).
    SkipMissing,
    /// Fail with a retryable -32002 (`citrate_getLogs`, `eth_getFilterChanges`:
    /// the answer moves a cursor): every transaction of an executed block has a
    /// receipt once it is stored, so a missing one means the range cannot be
    /// served in full yet.
    RequireAll,
}

/// How a log read bounds its height range.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LogRange {
    /// A one-shot query: a range wider than
    /// [`crate::canonical_logs::MAX_LOG_BLOCK_RANGE`] is -32005 (unless the
    /// operator enabled the legacy clamp).
    Query { legacy_clamp: bool },
    /// A filter poll: at most one window is read and the caller resumes after
    /// [`ExecutedLogs::to`] on the next poll, so nothing is dropped.
    Poll,
}

/// The range and rules of one log read.
struct LogRead<'a> {
    from: u64,
    to: u64,
    /// A scanner cursor that must be the executed block at `from - 1`.
    after: Option<&'a Hash>,
    range: LogRange,
    receipts: ReceiptPolicy,
    /// `Some` only when a bound of the request came from a finality tag. With a
    /// certified hash (Enforced mode), heights at or below the certified height
    /// are read from the certified chain (the selected-parent chain ending at the
    /// certified block), the rest from the executed chain of the tip.
    anchor: Option<FinalizedAnchor>,
}

/// What a log read served.
struct ExecutedLogs {
    logs: Vec<Value>,
    /// The last height the read covers (after bounding); a poll resumes above it.
    to: u64,
    /// The last executed block read, if any.
    through: Option<(u64, Hash)>,
}

/// The one path every log-returning handler reads logs through: bound the
/// range, walk the executed chain of the caller's single tip read, and collect
/// matching logs in execution order (ascending height along the tip's
/// selected-parent chain, then `block.transactions` order, then receipt log
/// order) under the receipt rule. The height index is last-writer-wins across
/// DAG siblings and can name a block whose transactions never executed (see
/// `canonical_logs`). Each body is loaded, scanned and dropped before the next,
/// so a request holds one block. `tip` is checked after the range, so an
/// over-limit range is -32005 whatever the tip state. `Ok(None)` (no applied
/// tip yet) serves nothing.
fn read_executed_logs(
    method: &'static str,
    storage: &StorageManager,
    index: &crate::canonical_logs::ExecutedChainIndex,
    tip: Result<Option<(Hash, u64)>, jsonrpc_core::Error>,
    read: LogRead<'_>,
    criteria: &LogCriteria,
) -> Result<ExecutedLogs, jsonrpc_core::Error> {
    // A finality-bounded range may start at most FINALIZED_RANGE_MAX_WALK below
    // the certified block (checked first: it is the request's own bound).
    if let Some(FinalizedAnchor {
        height,
        hash: Some(_),
    }) = read.anchor
    {
        let depth = height.saturating_sub(read.from);
        if read.from <= height && depth > crate::finalized_tag::FINALIZED_RANGE_MAX_WALK {
            return Err(range_read_error(RangeReadError::TooDeep {
                depth,
                max: crate::finalized_tag::FINALIZED_RANGE_MAX_WALK,
            }));
        }
    }
    let to = match read.range {
        LogRange::Query { legacy_clamp } => {
            crate::canonical_logs::bound_log_range(read.from, read.to, legacy_clamp)?
        }
        LogRange::Poll => read.to.min(
            read.from
                .saturating_add(crate::canonical_logs::MAX_LOG_BLOCK_RANGE),
        ),
    };
    let Some((tip_hash, tip_height)) = tip? else {
        return Ok(ExecutedLogs {
            logs: Vec::new(),
            to,
            through: None,
        });
    };
    // The certified part of a finality-bounded range: heights `from..=certified`
    // follow the certified block's selected-parent chain (never the tip's, which
    // may hold an uncertified sibling there). A broken walk is an error, as on the
    // executed chain (see `canonical_logs`, "MISSING ANCESTORS: ERROR WINS").
    let certified = match read.anchor {
        Some(FinalizedAnchor {
            height,
            hash: Some(hash),
        }) if read.from <= height => Some((hash, height)),
        _ => None,
    };
    let walk = |start: (Hash, u64), from: u64, to: u64, after: Option<&Hash>| match index
        .executed_after_under(storage, start.0, start.1, from, to, after)
        .map_err(|e| e.to_rpc_error())?
    {
        crate::canonical_logs::ExecutedRange::Blocks(b) => Ok(b),
        crate::canonical_logs::ExecutedRange::CursorReplaced => Err(
            crate::canonical_logs::cursor_replaced_error(from.saturating_sub(1)),
        ),
    };
    let blocks = match certified {
        None => walk((tip_hash, tip_height), read.from, to, read.after)?,
        Some((hash, height)) => {
            let mut b = walk((hash, height), read.from, to.min(height), read.after)?;
            if let Some(above) = height.checked_add(1).filter(|a| *a <= to) {
                b.extend(walk((tip_hash, tip_height), above, to, None)?);
            }
            b
        }
    };
    let mut logs = Vec::new();
    for (_, h) in &blocks {
        push_block_logs(method, storage, h, criteria, read.receipts, &mut logs)?;
    }
    Ok(ExecutedLogs {
        logs,
        to,
        through: blocks.last().copied(),
    })
}

/// Load executed block `hash` and append its logs that match `criteria` to
/// `out`, in `block.transactions` order then receipt log order. `logIndex` is
/// the log's position in its block, counted over every log of the block.
fn push_block_logs(
    method: &'static str,
    storage: &StorageManager,
    hash: &Hash,
    criteria: &LogCriteria,
    policy: ReceiptPolicy,
    out: &mut Vec<Value>,
) -> Result<(), jsonrpc_core::Error> {
    let block =
        crate::canonical_logs::load_executed_block(storage, hash).map_err(|e| e.to_rpc_error())?;
    let block_hash = block.header.block_hash;
    let mut log_index_in_block = 0usize;

    // r1007 S3-3b: an accepting block's logs are those of the transactions it
    // executed (its accepted list), in execution order; a pre-r1007 block's
    // are those of its own list.
    let executed: Vec<(
        citrate_consensus::types::Transaction,
        Option<citrate_execution::types::TransactionReceipt>,
    )> = if block.accepted_root != Hash::default() {
        crate::canonical_logs::executed_transactions(storage, &block)
            .map_err(|e| crate::canonical_logs::LogIndexError::Unavailable(e).to_rpc_error())?
            .into_iter()
            .map(|(t, r)| (t, Some(r)))
            .collect()
    } else {
        block
            .transactions
            .iter()
            .map(|tx| {
                let r = match storage.transactions.get_receipt(&tx.hash) {
                    Ok(Some(r)) if r.block_hash == block_hash => Some(r),
                    _ => None,
                };
                (tx.clone(), r)
            })
            .collect()
    };

    for (tx_index, (tx, receipt)) in executed.iter().enumerate() {
        // Only a receipt recorded for THIS block describes this execution; a
        // receipt naming another block (the same tx in a block this node
        // produced and then lost) is not served here, which keeps
        // blockHash/blockNumber identical to eth_getTransactionReceipt.
        let receipt = match receipt {
            Some(r) => r,
            None if policy == ReceiptPolicy::SkipMissing => continue,
            None => {
                return Err(crate::canonical_logs::receipts_not_stored_error(
                    method,
                    block.header.height,
                    &block_hash,
                    &tx.hash,
                ))
            }
        };

        for log in receipt.logs.iter() {
            let log_index = log_index_in_block;
            log_index_in_block = log_index_in_block.saturating_add(1);
            if !criteria.matches(log) {
                continue;
            }
            out.push(json!({
                "address": format!("0x{}", hex::encode(log.address.0)),
                "topics": log.topics.iter()
                    .map(|t| format!("0x{}", hex::encode(t.as_bytes())))
                    .collect::<Vec<_>>(),
                "data": format!("0x{}", hex::encode(&log.data)),
                "blockNumber": format!("0x{:x}", receipt.block_number),
                "blockHash": format!("0x{}", hex::encode(receipt.block_hash.as_bytes())),
                "transactionHash": format!("0x{}", hex::encode(tx.hash.as_bytes())),
                "transactionIndex": format!("0x{:x}", tx_index),
                "logIndex": format!("0x{:x}", log_index),
                "removed": false
            }));
        }
    }
    Ok(())
}

/// Where a mined transaction landed: its block hash, block number and index in
/// that block. The block comes from the stored receipt (the same source
/// `eth_getTransactionReceipt` uses) and the index from the block body. `None`
/// when no receipt is stored (not mined, or not indexed by this node).
fn mined_tx_location(api: &ChainApi, h: Hash) -> Option<(Hash, u64, Option<u64>)> {
    let receipt = block_on(api.get_receipt(h)).ok()?;
    // r1007 S3-3b: the position in the accepting block's execution list.
    if let Some(a) = &receipt.acceptance {
        return Some((
            receipt.block_hash,
            receipt.block_number,
            Some(a.transaction_index),
        ));
    }
    let index = block_on(api.get_block(crate::types::request::BlockId::Hash(receipt.block_hash)))
        .ok()
        .and_then(|b| b.transactions.iter().position(|t| t.hash == h))
        .and_then(|i| u64::try_from(i).ok());
    Some((receipt.block_hash, receipt.block_number, index))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// CHAIN-B-D002 tripwire: the RPC gas cap rejects a caller-supplied gas
    /// limit above the ceiling. `eth_call`/`eth_estimateGas` call this before
    /// EVM simulation, so an unbounded `gas = 0xffffffffffffffff` can no longer
    /// drive uncapped EVM work on a synchronous RPC worker. RED if the check is
    /// reverted (helper returns Ok for everything); GREEN as written.
    #[test]
    fn d002_rpc_gas_cap_rejects_oversized_gas() {
        assert!(
            enforce_rpc_gas_cap(21_000).is_ok(),
            "an ordinary gas limit must pass"
        );
        assert!(
            enforce_rpc_gas_cap(RPC_GAS_CAP).is_ok(),
            "exactly the cap must pass"
        );
        assert!(
            enforce_rpc_gas_cap(RPC_GAS_CAP + 1).is_err(),
            "one over the cap must be rejected"
        );
        assert!(
            enforce_rpc_gas_cap(u64::MAX).is_err(),
            "0xffffffffffffffff must be rejected"
        );
    }

    // ---------------------------------------------------------------
    // pubkey_hex_to_evm_address tests
    // ---------------------------------------------------------------

    /// 1. 64-char hex with trailing 24 zeros (embedded EVM address) → first 40 chars
    #[test]
    fn test_evm_address_embedded() {
        // 20 bytes of real address + 12 bytes of zeros = 40 hex chars + 24 '0' chars
        let input = "f39fd6e51aad88f6f4ce6ab8827279cfffb92266000000000000000000000000";
        let result = pubkey_hex_to_evm_address(input);
        assert_eq!(result, "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266");
    }

    /// 2. 64-char hex without trailing zeros (full pubkey) → first 40 chars
    #[test]
    fn test_evm_address_full_pubkey() {
        let input = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
        let result = pubkey_hex_to_evm_address(input);
        assert_eq!(result, "0xabcdef1234567890abcdef1234567890abcdef12");
    }

    /// 3. Less than 40 chars → returned as-is with "0x" prefix
    #[test]
    fn test_evm_address_short_input() {
        let input = "deadbeef";
        let result = pubkey_hex_to_evm_address(input);
        assert_eq!(result, "0xdeadbeef");
    }

    /// 4. Exactly 40 chars → "0x" + all 40 chars
    #[test]
    fn test_evm_address_exact_40() {
        let input = "f39fd6e51aad88f6f4ce6ab8827279cfffb92266";
        let result = pubkey_hex_to_evm_address(input);
        assert_eq!(result, "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266");
    }

    /// 5. 64 zeros → still returns first 40 chars (all zeros, not empty)
    #[test]
    fn test_evm_address_all_zeros() {
        let input = "0000000000000000000000000000000000000000000000000000000000000000";
        let result = pubkey_hex_to_evm_address(input);
        // The first 20 bytes are all zeros, and last 12 bytes are zeros too,
        // so the trailing-zeros branch triggers → first 40 chars.
        assert_eq!(result, "0x0000000000000000000000000000000000000000");
    }

    /// 6. Result always starts with "0x"
    #[test]
    fn test_evm_address_prefix_format() {
        let inputs = vec![
            "ab",
            "f39fd6e51aad88f6f4ce6ab8827279cfffb92266",
            "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            "f39fd6e51aad88f6f4ce6ab8827279cfffb92266000000000000000000000000",
        ];
        for input in inputs {
            let result = pubkey_hex_to_evm_address(input);
            assert!(
                result.starts_with("0x"),
                "Expected '0x' prefix for input '{}', got '{}'",
                input,
                result
            );
        }
    }

    // ---------------------------------------------------------------
    // pubkey_hex_opt_to_evm_address tests
    // ---------------------------------------------------------------

    /// 7. Some(hex) → Some(address)
    #[test]
    fn test_opt_some() {
        let hex = "f39fd6e51aad88f6f4ce6ab8827279cfffb92266000000000000000000000000".to_string();
        let result = pubkey_hex_opt_to_evm_address(Some(&hex));
        assert_eq!(
            result,
            Some("0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266".to_string())
        );
    }

    /// 8. None → None
    #[test]
    fn test_opt_none() {
        let result = pubkey_hex_opt_to_evm_address(None);
        assert_eq!(result, None);
    }

    // ---------------------------------------------------------------
    // append_eip_fields tests
    // ---------------------------------------------------------------

    /// Helper: create an empty serde_json::Map
    fn empty_map() -> serde_json::Map<String, Value> {
        serde_json::Map::new()
    }

    /// 9. Type 0: only "type" field added, no accessList or maxFee fields
    #[test]
    fn test_eip_type0() {
        let mut map = empty_map();
        append_eip_fields(&mut map, 0, None, None, None, &None);
        assert_eq!(map.get("type"), Some(&json!("0x0")));
        assert!(
            map.get("accessList").is_none(),
            "type 0 should not have accessList"
        );
        assert!(
            map.get("maxFeePerGas").is_none(),
            "type 0 should not have maxFeePerGas"
        );
        assert!(
            map.get("maxPriorityFeePerGas").is_none(),
            "type 0 should not have maxPriorityFeePerGas"
        );
    }

    /// 10. Type 1: "type" + "accessList" added, no maxFee fields
    #[test]
    fn test_eip_type1() {
        let mut map = empty_map();
        append_eip_fields(&mut map, 1, None, Some(100), Some(10), &None);
        assert_eq!(map.get("type"), Some(&json!("0x1")));
        // accessList should be present (empty array since access_list is None)
        assert!(
            map.get("accessList").is_some(),
            "type 1 should have accessList"
        );
        // maxFeePerGas should NOT be present for type 1 even if values were passed
        assert!(
            map.get("maxFeePerGas").is_none(),
            "type 1 should not have maxFeePerGas"
        );
        assert!(
            map.get("maxPriorityFeePerGas").is_none(),
            "type 1 should not have maxPriorityFeePerGas"
        );
    }

    /// 11. Type 2: "type" + "accessList" + "maxFeePerGas" + "maxPriorityFeePerGas"
    #[test]
    fn test_eip_type2() {
        let mut map = empty_map();
        append_eip_fields(&mut map, 2, None, Some(1000), Some(50), &None);
        assert_eq!(map.get("type"), Some(&json!("0x2")));
        assert!(
            map.get("accessList").is_some(),
            "type 2 should have accessList"
        );
        assert_eq!(map.get("maxFeePerGas"), Some(&json!("0x3e8")));
        assert_eq!(map.get("maxPriorityFeePerGas"), Some(&json!("0x32")));
    }

    /// 12. chain_id Some(40204) → "chainId": "0x9d0c"
    #[test]
    fn test_eip_chain_id() {
        let mut map = empty_map();
        append_eip_fields(&mut map, 0, Some(40204), None, None, &None);
        assert_eq!(map.get("chainId"), Some(&json!("0x9d0c")));
    }

    /// 13. chain_id None → no "chainId" key in map
    #[test]
    fn test_eip_no_chain_id() {
        let mut map = empty_map();
        append_eip_fields(&mut map, 0, None, None, None, &None);
        assert!(
            map.get("chainId").is_none(),
            "chainId should not be present when None"
        );
    }

    /// 14. access list with entries → proper JSON array of {address, storageKeys}
    #[test]
    fn test_eip_access_list_serialization() {
        let mut map = empty_map();
        let addr = vec![0xde, 0xad, 0xbe, 0xef];
        let key1 = vec![0x01, 0x02, 0x03];
        let key2 = vec![0x04, 0x05, 0x06];
        let access_list = Some(vec![(addr.clone(), vec![key1.clone(), key2.clone()])]);
        append_eip_fields(&mut map, 1, None, None, None, &access_list);

        let al = map.get("accessList").expect("accessList should be present");
        let arr = al.as_array().expect("accessList should be an array");
        assert_eq!(arr.len(), 1);

        let entry = &arr[0];
        assert_eq!(entry["address"], json!(format!("0x{}", hex::encode(&addr))));

        let storage_keys = entry["storageKeys"]
            .as_array()
            .expect("storageKeys should be array");
        assert_eq!(storage_keys.len(), 2);
        assert_eq!(storage_keys[0], json!(format!("0x{}", hex::encode(&key1))));
        assert_eq!(storage_keys[1], json!(format!("0x{}", hex::encode(&key2))));
    }

    /// 15. None access list → empty array for type >= 1
    #[test]
    fn test_eip_empty_access_list() {
        let mut map = empty_map();
        append_eip_fields(&mut map, 1, None, None, None, &None);
        let al = map.get("accessList").expect("accessList should be present");
        let arr = al.as_array().expect("accessList should be an array");
        assert!(
            arr.is_empty(),
            "accessList should be empty when input is None"
        );
    }

    /// 16. Type hex format: type 2 → "0x2", type 1 → "0x1"
    #[test]
    fn test_eip_type_hex_format() {
        let mut map1 = empty_map();
        append_eip_fields(&mut map1, 1, None, None, None, &None);
        assert_eq!(map1.get("type"), Some(&json!("0x1")));

        let mut map2 = empty_map();
        append_eip_fields(&mut map2, 2, None, None, None, &None);
        assert_eq!(map2.get("type"), Some(&json!("0x2")));

        let mut map0 = empty_map();
        append_eip_fields(&mut map0, 0, None, None, None, &None);
        assert_eq!(map0.get("type"), Some(&json!("0x0")));
    }

    /// 17. Type 1 should NOT have maxFeePerGas even if values are provided
    #[test]
    fn test_eip_max_fee_only_for_type2() {
        let mut map = empty_map();
        append_eip_fields(&mut map, 1, None, Some(999), Some(111), &None);
        assert!(
            map.get("maxFeePerGas").is_none(),
            "type 1 should never insert maxFeePerGas"
        );
        assert!(
            map.get("maxPriorityFeePerGas").is_none(),
            "type 1 should never insert maxPriorityFeePerGas"
        );
    }

    /// 18. Type 2 with None fees → fee fields not inserted
    #[test]
    fn test_eip_type2_missing_fees() {
        let mut map = empty_map();
        append_eip_fields(&mut map, 2, None, None, None, &None);
        assert!(
            map.get("maxFeePerGas").is_none(),
            "maxFeePerGas should not be inserted when None"
        );
        assert!(
            map.get("maxPriorityFeePerGas").is_none(),
            "maxPriorityFeePerGas should not be inserted when None"
        );
        // accessList should still be present for type 2
        assert!(map.get("accessList").is_some());
    }

    // ---------------------------------------------------------------
    // hex format / roundtrip tests
    // ---------------------------------------------------------------

    /// 19. hex::encode + decode identity roundtrip
    #[test]
    fn test_hex_roundtrip() {
        let original: Vec<u8> = vec![0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe];
        let encoded = hex::encode(&original);
        let decoded = hex::decode(&encoded).expect("hex::decode should succeed");
        assert_eq!(original, decoded);
    }

    /// 20. Output address always has "0x" prefix followed by even-length hex
    #[test]
    fn test_address_length_consistency() {
        let test_cases = vec![
            // (input, expected_total_len including "0x")
            // Short input: "0x" + 8 chars = 10
            ("deadbeef", 10),
            // 40-char input: "0x" + 40 = 42
            ("f39fd6e51aad88f6f4ce6ab8827279cfffb92266", 42),
            // 64-char embedded: "0x" + 40 = 42
            (
                "f39fd6e51aad88f6f4ce6ab8827279cfffb92266000000000000000000000000",
                42,
            ),
            // 64-char full pubkey: "0x" + 40 = 42
            (
                "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
                42,
            ),
        ];
        for (input, expected_len) in test_cases {
            let result = pubkey_hex_to_evm_address(input);
            assert!(result.starts_with("0x"), "must start with 0x");
            assert_eq!(
                result.len(),
                expected_len,
                "For input '{}', expected len {} but got {} ('{}')",
                input,
                expected_len,
                result.len(),
                result
            );
            // The hex portion (after "0x") should have even length
            let hex_part = &result[2..];
            assert_eq!(
                hex_part.len() % 2,
                0,
                "Hex portion should have even length for input '{}'",
                input
            );
        }
    }
}

#[cfg(test)]
mod revert_data_tests {
    use super::{execution_reverted, revert_data_hex};

    #[test]
    fn revert_bytes_are_taken_from_the_executor_reason() {
        assert_eq!(
            revert_data_hex("Execution reverted: Contract call reverted: 0xdeadbeef (gas used: 7)"),
            Some("0xdeadbeef".to_string())
        );
        assert_eq!(
            revert_data_hex("Contract creation reverted: 0xcafebabe (gas used: 9)"),
            Some("0xcafebabe".to_string())
        );
        assert_eq!(
            revert_data_hex("Contract call reverted: Unknown reason (gas used: 1)"),
            None
        );
        assert_eq!(
            revert_data_hex("Contract call halted: OutOfGas (gas used: 1)"),
            None
        );
        assert_eq!(
            revert_data_hex("Contract call reverted: 0xabc (gas used: 1)"),
            None
        );
        let e = execution_reverted(Some("Contract call reverted: 0x08c379a0 (gas used: 1)"));
        assert_eq!(e.data, Some(serde_json::Value::String("0x08c379a0".into())));
        assert!(execution_reverted(None).data.is_none());
    }
}

#[cfg(test)]
mod genesis_extra_data_tests {
    use super::block_extra_data;
    use citrate_consensus::hardening::{R1006_GENESIS, RELEASE_GENESIS};
    use citrate_economics::r1006::GENESIS_NOTE;

    #[test]
    fn r1006_block_zero_carries_the_genesis_note() {
        assert_eq!(
            block_extra_data(0, &R1006_GENESIS),
            format!("0x{}", hex::encode(GENESIS_NOTE.as_bytes()))
        );
        // Only block 0 of r1006: r1005's block 0, and any other block, stay empty.
        assert_eq!(block_extra_data(0, &RELEASE_GENESIS[0].1), "0x");
        assert_eq!(block_extra_data(1, &R1006_GENESIS), "0x");
    }

    #[test]
    fn r1007_block_zero_carries_its_own_genesis_note() {
        use citrate_consensus::hardening::R1007_GENESIS;
        assert_eq!(
            block_extra_data(0, &R1007_GENESIS),
            format!(
                "0x{}",
                hex::encode(citrate_economics::r1007::GENESIS_NOTE.as_bytes())
            )
        );
        assert_ne!(
            block_extra_data(0, &R1007_GENESIS),
            block_extra_data(0, &R1006_GENESIS)
        );
        assert_eq!(block_extra_data(1, &R1007_GENESIS), "0x");
    }
}
