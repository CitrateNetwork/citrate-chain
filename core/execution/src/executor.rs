// citrate/core/execution/src/executor.rs

// PANIC-S1 G2: the transaction executor is panic-free outside tests.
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

use crate::inference::metal_runtime::MetalRuntime;
use crate::metrics::{PRECOMPILE_CALLS_TOTAL, VM_EXECUTIONS_TOTAL, VM_GAS_USED};
use crate::mvcc::{CommitCoordinator, JournalHandle, ScratchJournal, WriteSet};
use crate::precompiles::{
    inference::{InferenceMode, InferencePrecompile},
    PrecompileExecutor,
};
use crate::state::StateDB;
use crate::types::{
    AccessPolicy, Address, ExecutionError, GasSchedule, JobId, JobStatus, Log, ModelId,
    ModelMetadata, ModelState, TransactionReceipt, TransactionType,
};
use async_trait::async_trait;
use citrate_consensus::types::{Block, Hash, Transaction};
use hex;
use primitive_types::U256;
use serde_json;
use std::sync::Arc;
use std::time::Instant;
use tracing::{debug, error, info, warn};

/// The basic block-reward credits for a block, as a function of the block and
/// its EXECUTED receipts (positionally aligned with `block.transactions`).
///
/// The node injects its reward policy here, so this crate stays free of
/// economics while the reward can depend on what actually executed. The
/// producer and every receiver run the same function over the same
/// deterministic receipts, so they credit byte-identical mints. Returns e.g.
/// `[(beneficiary, validator_reward), (treasury, treasury_reward)]`; an error
/// rejects the block (`ExecutionError::RewardSettlement`).
pub type RewardFn<'a> = &'a (dyn Fn(&Block, &[TransactionReceipt]) -> Result<Vec<(Address, U256)>, ExecutionError>
         + Send
         + Sync);

/// A [`RewardFn`] that credits a fixed, receipt-independent list. For callers
/// whose credits do not depend on execution (tests, and reward-free blocks).
pub fn fixed_reward(
    credits: &[(Address, U256)],
) -> impl Fn(&Block, &[TransactionReceipt]) -> Result<Vec<(Address, U256)>, ExecutionError>
       + Send
       + Sync
       + '_ {
    move |_block, _receipts| Ok(credits.to_vec())
}

/// Execution context for a transaction
/// Extract a human-readable message from a caught panic payload
/// (`Box<dyn Any + Send>` from `catch_unwind`). Panics carry either a
/// `&'static str` or a `String`; anything else is reported generically.
/// Used by EXEC-02 panic isolation in `execute_tx_into_journal`.
fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&'static str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

/// Bounds-checked cursor read for tx-data decoding: returns `data[*offset..*offset + n]`
/// and advances `offset`, or `InvalidInput` if that would run past the end.
fn take<'a>(data: &'a [u8], offset: &mut usize, n: usize) -> Result<&'a [u8], ExecutionError> {
    let end = offset.checked_add(n).ok_or(ExecutionError::InvalidInput)?;
    let bytes = data.get(*offset..end).ok_or(ExecutionError::InvalidInput)?;
    *offset = end;
    Ok(bytes)
}

/// [`take`] into a fixed-size array.
fn take_array<const N: usize>(data: &[u8], offset: &mut usize) -> Result<[u8; N], ExecutionError> {
    take(data, offset, N)?
        .try_into()
        .map_err(|_| ExecutionError::InvalidInput)
}

/// Trailing artifact CID shared by register/update: absent when fewer than 4 bytes
/// remain or the length is 0; a declared length longer than the data is invalid.
fn parse_optional_cid(data: &[u8], offset: &mut usize) -> Result<Option<String>, ExecutionError> {
    if data.len().saturating_sub(*offset) < 4 {
        return Ok(None);
    }
    let cid_len = u32::from_be_bytes(take_array::<4>(data, offset)?) as usize;
    if cid_len == 0 {
        return Ok(None);
    }
    String::from_utf8(take(data, offset, cid_len)?.to_vec())
        .map(Some)
        .map_err(|_| ExecutionError::InvalidInput)
}

/// Gas fee in wei. INVARIANT: u64 × u64 < 2^128, so this never saturates in U256.
/// The TOK1B EOA policy the executor applies (E-6): the process-wide policy; in unit tests a
/// thread-local override set by [`with_eoa_policy`].
fn eoa_policy() -> citrate_consensus::tok1b_eoa::EoaPolicy {
    #[cfg(test)]
    if let Some(p) = EOA_POLICY_OVERRIDE.with(|c| c.get()) {
        return p;
    }
    citrate_consensus::tok1b_eoa::process_policy()
}

#[cfg(test)]
thread_local! {
    static EOA_POLICY_OVERRIDE: std::cell::Cell<Option<citrate_consensus::tok1b_eoa::EoaPolicy>> =
        const { std::cell::Cell::new(None) };
}

/// Test-only: run `fut` with the executor's EOA policy set to `policy` on this thread (the
/// `#[tokio::test]` runtime is single-threaded, so the whole future sees it).
#[cfg(test)]
pub(crate) async fn with_eoa_policy<F: std::future::Future>(
    policy: citrate_consensus::tok1b_eoa::EoaPolicy,
    fut: F,
) -> F::Output {
    EOA_POLICY_OVERRIDE.with(|c| c.set(Some(policy)));
    let out = fut.await;
    EOA_POLICY_OVERRIDE.with(|c| c.set(None));
    out
}

fn gas_fee(gas: u64, gas_price: u64) -> U256 {
    U256::from(gas).saturating_mul(U256::from(gas_price))
}

/// 4-byte ABI function selector of a canonical signature.
fn selector4(signature: &[u8]) -> [u8; 4] {
    use sha3::{Digest, Keccak256};
    let [a, b, c, d, ..]: [u8; 32] = Keccak256::digest(signature).into();
    [a, b, c, d]
}

/// Arguments of a classified AI operation (calldata after the 4-byte selector).
fn ai_op_args(data: &[u8]) -> Result<&[u8], ExecutionError> {
    data.get(4..).ok_or(ExecutionError::InvalidInput)
}

pub struct ExecutionContext {
    pub block_number: u64,
    pub block_hash: Hash,
    pub timestamp: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub gas_price: u64,
    /// The transaction's value (r1007 T2: a deployment carries it).
    pub value: u128,
    pub origin: Address,
    pub logs: Vec<Log>,
    pub output: Vec<u8>,
    /// Per-tx WriteSet capture handle (Sprint P950-A-4 WP-A.4.1).
    ///
    /// Created fresh per tx by `Executor::execute_transaction`. Threaded
    /// through `execute_deploy` / `execute_call` into the REVM adapter
    /// via `_with_context` functions. After tx completes, the executor
    /// reads accumulated writes and passes them to
    /// `CommitCoordinator::commit_writes_serialized` for per-account
    /// MVCC version bumps.
    pub writes_handle: crate::revm_adapter::WriteSetHandle,
    /// Per-tx journal for buffered REVM storage writes (Sprint P950-A-5
    /// WP-A.5.1). Storage slots that REVM `SSTORE`s land here instead
    /// of being applied directly to `state_db`. The executor drains this
    /// into `state_db` after a successful commit. This is the foundation
    /// for concurrent tx execution: each worker's journal is isolated
    /// until CAS succeeds.
    pub journal: JournalHandle,
}

impl ExecutionContext {
    pub fn new(block: &Block, tx: &Transaction) -> Self {
        use crate::mvcc::WriteSet;
        use parking_lot::Mutex;
        Self {
            block_number: block.header.height,
            block_hash: block.hash(),
            timestamp: block.header.timestamp,
            gas_limit: tx.gas_limit,
            gas_used: 0,
            gas_price: tx.gas_price,
            value: tx.value,
            origin: crate::address_utils::normalize_address(&tx.from),
            logs: Vec::new(),
            output: Vec::new(),
            writes_handle: Arc::new(Mutex::new(WriteSet::new())),
            journal: Arc::new(Mutex::new(ScratchJournal::new())),
        }
    }

    /// Consume gas
    pub fn use_gas(&mut self, amount: u64) -> Result<(), ExecutionError> {
        // CHAIN-B-B010: the guard `gas_used + amount > gas_limit` can itself
        // overflow if a caller passes a large computed `amount` (with
        // `overflow-checks = true` that is a production panic = node kill).
        // Compute the new total with `checked_add` so an overflow rejects the
        // op as OutOfGas instead of aborting the process. Inert on honest
        // traffic: real gas totals never approach u64::MAX.
        let new_used = self
            .gas_used
            .checked_add(amount)
            .ok_or(ExecutionError::OutOfGas)?;
        if new_used > self.gas_limit {
            return Err(ExecutionError::OutOfGas);
        }
        self.gas_used = new_used;
        Ok(())
    }

    /// Add log
    pub fn add_log(&mut self, log: Log) {
        self.logs.push(log);
    }
}

/// Default chain ID for Citrate network
pub const DEFAULT_CHAIN_ID: u64 = 40204;

mod mergeset;
pub use mergeset::{Emission, EmissionFn};

/// Transaction executor
pub struct Executor {
    state_db: Arc<StateDB>,
    state_store: Option<Arc<dyn StateStoreTrait>>,
    gas_schedule: GasSchedule,
    inference_service: Option<Arc<dyn InferenceService>>,
    artifact_service: Option<Arc<dyn ArtifactService>>,
    ai_storage: Option<Arc<dyn AIModelStorage>>,
    model_registry: Option<Arc<dyn ModelRegistryAdapter>>,
    #[allow(dead_code)]
    precompile_executor: Option<Arc<tokio::sync::RwLock<PrecompileExecutor>>>,
    /// Chain ID for transaction signing and replay protection
    chain_id: u64,
    /// Block context for current block execution (WP-Z.2).
    /// Contains coinbase, prevrandao (VRF output), and recent block hashes.
    /// Set by the block producer before executing transactions.
    block_context: std::sync::RwLock<crate::revm_adapter::BlockContext>,
    /// MVCC commit coordinator. Owns the exec_lock that serializes tx
    /// execution (transitionally — until P950-A-4 lands versioned state
    /// reads for real parallelism) and the per-account version tracker.
    ///
    /// Replaces the former `execution_guard: tokio::sync::Mutex<()>` field
    /// as of Sprint P950-A-3 (2026-04-21). Design proven in
    /// `specs/tla/consensus/ExecutorMVCC.tla`.
    commit_coordinator: Arc<CommitCoordinator>,
    /// EXECUTE-ON-RECEIVE: when true, the eager account/code/nonce setters
    /// (`set_balance`/`set_code`/`set_nonce`) DEFER durable persistence — they
    /// mutate in-memory state + dirty-tracking only, leaving the store write to
    /// `persist_state_changes` / `reconcile_store_from`. Set for the duration of
    /// `apply_block` execution (incl. reward crediting + contract deploys), so a
    /// reorg re-applying a branch via `apply_block_no_persist` writes nothing
    /// durable and an aborted reorg leaves no phantom state on disk (review E).
    /// Off by default, so direct callers (genesis init, RPC) persist eagerly as
    /// before. See `docs/consensus/EXECUTE_ON_RECEIVE_state_application.md` §7.
    defer_persist: std::sync::atomic::AtomicBool,
    /// Orders the external, non-mutating account reads ([`Self::get_balance`],
    /// [`Self::get_nonce`], [`Self::get_code_hash`],
    /// [`Self::get_canonical_account`]) against a working-set transition: a
    /// snapshot restore and the store reconcile that follows it
    /// ([`Self::state_transition`]). A reader holds it shared; a transition holds
    /// it exclusively, so a reader never sees the working set half restored or
    /// the store on the other branch from memory.
    read_gate: parking_lot::RwLock<()>,
    /// VALIDATOR-S1 §R': the FINALIZED epoch reward policy (share bps + reward
    /// minter + proposer->staker map), materialized by `registry_sync` at each
    /// snapshot boundary S(E) and read — never re-derived from the live tip — by
    /// `settle_block_rewards`. `None` until the first snapshot (pre-activation /
    /// fresh boot). Shared by cloning the handle to `registry_sync`, so producer
    /// and receiver (which share this one `Executor`) read byte-identical policy.
    reward_policy: crate::block_rewards::SharedRewardPolicy,
    /// VALIDATOR-S1 §R': the fleet-wide activation height, held INDEPENDENTLY of
    /// `reward_policy` so `settle_block_rewards` can distinguish "pre-activation,
    /// a `None` policy is normal" from "at/above activation, a `None` policy is a
    /// FAULT" — and hard-reject the latter instead of silently skipping vesting
    /// (which would fork a node whose policy failed to rehydrate against the fleet).
    /// `u64::MAX` (the default) means VALIDATOR-S1 is not configured on this node,
    /// so a `None` policy always means "skip" — preserving pre-reroll / non-validator
    /// behavior. Set once at startup via `set_validator_activation_height` when the
    /// registry is configured; it always equals `reward_policy`'s embedded
    /// `activation_height` once a snapshot is materialized.
    validator_activation_height: std::sync::atomic::AtomicU64,
    /// PBA-R2 block-validity hardening activation (PBA-L1b-001: signature +
    /// canonical-id check on every imported transaction). `u64::MAX` = unset
    /// (rules off). Initialized from the process-wide value
    /// (`citrate_consensus::hardening`); tests override it with
    /// [`Executor::set_pba_hardening`].
    pba_hardening_height: std::sync::atomic::AtomicU64,
    /// S3-7: the RPC call tracer (`crate::trace`). `None` on every executor
    /// except one built for an RPC trace (`Executor::replay_executor` +
    /// [`Executor::with_call_tracer`]), so the consensus executor always takes
    /// the untraced REVM path.
    call_tracer: Option<crate::trace::CallTraceHandle>,
    /// TOK1B launch requirement: the ValidatorRegistryV2 whose `recordGenesisHash()` every
    /// node calls at the end of blocks 1..=256 ([`Self::record_genesis_hash`]). Captured from
    /// the process store (`citrate_consensus::tok1b_hardening::genesis_hash_recorder`) at
    /// construction; `None` off TOK1B (r1005-r1007, devnets), where nothing changes.
    genesis_hash_recorder: Option<[u8; 20]>,
}

/// Height at which contract-initiated native value transfers start working.
///
/// Below this height the chain reproduces the original bug exactly
/// ([`ValueSemantics::LegacyDropInternal`]): `DatabaseCommit::commit` drops
/// REVM's balance changes and only the top-level `from → to` leg is re-applied
/// by hand, so any SALT a contract moves itself vanishes while the callee's
/// storage records it as received. At and above this height REVM owns value
/// movement end to end ([`ValueSemantics::RevmAuthoritative`]).
///
/// This is a **consensus constant**: two nodes running different values disagree
/// about state roots and fork. Changing it requires a coordinated fleet upgrade,
/// not an edit — there is a pinning test attached.
///
/// **0 since the 2026-08-04 re-roll.** The previous value (300_000) existed for
/// exactly one reason: chain 40204 already had ~84k blocks of history executed
/// under the buggy `LegacyDropInternal` rule, and those blocks must stay
/// replayable, so the repair could only switch on at a future height. It was
/// chosen for ~5 days of rollout headroom against that live chain.
///
/// The 2026-08-04 re-roll wiped that history. The chain now starts at genesis on
/// this binary, so there is no legacy segment to remain bit-compatible with, and
/// a non-zero activation would instead mean the NEW chain deliberately
/// reproduces a known money bug for its first 300,000 blocks (~7 days at 2.000 s
/// blocks) — silently discarding every contract-initiated value transfer. That
/// blocks the money path outright: `DeployCoreMembership` refuses to deploy
/// below the activation because `MemberBond.activate`'s
/// `registerValidator{value: principal}` would register phantom stake.
///
/// Activating at genesis means one rule for the entire chain, which is also the
/// simplest thing to replay: `value_semantics_at` returns `RevmAuthoritative`
/// for every height, so a cold sync from block 0 can never straddle a semantics
/// change.
///
/// The old note about not repairing already-corrupted state
/// (`LiquidStakingPool`'s phantom `totalPooled`, `ValidatorRegistry`'s 300-SALT
/// shortfall) is moot here: that state belonged to the wiped chain.
pub const VALUE_TRANSFER_ACTIVATION_HEIGHT: u64 = 0;

/// Devnet-only override for [`VALUE_TRANSFER_ACTIVATION_HEIGHT`], mirroring the
/// MP-DEPTH pattern. Never set this on a node that talks to 40204.
pub const VALUE_TRANSFER_ACTIVATION_ENV: &str = "CITRATE_VALUE_TRANSFER_ACTIVATION_HEIGHT";

/// Resolve the activation height, honouring the devnet override.
pub fn value_transfer_activation_height() -> u64 {
    std::env::var(VALUE_TRANSFER_ACTIVATION_ENV)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(VALUE_TRANSFER_ACTIVATION_HEIGHT)
}

/// Which value-transfer rule applies to a block at `height`.
pub fn value_semantics_at(height: u64) -> crate::revm_adapter::ValueSemantics {
    if height >= value_transfer_activation_height() {
        crate::revm_adapter::ValueSemantics::RevmAuthoritative
    } else {
        crate::revm_adapter::ValueSemantics::LegacyDropInternal
    }
}

/// EIP-161 CREATE-nonce fix — activation height.
///
/// Before this height, [`StateDBAdapter::commit`](crate::revm_adapter) DROPPED
/// every account nonce REVM computed. That is correct for the transaction
/// sender (the executor owns that nonce via `record_nonce(from, tx.nonce + 1)`)
/// but WRONG for **contract accounts**: a contract that runs `CREATE` inside its
/// own constructor never persisted the resulting nonce, so it committed with
/// nonce 0 instead of `1 + (constructor CREATEs)`. Any later method-level
/// `CREATE` from that contract then recomputed an address at a nonce slot the
/// constructor already filled → `CreateCollision`. Reproduced live on 40204: a
/// `Probe { constructor() { new Child(); } }` committed with `cast nonce == 0`
/// where EIP-161 requires 2, and the cooperative factory's `createCooperative`
/// reverted for exactly this reason.
///
/// At/above this height, `commit` persists REVM's nonce for CONTRACT accounts
/// (never the EOA sender), matching EIP-161.
///
/// This is a **consensus rule**: it changes the state root of any block that
/// deploys a contract. It first shipped (2026-09-07) onto an already-running
/// chain at height 30,000, so that chain's history replayed with the legacy
/// nonce-drop below it.
///
/// The 2026-10 reroll starts 40204 from a new genesis on this binary, so there
/// is no legacy segment to stay compatible with. A non-zero height would make
/// the new chain reproduce the `CreateCollision` bug for its first 30,000
/// blocks, during which the whole contract book is deployed (the cooperative
/// factory's `createCooperative` reverts below it). Like
/// [`VALUE_TRANSFER_ACTIVATION_HEIGHT`], it is active from genesis: one rule
/// for the whole chain, and a cold sync from block 0 never straddles a change.
///
/// A binary with this value must never run against a pre-reroll 40204 data
/// directory: it would recompute blocks 1..30,000 with the fix and fork off.
pub const CREATE_NONCE_FIX_ACTIVATION_HEIGHT: u64 = 0;

/// Devnet-only override for [`CREATE_NONCE_FIX_ACTIVATION_HEIGHT`], mirroring the
/// MP-DEPTH / value-transfer pattern. Never set this on a node that talks to
/// 40204 unless the whole fleet sets the identical value.
pub const CREATE_NONCE_FIX_ACTIVATION_ENV: &str = "CITRATE_CREATE_NONCE_FIX_ACTIVATION_HEIGHT";

/// Resolve the activation height, honouring the devnet override.
pub fn create_nonce_fix_activation_height() -> u64 {
    std::env::var(CREATE_NONCE_FIX_ACTIVATION_ENV)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(CREATE_NONCE_FIX_ACTIVATION_HEIGHT)
}

/// Whether a block at `height` persists contract-account nonces per EIP-161.
pub fn persist_contract_nonces_at(height: u64) -> bool {
    height >= create_nonce_fix_activation_height()
}

/// RAII guard for `Executor::defer_persist`: sets it on `engage` and restores the
/// prior value on drop, so `apply_block`'s deferral is reset on every exit path
/// (early `return`, `?`, or normal). `apply_block` is not nested, but restoring
/// the prior value (not blindly `false`) keeps it correct if that ever changes.
struct DeferGuard<'a> {
    flag: &'a std::sync::atomic::AtomicBool,
    prev: bool,
}

impl<'a> DeferGuard<'a> {
    fn engage(flag: &'a std::sync::atomic::AtomicBool) -> Self {
        let prev = flag.swap(true, std::sync::atomic::Ordering::SeqCst);
        Self { flag, prev }
    }
}

impl Drop for DeferGuard<'_> {
    fn drop(&mut self) {
        self.flag
            .store(self.prev, std::sync::atomic::Ordering::SeqCst);
    }
}

/// One producer round opened by [`Executor::begin_production_round`]. Rolls
/// the executor back on drop unless committed.
pub struct ProductionRound<'a> {
    executor: &'a Executor,
    snapshot: Option<crate::state::StateSnapshot>,
    /// The model/job generation when `snapshot` was taken.
    model_job_generation: u64,
    block_context: crate::revm_adapter::BlockContext,
    defer: Option<DeferGuard<'a>>,
}

impl ProductionRound<'_> {
    /// The model and training-job pre-images of the round's block so far:
    /// what differs from the state the round opened on (see
    /// [`BlockUndo::models_jobs`]). Passed to the round's state commit.
    pub fn model_job_undo(&self) -> Option<ModelJobUndo> {
        self.snapshot.as_ref().map(|before| {
            self.executor
                .state_db
                .model_job_pre_images(before, self.model_job_generation)
        })
    }

    /// The round's block is sealed and its state persisted: keep the state
    /// and restore eager persistence.
    pub fn commit(mut self) {
        self.snapshot = None;
        self.defer = None;
    }
}

impl Drop for ProductionRound<'_> {
    fn drop(&mut self) {
        if let Some(snapshot) = self.snapshot.take() {
            self.executor.state_db.restore(snapshot);
            self.executor
                .set_block_context(std::mem::take(&mut self.block_context));
        }
        // The deferral ends after the restore, so nothing from the aborted
        // round is written through to the store.
        self.defer = None;
    }
}

/// Dirty contract storage mutation captured for a finalized state commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateStorageChange {
    pub address: Address,
    pub key: Vec<u8>,
    /// `Some(value)` writes a slot; `None` deletes it.
    pub value: Option<Vec<u8>>,
}

/// The undo record of one applied block: the value every account and storage
/// slot the block wrote held BEFORE the block (`None`: the key was absent).
/// Applying the pre-images to the state after `height` gives the state after
/// `parent`. Local metadata only: kept for the last reorg window so a restarted
/// node can revert a few blocks without replaying from genesis. It is never
/// hashed, gossiped or read by execution, so it cannot move a state root.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct BlockUndo {
    /// Height of the block this record undoes.
    pub height: u64,
    /// Hash of the block this record undoes.
    pub hash: Hash,
    /// The applied block the record reverts to, when known.
    pub parent: Option<(Hash, u64)>,
    /// Account pre-images.
    pub accounts: Vec<crate::state::state_db::AccountPreImage>,
    /// Storage pre-images: `(address, slot key, value)`.
    pub storage: Vec<crate::state::state_db::StoragePreImage>,
    /// Model and training-job pre-images. They live in memory only (not in
    /// the flat store), so the executor computes them from its states before
    /// and after the block and they commit in the block's own state batch.
    /// `None` when the writer did not know them (a commit without a pre-block
    /// state); a record without them is never used to revert (the window
    /// stops above it).
    pub models_jobs: Option<ModelJobUndo>,
}

/// The model and training-job pre-images of one block (see [`BlockUndo`]).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ModelJobUndo {
    /// Model pre-images (`None`: the model did not exist).
    pub models: Vec<(crate::types::ModelId, Option<crate::types::ModelState>)>,
    /// Training-job pre-images (`None`: the job did not exist).
    pub jobs: Vec<(crate::types::JobId, Option<crate::types::TrainingJob>)>,
}

impl PartialEq for ModelJobUndo {
    /// Equal when both encode to the same bytes (`ModelState` and
    /// `TrainingJob` have no `PartialEq` of their own).
    fn eq(&self, other: &Self) -> bool {
        matches!(
            (bincode::serialize(self), bincode::serialize(other)),
            (Ok(a), Ok(b)) if a == b
        )
    }
}

/// C1-R: the RPC receipt index (NOT consensus data) committed in the SAME write
/// batch as a block's state + applied-tip pointer, so a node that applies a block
/// it did not produce can serve `eth_getTransactionReceipt` / `eth_getLogs` for it,
/// and a crash can never leave the applied tip ahead of its receipts (or receipts
/// ahead of the tip).
///
/// Storage layout is the producer's (`TransactionStore::put_receipts` /
/// `put_transactions`): `CF_RECEIPTS[tx_hash] = receipt`, a `t‖block_hash‖tx_hash`
/// marker in `CF_METADATA`, `CF_TRANSACTIONS[tx_hash] = tx` and the `s‖sender‖nonce`
/// sender index. The store applies `removals` BEFORE the puts, so a tx that sits on
/// both an abandoned and a winning branch ends with the winning receipt.
///
/// Nothing here feeds a state root: receipts are written next to state, never into it.
#[derive(Debug, Clone, Default)]
pub struct ReceiptIndexBatch {
    /// `(block_hash, tx_hash)` pairs of blocks that are no longer executed (a reorg
    /// or rebuild abandoned them). The store deletes the block→tx marker, and the
    /// receipt itself only when the stored receipt still names that block.
    pub removals: Vec<(Hash, Hash)>,
    /// Receipts to write, keyed by `receipt.tx_hash` and indexed under
    /// `receipt.block_hash`.
    pub receipts: Vec<TransactionReceipt>,
    /// Transaction bodies to index (by hash, and by sender + nonce).
    pub transactions: Vec<Transaction>,
    /// Rebuild bookkeeping committed with the same batch (see
    /// [`ReceiptReconcileMarker`]). `None` leaves the stored marker unchanged.
    pub reconcile_marker: Option<ReceiptReconcileMarker>,
}

/// C1-R: durable note that receipts of an older applied chain may still sit
/// ABOVE the durable applied tip.
///
/// A from-genesis rebuild resets the durable tip to genesis but keeps the receipts
/// of blocks shared by the old applied chain and the rebuild target (they are
/// rewritten, identically, as the replay reaches them). If the process stops
/// before the replay gets there and the next run converges on a different branch,
/// nothing else would ever name those blocks again. The rebuild therefore records
/// the old applied tip in the reset batch (`Set`) and drops the note once the
/// receipt index matches the applied chain again (`Clear`); a restart that finds
/// the note removes every receipt of the old chain that is not on the durable
/// applied chain, walking only from the old tip down to the common ancestor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptReconcileMarker {
    /// Record `(hash, height)`: the applied tip whose chain may keep receipts
    /// above the durable tip.
    Set(Hash, u64),
    /// Remove the record.
    Clear,
}

impl ReceiptIndexBatch {
    /// No index writes.
    pub fn is_empty(&self) -> bool {
        self.removals.is_empty()
            && self.receipts.is_empty()
            && self.transactions.is_empty()
            && self.reconcile_marker.is_none()
    }

    /// The index entries for one executed block: its transactions and their
    /// receipts, each receipt stamped with the block's hash and height (the same
    /// fields the producer stamps after sealing).
    pub fn for_block(block: &Block, receipts: &[TransactionReceipt]) -> Self {
        let receipts = receipts
            .iter()
            .map(|r| {
                let mut r = r.clone();
                r.block_hash = block.header.block_hash;
                r.block_number = block.header.height;
                r
            })
            .collect();
        Self {
            removals: Vec::new(),
            receipts,
            transactions: block.transactions.clone(),
            reconcile_marker: None,
        }
    }

    /// r1007 S3-3b: the index entries of one ACCEPTING block: the receipts of
    /// the transactions its mergeset execution ran (keyed by tx hash, indexed
    /// under the accepting block, carrying the including block), and those
    /// transactions' bodies. Skipped occurrences have no receipt.
    pub fn for_accepting_block(block: &Block, exec: &crate::acceptance::MergesetExecution) -> Self {
        let receipts = exec
            .receipts
            .iter()
            .map(|r| {
                let mut r = r.clone();
                r.block_hash = block.header.block_hash;
                r.block_number = block.header.height;
                r
            })
            .collect();
        Self {
            removals: Vec::new(),
            receipts,
            transactions: exec.executed.clone(),
            reconcile_marker: None,
        }
    }

    /// Append another batch's entries (removals stay ahead of puts at commit time).
    /// A marker change in `other` replaces this batch's.
    pub fn extend(&mut self, other: ReceiptIndexBatch) {
        self.removals.extend(other.removals);
        self.receipts.extend(other.receipts);
        self.transactions.extend(other.transactions);
        if other.reconcile_marker.is_some() {
            self.reconcile_marker = other.reconcile_marker;
        }
    }

    /// This batch with its marker change set to `marker`.
    pub fn with_marker(mut self, marker: ReceiptReconcileMarker) -> Self {
        self.reconcile_marker = Some(marker);
        self
    }
}

/// Trait for state storage to avoid circular dependency
pub trait StateStoreTrait: Send + Sync {
    fn put_account(
        &self,
        address: &Address,
        account: &crate::types::AccountState,
    ) -> anyhow::Result<()>;
    fn get_account(&self, address: &Address) -> anyhow::Result<Option<crate::types::AccountState>>;
    fn put_code(&self, code_hash: &Hash, code: &[u8]) -> anyhow::Result<()>;
    /// Read contract bytecode by `code_hash`. Default `Ok(None)` so test
    /// stores that don't persist code keep compiling.
    ///
    /// PIL-13b: the executor's in-memory `state_db` is a cache, not the
    /// source of truth — after restart it is empty until something
    /// warms it. The REVM Database trait impl
    /// (`crate::revm_adapter::StateDBAdapter::code_by_hash`) was reading
    /// directly from `state_db.get_code` and returning empty bytecode on
    /// miss, which silently turned every `eth_call` into a no-op (REVM
    /// saw the contract had no code, returned no output, the JSON-RPC
    /// handler emitted `0x`). The Database impl now falls through to
    /// this method on cache miss and warms `state_db` with what it
    /// finds.
    fn get_code(&self, _code_hash: &Hash) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    /// C6: Persist a contract storage slot
    fn put_storage(&self, address: &Address, key: &[u8], value: &[u8]) -> anyhow::Result<()>;
    /// Read a contract storage slot. Default `Ok(None)` so test stores
    /// that don't persist storage keep compiling.
    ///
    /// PIL-13b: same rationale as `get_code` above — REVM's `storage`
    /// trait method was hitting `state_db.get_storage` and returning
    /// zero on cache miss, masking real on-chain state. Now falls
    /// through to this method.
    fn get_storage(&self, _address: &Address, _key: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    /// C6: Delete a contract storage slot
    fn delete_storage(&self, address: &Address, key: &[u8]) -> anyhow::Result<()>;

    /// Delete an account. Used by the execute-on-receive reorg store
    /// reconciliation to remove accounts that a reverted (abandoned) branch
    /// created but the post-reorg chain does not have. Default `Ok(())` so test
    /// stores that don't persist accounts keep compiling.
    fn delete_account(&self, _address: &Address) -> anyhow::Result<()> {
        Ok(())
    }

    /// Persist all finalized account and storage mutations in one state batch.
    ///
    /// K1.1: producer-finalized state must be atomic and durable. The real
    /// RocksDB-backed `StateStore` overrides this with one `WriteBatch`
    /// committed via `write_batch_sync`. The default preserves compatibility
    /// for test stores that implement only the older point-write methods.
    fn write_state_batch_sync(
        &self,
        accounts: &[(Address, crate::types::AccountState)],
        storage: &[StateStorageChange],
    ) -> anyhow::Result<()> {
        for (address, account) in accounts {
            self.put_account(address, account)?;
        }
        for change in storage {
            match &change.value {
                Some(value) => self.put_storage(&change.address, &change.key, value)?,
                None => self.delete_storage(&change.address, &change.key)?,
            }
        }
        Ok(())
    }

    /// SRP-S3b (restart/crash consistency): atomically persist the finalized state
    /// batch AND the applied-tip pointer (block hash + height) in ONE write batch, so
    /// the durable flat state can NEVER be out of step with the committed block across a
    /// crash/restart. Before this, the producer/receiver wrote state and the applied-tip
    /// in SEPARATE writes: an interrupt between them left the state one block-reward ahead
    /// of the committed block (block-2345), and on restart the reloaded state root != the
    /// committed root → the node forked (now: SRP-S3 boot hard-fail). The real RocksDB
    /// `StateStore` overrides this with a single cross-CF `WriteBatch`; the default here
    /// writes state then tip (non-atomic — only used by in-memory test stores, where a
    /// crash mid-write is not modeled). `applied_tip = None` means "state only".
    ///
    /// C1-R: `index` is the block's RPC receipt index, committed in the same batch
    /// (see [`ReceiptIndexBatch`]); the default writes it last via
    /// [`Self::put_receipt_index`].
    ///
    /// `models_jobs`: the block's model and training-job pre-images (see
    /// [`BlockUndo::models_jobs`]), kept in the block's undo record in the same
    /// batch; `None` when the caller has no pre-block state. Stores that keep
    /// no undo records ignore it.
    fn write_state_batch_with_applied_tip(
        &self,
        accounts: &[(Address, crate::types::AccountState)],
        storage: &[StateStorageChange],
        applied_tip: Option<(Hash, u64)>,
        index: &ReceiptIndexBatch,
        _models_jobs: Option<&ModelJobUndo>,
    ) -> anyhow::Result<()> {
        self.write_state_batch_sync(accounts, storage)?;
        if !index.is_empty() {
            self.put_receipt_index(index)?;
        }
        if let Some((hash, height)) = applied_tip {
            self.put_applied_tip_meta(&hash, height)?;
        }
        Ok(())
    }

    /// #126 (crash-consistent reorg commit): atomically persist a REORG store
    /// reconciliation — account puts + storage changes + account DELETIONS +
    /// contract CODE + the applied-tip pointer — in ONE fsync'd write batch.
    ///
    /// The linear/produce commit path is already crash-consistent (one fsync'd
    /// batch via [`Self::write_state_batch_with_applied_tip`]). The reorg path was
    /// NOT: `reconcile_store_from` wrote the account/storage diff in a sync batch
    /// WITHOUT the tip, then advanced the applied tip through a SEPARATE, non-fsync
    /// `put_cf`, and issued account-deletes + code as further separate point writes.
    /// A kill-9 between the synced state batch and the tip write left a durable tip
    /// out of step with durable state → on restart the reloaded root != the committed
    /// root → genesis-replay "snapshot fallback", and a producer could then seal on
    /// the stale self-consistent tip → FORK. Routing deletes, code AND the tip through
    /// the same `write_batch_sync` closes that window: the whole reconciliation commits
    /// or nothing does.
    ///
    /// VERIFY-255-F1-L1 (crash-sweep harness gap): this is a REQUIRED trait method —
    /// there is deliberately NO default impl. A non-atomic default (state, then deletes,
    /// then code, then the tip, as separate writes) is exactly the pre-#126 shape whose
    /// kill-9 window forks the fleet; worse, it let the adopted crash sweep pass even
    /// when the real atomic impl was deleted, because the sweep's abort counter wraps
    /// this ONE call — a fallback that issues its sub-writes directly on the inner store
    /// bypasses the counter, so no abort point ever lands mid-reorg-batch and the sweep
    /// stays GREEN. Requiring the method turns any store that does NOT commit the reorg
    /// as one synced batch into a COMPILE error, so deleting the real
    /// `StateStore::write_reorg_batch_sync` turns the sweep RED (it no longer compiles)
    /// instead of silently passing. Store-less test doubles must supply an explicit impl
    /// (a faithful single-batch one, or a delegating one) rather than inherit a default.
    /// The real RocksDB-backed `StateStore` implements it with a single cross-CF
    /// `WriteBatch` fsync'd once via `write_batch_sync`.
    ///
    /// C1-R: `index` carries the receipt-index changes of the reorg (abandoned
    /// blocks' receipts removed, the winning branch's written) in the same batch.
    ///
    /// `undo`: the undo records of the winning branch's last reorg-window blocks,
    /// committed in the same batch (the store keeps one per applied height for
    /// the last window; see [`BlockUndo`]). Empty leaves the kept records as
    /// they are (the revert to the fork point, and every abort).
    #[allow(clippy::too_many_arguments)]
    fn write_reorg_batch_sync(
        &self,
        accounts: &[(Address, crate::types::AccountState)],
        storage: &[StateStorageChange],
        account_dels: &[Address],
        code: &[(Hash, Vec<u8>)],
        applied_tip: Option<(Hash, u64)>,
        index: &ReceiptIndexBatch,
        undo: &[BlockUndo],
    ) -> anyhow::Result<()>;

    /// Persist the applied-tip pointer (block hash + height). Default no-op for test
    /// stores; the real `StateStore` writes it to `CF_METADATA`. Used by the atomic
    /// [`Self::write_state_batch_with_applied_tip`] default fallback.
    fn put_applied_tip_meta(&self, _hash: &Hash, _height: u64) -> anyhow::Result<()> {
        Ok(())
    }

    /// C1-R: persist a receipt index on its own (non-atomic fallback used only by
    /// the default [`Self::write_state_batch_with_applied_tip`]). Default no-op for
    /// in-memory test stores, which keep no receipt index; the real RocksDB
    /// `StateStore` overrides the batch methods and writes the index inside them.
    fn put_receipt_index(&self, _index: &ReceiptIndexBatch) -> anyhow::Result<()> {
        Ok(())
    }

    // ------------------------------------------------------------------------
    // CV-14: the MPT trie-node store. A CACHE of the state tries: a store that
    // keeps none (these defaults, in-memory test stores) only makes a restart
    // rebuild the trie from state; it never changes a root. `StateStore`
    // (RocksDB) overrides them.
    // ------------------------------------------------------------------------

    /// A trie node's RLP by its keccak256 hash.
    fn get_trie_node(&self, _hash: &[u8; 32]) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(None)
    }

    /// Store `nodes` (hash, RLP) and record `root` as the state root of the
    /// applied block at `height`. Records above `height` (an abandoned longer
    /// branch) are dropped.
    fn put_trie_nodes(
        &self,
        _height: u64,
        _root: &Hash,
        _nodes: &[([u8; 32], Vec<u8>)],
    ) -> anyhow::Result<()> {
        Ok(())
    }

    /// The state root recorded for the applied block at `height`.
    fn trie_root_at(&self, _height: u64) -> anyhow::Result<Option<Hash>> {
        Ok(None)
    }

    // ------------------------------------------------------------------------
    // Sprint P950-A-4 WP-A.4.3: MVCC account-version persistence.
    //
    // All methods have default no-op implementations so stores that don't
    // support versions compile unchanged. `StateStore` (the real RocksDB-
    // backed implementation) overrides them.
    //
    // If a store declines to persist versions, the tracker remains in-memory
    // only: correct for benchmarks and tests, non-durable across restart.
    // ------------------------------------------------------------------------

    /// Persist one account's version.
    fn put_account_version(&self, _address: &Address, _version: u64) -> anyhow::Result<()> {
        Ok(())
    }

    /// Persist many account versions in one batch.
    /// Default walks single-put — stores with native batch support should override.
    fn put_account_versions(&self, entries: &[(Address, u64)]) -> anyhow::Result<()> {
        for (addr, ver) in entries {
            self.put_account_version(addr, *ver)?;
        }
        Ok(())
    }

    /// Load every persisted account version. Called at executor startup.
    fn get_all_account_versions(&self) -> anyhow::Result<Vec<(Address, u64)>> {
        Ok(Vec::new())
    }

    /// Persist the MVCC global version counter.
    fn put_global_version(&self, _version: u64) -> anyhow::Result<()> {
        Ok(())
    }

    /// Load the MVCC global version counter. Called at executor startup.
    fn get_global_version(&self) -> anyhow::Result<Option<u64>> {
        Ok(None)
    }
}

/// Bridge trait to persist AI model metadata & artifacts in external storage layers.
pub trait AIModelStorage: Send + Sync {
    fn register_model(
        &self,
        model_id: ModelId,
        model_state: &ModelState,
        weight_cid: &str,
    ) -> anyhow::Result<()>;
    fn update_model_weights(
        &self,
        model_id: ModelId,
        weight_cid: &str,
        new_version: u32,
    ) -> anyhow::Result<()>;
}

/// Bridge trait to inform higher-level registries (e.g. MCP) about model lifecycle events.
#[async_trait]
pub trait ModelRegistryAdapter: Send + Sync {
    async fn register_model(
        &self,
        model_id: ModelId,
        model_state: &ModelState,
        artifact_cid: Option<&str>,
    ) -> anyhow::Result<()>;

    async fn update_model(
        &self,
        _model_id: ModelId,
        _model_state: &ModelState,
        _artifact_cid: Option<&str>,
    ) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Trait to delegate AI inference to an external service (e.g., MCP)
#[async_trait]
pub trait InferenceService: Send + Sync {
    /// Run inference and return (output bytes, extra gas used, provider address, provider fee in wei, optional proof bytes)
    async fn run_inference(
        &self,
        model_id: ModelId,
        input: Vec<u8>,
        max_gas: u64,
    ) -> Result<(Vec<u8>, u64, Address, U256, Option<Vec<u8>>), ExecutionError>;
}

/// Trait to pin and query artifact CIDs (e.g., IPFS)
#[async_trait]
pub trait ArtifactService: Send + Sync {
    async fn pin(&self, cid: &str, replicas: usize) -> Result<(), ExecutionError>;
    async fn status(&self, cid: &str) -> Result<String, ExecutionError>;
    async fn add(&self, data: &[u8]) -> Result<String, ExecutionError>;
}

/// Summary returned by `run_inference_preview`
pub struct InferencePreview {
    pub output: Vec<u8>,
    pub gas_used: u64,
    pub provider: Address,
    pub provider_fee: U256,
    pub proof: Option<Vec<u8>>,
    pub latency_ms: u64,
}

impl Executor {
    /// Create a new executor with chain ID from environment or default
    pub fn new(state_db: Arc<StateDB>) -> Self {
        // Check for chain ID from environment variable
        let chain_id = std::env::var("CITRATE_CHAIN_ID")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_CHAIN_ID);

        Self::with_chain_id(state_db, chain_id)
    }

    /// REM-N-03 / WP-H1.2: the production-default determinism mode for
    /// the inference precompile. Production callers
    /// (`Executor::with_chain_id`, `Executor::with_storage_and_chain_id`,
    /// and `Executor::new`) construct the precompile in this mode.
    /// Devnet / tests opt out via the `*_and_inference_mode` constructors
    /// or the `--allow-nondeterministic-inference` CLI flag (gated
    /// behind the `dev-mode` cargo feature on the node binary).
    pub const fn production_inference_mode() -> InferenceMode {
        InferenceMode::Strict
    }

    /// Create a new executor with explicit chain ID.
    ///
    /// REM-N-03 / WP-H1.2: in production, the inference precompile
    /// (0x0101 MODEL_INFERENCE, 0x0102 BATCH_INFERENCE) defaults to
    /// `InferenceMode::Strict` — calls return the C-01 gate error
    /// rather than running non-deterministic FP inference. Devnet may
    /// opt in via `with_chain_id_and_inference_mode` or via the
    /// `--allow-nondeterministic-inference` CLI flag (gated behind the
    /// `dev-mode` cargo feature on `node-app`).
    pub fn with_chain_id(state_db: Arc<StateDB>, chain_id: u64) -> Self {
        Self::with_chain_id_and_inference_mode(
            state_db,
            chain_id,
            Self::production_inference_mode(),
        )
    }

    /// REM-N-03 / WP-H1.2: explicit-mode constructor. Tests and devnet
    /// pass `InferenceMode::AllowNonDeterministic`; the production
    /// `with_chain_id` constructor delegates here with
    /// `InferenceMode::Strict`.
    pub fn with_chain_id_and_inference_mode(
        state_db: Arc<StateDB>,
        chain_id: u64,
        inference_mode: InferenceMode,
    ) -> Self {
        // Initialize Metal runtime and precompiles if available
        let precompile_executor = if cfg!(target_os = "macos") {
            match MetalRuntime::new() {
                Ok(runtime) => {
                    let inference_precompile =
                        InferencePrecompile::new_with_mode(Arc::new(runtime), inference_mode);
                    let executor = PrecompileExecutor::new().with_inference(inference_precompile);
                    Some(Arc::new(tokio::sync::RwLock::new(executor)))
                }
                Err(e) => {
                    warn!("Failed to initialize Metal runtime: {}", e);
                    None
                }
            }
        } else {
            None
        };

        info!(
            "Executor initialized with chain_id: {} inference_mode: {:?}",
            chain_id, inference_mode
        );

        Self {
            state_db,
            state_store: None,
            gas_schedule: GasSchedule::default(),
            inference_service: None,
            artifact_service: None,
            ai_storage: None,
            model_registry: None,
            precompile_executor,
            chain_id,
            block_context: std::sync::RwLock::new(crate::revm_adapter::BlockContext::default()),
            commit_coordinator: Arc::new(CommitCoordinator::new()),
            defer_persist: std::sync::atomic::AtomicBool::new(false),
            read_gate: parking_lot::RwLock::new(()),
            reward_policy: crate::block_rewards::new_shared_reward_policy(),
            validator_activation_height: std::sync::atomic::AtomicU64::new(u64::MAX),
            pba_hardening_height: std::sync::atomic::AtomicU64::new(
                citrate_consensus::hardening::pba_hardening_height().unwrap_or(u64::MAX),
            ),
            call_tracer: None,
            genesis_hash_recorder: citrate_consensus::tok1b_hardening::genesis_hash_recorder(),
        }
    }

    /// TOK1B: set the genesis-hash recorder explicitly (tests; the node uses the process
    /// store, see the field docs).
    pub fn with_genesis_hash_recorder(mut self, registry: Option<[u8; 20]>) -> Self {
        self.genesis_hash_recorder = registry;
        self
    }

    /// Get the configured chain ID
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Set the block context for the current block being executed (WP-Z.2).
    /// Called by the block producer before `execute_block_transactions()`.
    pub fn set_block_context(&self, ctx: crate::revm_adapter::BlockContext) {
        if let Ok(mut guard) = self.block_context.write() {
            *guard = ctx;
        }
    }

    /// Get a clone of the current block context.
    pub fn get_block_context(&self) -> crate::revm_adapter::BlockContext {
        self.block_context
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn with_storage<S: StateStoreTrait + 'static>(
        state_db: Arc<StateDB>,
        state_store: Option<Arc<S>>,
    ) -> Self {
        // Check for chain ID from environment variable, consistent with new()
        let chain_id = std::env::var("CITRATE_CHAIN_ID")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_CHAIN_ID);
        Self::with_storage_and_chain_id(state_db, state_store, chain_id)
    }

    /// REM-N-03 / WP-H1.2: production-default constructor with
    /// persistent state store. Defaults inference mode to
    /// `InferenceMode::Strict`; devnet must opt in via
    /// `with_storage_and_chain_id_and_inference_mode`.
    pub fn with_storage_and_chain_id<S: StateStoreTrait + 'static>(
        state_db: Arc<StateDB>,
        state_store: Option<Arc<S>>,
        chain_id: u64,
    ) -> Self {
        Self::with_storage_and_chain_id_and_inference_mode(
            state_db,
            state_store,
            chain_id,
            Self::production_inference_mode(),
        )
    }

    /// REM-N-03 / WP-H1.2: explicit-mode constructor with persistent
    /// state store. Devnet / tests pass
    /// `InferenceMode::AllowNonDeterministic`; production callers use
    /// `with_storage_and_chain_id` which forwards
    /// `InferenceMode::Strict`.
    pub fn with_storage_and_chain_id_and_inference_mode<S: StateStoreTrait + 'static>(
        state_db: Arc<StateDB>,
        state_store: Option<Arc<S>>,
        chain_id: u64,
        inference_mode: InferenceMode,
    ) -> Self {
        // Initialize Metal runtime and precompiles if available
        let precompile_executor = if cfg!(target_os = "macos") {
            match MetalRuntime::new() {
                Ok(runtime) => {
                    let inference_precompile =
                        InferencePrecompile::new_with_mode(Arc::new(runtime), inference_mode);
                    let executor = PrecompileExecutor::new().with_inference(inference_precompile);
                    Some(Arc::new(tokio::sync::RwLock::new(executor)))
                }
                Err(e) => {
                    warn!("Failed to initialize Metal runtime: {}", e);
                    None
                }
            }
        } else {
            None
        };

        info!(
            "Executor initialized with chain_id: {} inference_mode: {:?}",
            chain_id, inference_mode
        );

        // Sprint P950-A-4 WP-A.4.3: eager-load persisted MVCC versions
        // from RocksDB so per-account versions survive restart. The tracker
        // is correct-by-construction: we bump to the persisted values and
        // advance the global counter to at least the max of them, preserving
        // the spec invariant `accountVersion[a] <= globalVersion`.
        let state_store_dyn: Option<Arc<dyn StateStoreTrait>> =
            state_store.map(|s| s as Arc<dyn StateStoreTrait>);
        let commit_coordinator = Arc::new(CommitCoordinator::new());
        if let Some(store) = &state_store_dyn {
            let account_versions = store.get_all_account_versions().unwrap_or_else(|e| {
                warn!("account_versions eager-load failed: {} — starting fresh", e);
                Vec::new()
            });
            let persisted_global = store.get_global_version().unwrap_or_else(|e| {
                warn!("global_version eager-load failed: {} — starting fresh", e);
                None
            });

            let max_account_v = account_versions.iter().map(|(_, v)| *v).max().unwrap_or(0);
            let global_to_restore = persisted_global.unwrap_or(0).max(max_account_v);

            // Restore per-account versions
            let tracker = commit_coordinator.tracker();
            for (addr, v) in &account_versions {
                tracker.bump(*addr, crate::mvcc::ReadVersion::from_raw(*v));
            }

            // Advance globalVersion to the restored floor
            for _ in 0..global_to_restore {
                let _ = commit_coordinator.commit_writes_serialized(&WriteSet::new());
            }

            if !account_versions.is_empty() || persisted_global.is_some() {
                info!(
                    "MVCC restore: loaded {} per-account versions, global_version = {}",
                    account_versions.len(),
                    global_to_restore,
                );
            }
        }

        Self {
            state_db,
            state_store: state_store_dyn,
            gas_schedule: GasSchedule::default(),
            inference_service: None,
            artifact_service: None,
            ai_storage: None,
            model_registry: None,
            precompile_executor,
            chain_id,
            block_context: std::sync::RwLock::new(crate::revm_adapter::BlockContext::default()),
            commit_coordinator,
            defer_persist: std::sync::atomic::AtomicBool::new(false),
            read_gate: parking_lot::RwLock::new(()),
            reward_policy: crate::block_rewards::new_shared_reward_policy(),
            validator_activation_height: std::sync::atomic::AtomicU64::new(u64::MAX),
            pba_hardening_height: std::sync::atomic::AtomicU64::new(
                citrate_consensus::hardening::pba_hardening_height().unwrap_or(u64::MAX),
            ),
            call_tracer: None,
            genesis_hash_recorder: citrate_consensus::tok1b_hardening::genesis_hash_recorder(),
        }
    }

    /// Attach an inference service for MCP-backed inference execution
    pub fn with_inference_service(mut self, svc: Arc<dyn InferenceService>) -> Self {
        self.inference_service = Some(svc);
        self
    }

    /// Check whether an inference service has been configured.
    pub fn has_inference_service(&self) -> bool {
        self.inference_service.is_some()
    }

    /// Attach an artifact service for IPFS pinning and status
    pub fn with_artifact_service(mut self, svc: Arc<dyn ArtifactService>) -> Self {
        self.artifact_service = Some(svc);
        self
    }

    /// Attach persistent AI storage adapter (e.g., StorageManager bridge)
    pub fn with_ai_storage_adapter(mut self, storage: Arc<dyn AIModelStorage>) -> Self {
        self.ai_storage = Some(storage);
        self
    }

    /// Attach model registry adapter (e.g., MCP service bridge)
    pub fn with_model_registry_adapter(mut self, adapter: Arc<dyn ModelRegistryAdapter>) -> Self {
        self.model_registry = Some(adapter);
        self
    }

    /// Get reference to state database
    pub fn state_db(&self) -> &Arc<StateDB> {
        &self.state_db
    }

    fn get_account_from_store(&self, address: &Address) -> Option<crate::types::AccountState> {
        self.state_store
            .as_ref()
            .and_then(|store| match store.get_account(address) {
                Ok(account) => account,
                Err(e) => {
                    warn!("Failed to load account {} from state store: {}", address, e);
                    None
                }
            })
    }

    /// Return the persisted "latest" account state when storage exists.
    /// Falls back to in-memory state for test-only or non-persistent executors.
    pub fn get_canonical_account(&self, address: &Address) -> crate::types::AccountState {
        let _shared = if StateTransition::held_here() {
            None
        } else {
            Some(self.read_gate.read())
        };
        self.get_account_from_store(address)
            .unwrap_or_else(|| self.state_db.accounts.get_account(address))
    }

    /// Sync a model registration to the model registry adapter (e.g. MCP).
    /// This is safe to call from a synchronous context — it spawns a
    /// dedicated thread with its own tokio runtime to avoid deadlocks.
    pub fn sync_model_to_registry(
        &self,
        model_id: ModelId,
        model_state: &ModelState,
        artifact_cid: Option<&str>,
    ) {
        if let Some(adapter) = &self.model_registry {
            let adapter = adapter.clone();
            let state = model_state.clone();
            let cid = artifact_cid.map(|s| s.to_string());
            std::thread::spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        tracing::error!(
                            "sync_model_to_registry: failed to build tokio runtime: {}",
                            e
                        );
                        return;
                    }
                };
                if let Err(e) =
                    rt.block_on(adapter.register_model(model_id, &state, cid.as_deref()))
                {
                    tracing::warn!(
                        "sync_model_to_registry: MCP registration failed for {:?}: {}",
                        model_id,
                        e
                    );
                } else {
                    tracing::info!(
                        "sync_model_to_registry: model {:?} synced to MCP registry",
                        model_id
                    );
                }
            })
            .join()
            .ok();
        }
    }

    /// Persist all dirty accounts and storage slots from state_db to state_store.
    pub async fn persist_state_changes(&self) -> anyhow::Result<usize> {
        self.persist_state_changes_with_tip(None).await
    }

    /// SRP-S3b: persist dirty state AND (atomically) advance the durable applied-tip
    /// pointer to `applied_tip` in ONE write batch, so the durable flat state can never
    /// be out of step with the committed block across a crash/restart. The producer and
    /// the receiver pass the block they just executed as the tip; a `None` tip persists
    /// state only (legacy callers). Contract code (content-addressed) is written BEFORE
    /// the atomic batch, so a crash after code but before state leaves only harmless
    /// orphan code and never a committed tip whose code is missing.
    pub async fn persist_state_changes_with_tip(
        &self,
        applied_tip: Option<(Hash, u64)>,
    ) -> anyhow::Result<usize> {
        self.persist_state_changes_with_tip_and_index(applied_tip, &ReceiptIndexBatch::default())
            .await
    }

    /// C1-R: commit receipt-index changes on their own (no state, no tip) as one
    /// fsync'd batch. Used for rebuild bookkeeping that has no state change to ride
    /// with. A store-less executor keeps no receipt index, so this is a no-op there.
    pub async fn persist_receipt_index(&self, index: &ReceiptIndexBatch) -> anyhow::Result<()> {
        if index.is_empty() {
            return Ok(());
        }
        let _guard = self.commit_coordinator.acquire_exec_lock().await;
        match &self.state_store {
            Some(store) => store.put_receipt_index(index),
            None => Ok(()),
        }
    }

    /// C1-R: [`Self::persist_receipt_index`] for a startup path that cannot await
    /// (the canonical applicator's constructor settling an unfinished rebuild).
    /// Same store, same single fsync'd batch, but it does NOT take the exec lock:
    /// call it only before the executor runs blocks concurrently.
    pub fn persist_receipt_index_at_startup(
        &self,
        index: &ReceiptIndexBatch,
    ) -> anyhow::Result<()> {
        if index.is_empty() {
            return Ok(());
        }
        match &self.state_store {
            Some(store) => store.put_receipt_index(index),
            None => Ok(()),
        }
    }

    /// C1-R: [`Self::persist_state_changes_with_tip`] plus the block's RPC receipt
    /// index, all in the ONE atomic state batch: after a crash either the block's
    /// state, tip AND receipts are durable, or none of them are (and the block is
    /// re-applied on restart). The index never touches `state_db`, so it cannot move
    /// a state root.
    pub async fn persist_state_changes_with_tip_and_index(
        &self,
        applied_tip: Option<(Hash, u64)>,
        index: &ReceiptIndexBatch,
    ) -> anyhow::Result<usize> {
        self.persist_state_changes_with_undo(applied_tip, index, None)
            .await
    }

    /// [`Self::persist_state_changes_with_tip_and_index`] plus the block's model
    /// and training-job pre-images, committed in its undo record in the SAME
    /// batch (see [`BlockUndo::models_jobs`]): after a crash the record is
    /// either complete or absent with the block, never half-written.
    pub async fn persist_state_changes_with_undo(
        &self,
        applied_tip: Option<(Hash, u64)>,
        index: &ReceiptIndexBatch,
        models_jobs: Option<&ModelJobUndo>,
    ) -> anyhow::Result<usize> {
        let _guard = self.commit_coordinator.acquire_exec_lock().await;
        if let Some(store) = &self.state_store {
            let dirty_accounts = self.state_db.accounts.get_dirty_accounts();
            let mut account_changes = Vec::with_capacity(dirty_accounts.len());

            for address in dirty_accounts {
                let account = self.state_db.accounts.get_account(&address);
                account_changes.push((address, account));
            }

            // C6 fix: Also persist dirty contract storage slots.
            // K1.1: account and storage mutations are committed together by
            // the storage backend, rather than by a loop of independent puts.
            let dirty_storage = self.state_db.take_dirty_storage();
            let mut storage_changes = Vec::with_capacity(dirty_storage.len());
            for (address, key) in dirty_storage {
                storage_changes.push(StateStorageChange {
                    value: self.state_db.get_storage(&address, &key),
                    address,
                    key,
                });
            }

            // Persist contract code deployed since the last commit (deferred from
            // `set_code`) FIRST — content-addressed, so orphan code on a crash is
            // harmless, whereas a committed tip whose code is missing would not be.
            for (code_hash, code) in self.state_db.take_dirty_code() {
                store.put_code(&code_hash, &code)?;
            }

            let count = account_changes.len().saturating_add(storage_changes.len());
            // Write state + the applied-tip pointer ATOMICALLY. Always write when a tip
            // is supplied (even with 0 dirty changes — the tip must still advance).
            if count > 0 || applied_tip.is_some() || !index.is_empty() {
                store.write_state_batch_with_applied_tip(
                    &account_changes,
                    &storage_changes,
                    applied_tip,
                    index,
                    models_jobs,
                )?;
            }

            // CV-14: the applied block's trie nodes, after its state.
            if let Some((_, height)) = applied_tip {
                self.persist_trie_nodes_at(store.as_ref(), height);
            }

            // Commit state DB (clears dirty tracking)
            self.state_db.commit();
            Ok(count)
        } else {
            Ok(0) // No storage configured, nothing to persist
        }
    }

    /// Store raw artifact bytes via configured artifact service
    pub async fn add_artifact(&self, data: &[u8]) -> Result<String, ExecutionError> {
        if let Some(svc) = &self.artifact_service {
            svc.add(data).await
        } else {
            Err(ExecutionError::Reverted(
                "Artifact service not configured".into(),
            ))
        }
    }

    /// Get account balance. A read only: see [`Self::peek_account`].
    pub fn get_balance(&self, address: &Address) -> U256 {
        self.peek_account(address).balance
    }

    /// Get account nonce. A read only: see [`Self::peek_account`].
    pub fn get_nonce(&self, address: &Address) -> u64 {
        self.peek_account(address).nonce
    }

    /// Get contract code hash. A read only: see [`Self::peek_account`].
    pub fn get_code_hash(&self, address: &Address) -> Hash {
        self.peek_account(address).code_hash
    }

    /// The account as the working set holds it, else as the store holds it,
    /// else empty. NEVER changes the working set.
    ///
    /// This is the read every caller outside execution uses (mempool admission,
    /// block-candidate selection, RPC, tools). A read that loaded the store's
    /// copy into the working set (the former `get_*`) could, concurrently with a
    /// reorg, pin the abandoned branch's account in memory: the store still
    /// holds that branch until the reconcile after the snapshot restore, and the
    /// restore itself clears and refills the resident map. The reapply then ran
    /// the winning branch on that account, and its commitments did not
    /// reproduce. Execution's own reads load through [`Self::resident_account`].
    fn peek_account(&self, address: &Address) -> crate::types::AccountState {
        let _shared = if StateTransition::held_here() {
            None
        } else {
            Some(self.read_gate.read())
        };
        if self.state_db.accounts.exists(address) {
            return self.state_db.accounts.get_account(address);
        }
        self.get_account_from_store(address)
            .unwrap_or_else(|| self.state_db.accounts.get_account(address))
    }

    /// Execution's read: the working-set account, loaded from the store on a
    /// miss so a following write updates the committed account rather than an
    /// empty one. Only the apply, produce and settle paths call it, which own
    /// the working set while they run.
    /// TOK1B E-6: whether `addr` may hold SALT after the current step. Always on other
    /// geneses; on TOK1B only an exempt holder or an account with code (the pending code
    /// `pending_code` when the step wrote one, else the resident code).
    pub(crate) fn tok1b_may_hold(&self, addr: &Address, pending_code: Option<&[u8]>) -> bool {
        use citrate_consensus::tok1b_eoa::{exempt_holder, holder_rule_active};
        if !holder_rule_active(eoa_policy()) || exempt_holder(&addr.0) {
            return true;
        }
        match pending_code {
            Some(code) => !code.is_empty(),
            None => {
                let h = self.resident_account(addr).code_hash;
                h != Hash::default() && h != mergeset::empty_code_hash()
            }
        }
    }

    /// TOK1B E-6: the lowest address whose balance this transaction raised (pending write
    /// above the resident pre-transaction balance) that may not hold SALT, if any. `None`
    /// on every other genesis.
    fn tok1b_codeless_gain(&self, journal: &crate::mvcc::ScratchJournal) -> Option<Address> {
        if !citrate_consensus::tok1b_eoa::holder_rule_active(eoa_policy()) {
            return None;
        }
        journal
            .iter_writes()
            .filter_map(|(addr, w)| w.new_balance.map(|b| (addr, b, w.new_code.as_deref())))
            .filter(|(addr, b, code)| {
                *b > self.resident_account(addr).balance && !self.tok1b_may_hold(addr, *code)
            })
            .map(|(addr, _, _)| *addr)
            .min_by_key(|a| a.0)
    }

    pub(crate) fn resident_account(&self, address: &Address) -> crate::types::AccountState {
        if !self.state_db.accounts.exists(address) {
            if let Some(account) = self.get_account_from_store(address) {
                self.state_db.accounts.load_account(*address, account);
            }
        }
        self.state_db.accounts.get_account(address)
    }

    /// A working-set transition (a snapshot restore, then the store reconcile
    /// that matches it): external reads wait until it is dropped. Held across
    /// synchronous code only. Re-entrant on the holding thread, so the restore
    /// and reconcile it brackets can take it again.
    pub fn state_transition(&self) -> StateTransition<'_> {
        StateTransition::enter(&self.read_gate)
    }

    /// Get the state root hash from the current state database
    ///
    /// The state root is a cryptographic commitment to the entire state.
    /// This enables state verification without full state access.
    pub fn get_state_root(&self) -> anyhow::Result<Hash> {
        self.state_db.get_root_hash()
    }

    /// Set account balance
    pub fn set_balance(&self, address: &Address, balance: U256) {
        self.state_db.accounts.set_balance(*address, balance);

        // Persist eagerly unless deferring (during apply_block execution the
        // account is dirty-tracked and persisted by persist_state_changes /
        // reconcile_store_from instead — review finding E).
        if !self.defer_persist() {
            if let Some(store) = &self.state_store {
                let account = self.state_db.accounts.get_account(address);
                if let Err(e) = store.put_account(address, &account) {
                    error!("Failed to persist account balance: {}", e);
                }
            }
        }
    }

    #[inline]
    fn defer_persist(&self) -> bool {
        self.defer_persist.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Set the account nonce (`count`: the EVM transaction counter, not a cryptographic nonce).
    pub fn set_nonce(&self, address: &Address, count: u64) {
        self.state_db.accounts.set_nonce(*address, count);

        // Persist eagerly unless deferring (see set_balance — review finding E).
        if !self.defer_persist() {
            if let Some(store) = &self.state_store {
                let account = self.state_db.accounts.get_account(address);
                if let Err(e) = store.put_account(address, &account) {
                    error!("Failed to persist account nonce: {}", e);
                }
            }
        }
    }

    /// Set contract code
    /// Register a genesis AI model from raw ONNX bytes.
    ///
    /// Computes a deterministic model hash from the bytes and registers it
    /// in the state DB. Used by the shared genesis initialization to ensure
    /// all nodes register the same model with the same hash.
    pub fn register_genesis_model_from_bytes(
        &self,
        onnx_bytes: &[u8],
        name: &str,
        created_at: u64,
    ) {
        use crate::types::{AccessPolicy, ModelId, ModelMetadata, ModelState, UsageStats};
        use citrate_consensus::types::Hash;
        use sha3::{Digest, Keccak256};

        let mut hasher = Keccak256::new();
        hasher.update(onnx_bytes);
        let arr: [u8; 32] = hasher.finalize().into();

        let model_hash = Hash::new(arr);
        let model_id = ModelId(model_hash);

        let metadata = ModelMetadata {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            description: "Genesis semantic model placeholder".to_string(),
            framework: "ONNX".to_string(),
            input_shape: vec![1, 128],
            output_shape: vec![1, 128],
            size_bytes: onnx_bytes.len() as u64,
            created_at,
        };

        let model_state = ModelState {
            owner: Address::zero(),
            model_hash,
            version: 1,
            metadata,
            access_policy: AccessPolicy::Public,
            usage_stats: UsageStats::default(),
        };

        match self.state_db.register_model(model_id, model_state) {
            Ok(_) => info!("Registered genesis model: {:?}", model_id),
            Err(e) => warn!("Failed to register genesis model: {}", e),
        }
    }

    pub fn set_code(&self, address: &Address, code: Vec<u8>) {
        // `state_db.set_code` inserts the code, records its hash in the dirty-code
        // set, and marks the owning account dirty. Persist eagerly unless deferring
        // (during apply_block the code + account are dirty-tracked and persisted by
        // persist_state_changes / reconcile_store_from — review finding E). Without
        // deferral (genesis init, RPC) the old eager behavior is preserved.
        let code_hash = self.state_db.set_code(*address, code.clone());
        self.state_db.accounts.set_code_hash(*address, code_hash);

        if !self.defer_persist() {
            if let Some(store) = &self.state_store {
                if let Err(e) = store.put_code(&code_hash, &code) {
                    error!("Failed to persist contract code: {}", e);
                }
                let account = self.state_db.accounts.get_account(address);
                if let Err(e) = store.put_account(address, &account) {
                    error!("Failed to persist account code hash: {}", e);
                }
            }
        }
    }

    /// Set one contract storage slot (genesis only: a ceremony state dump carries
    /// storage). Persisted eagerly unless deferring, like [`Self::set_code`]. A zero
    /// value is not written.
    pub fn set_genesis_storage(&self, address: &Address, slot: [u8; 32], value: [u8; 32]) {
        if value == [0u8; 32] {
            return;
        }
        self.state_db
            .set_storage(*address, slot.to_vec(), value.to_vec());
        if !self.defer_persist() {
            if let Some(store) = &self.state_store {
                if let Err(e) = store.put_storage(address, &slot, &value) {
                    error!("Failed to persist genesis storage: {}", e);
                }
            }
        }
    }

    /// Calculate state root
    pub fn calculate_state_root(&self) -> Hash {
        self.state_db.calculate_state_root()
    }

    /// SRP-S4: a READ-ONLY state root for RPC / diagnostics. `calculate_state_root`
    /// does a `set_account` write-back on the shared resident map (state_db.rs), so
    /// calling it from a lock-free RPC handler (e.g. `get_state_root`) races the block
    /// producer's fold. This folds an ISOLATED copy of committed state instead, so it
    /// NEVER mutates the shared consensus `state_db`.
    pub fn state_root_readonly(&self) -> Hash {
        let iso = Arc::new(StateDB::new());
        let snapshot = {
            // Never a half-restored working set (see `read_gate`).
            let _shared = if StateTransition::held_here() {
                None
            } else {
                Some(self.read_gate.read())
            };
            self.state_db.snapshot()
        };
        iso.restore(snapshot);
        iso.calculate_state_root()
    }

    /// EXECUTE-ON-RECEIVE (reorg): capture a full, restorable snapshot of world
    /// state (accounts + storage + models + jobs + the accumulating state trie).
    /// Used by the reorg snapshot ring to retain the state as-of each applied
    /// block within the reorg window so a fork can be reverted to its fork point.
    pub fn state_snapshot(&self) -> crate::state::StateSnapshot {
        self.state_db.snapshot()
    }

    /// EXECUTE-ON-RECEIVE (reorg): restore world state to a previously captured
    /// snapshot (byte-exact, incl. the accumulating state trie). Reverts the
    /// in-memory state to a fork point before re-applying the winning branch.
    pub fn state_restore(&self, snapshot: crate::state::StateSnapshot) {
        let _transition = self.state_transition();
        self.state_db.restore(snapshot)
    }

    /// Producer: open one block-production round. Until
    /// [`ProductionRound::commit`] is called, account writes are deferred to
    /// the end-of-round persist (the same deferral `apply_block` uses), and
    /// dropping the round (an early `return`, a `?`, or a panic unwinding
    /// through the producer) restores the world state and block context
    /// captured here. Without it an aborted round left the executor
    /// partially advanced while the applied tip stayed put.
    pub fn begin_production_round(&self) -> ProductionRound<'_> {
        let defer = DeferGuard::engage(&self.defer_persist);
        let model_job_generation = self.state_db.model_job_generation();
        ProductionRound {
            executor: self,
            snapshot: Some(self.state_db.snapshot()),
            model_job_generation,
            block_context: self.get_block_context(),
            defer: Some(defer),
        }
    }

    /// EXECUTE-ON-RECEIVE (reorg, HIGH-2): make the durable store match CURRENT
    /// in-memory world state, given the store presently reflects `baseline`.
    ///
    /// A reorg reverts in-memory state via the snapshot ring but the durable
    /// store has no rollback — after switching branches the store still holds the
    /// abandoned branch's per-block writes. This writes the account + storage
    /// diff (`baseline` → current) to the store: changed entries are put, entries
    /// the abandoned branch created but the new chain lacks are deleted. Called
    /// once after a reorg settles, so RocksDB matches memory and a restart-after-
    /// reorg hydrates the correct state. No-op without a configured store.
    ///
    /// Correctness rests on `baseline` being exactly what the store reflects: the
    /// reorg captures it before reverting, and the pre-reorg forward path
    /// (`apply_block`, per block) kept store == in-memory, so it holds.
    /// `applied_tip`: the durable tip the store should name AFTER this reconcile —
    /// #126 threads it through so the tip lands in the SAME fsync'd batch as the
    /// reconciled state, and the caller passes the committed point each reconcile
    /// leaves the store at (winning tip on success, fork point on the pre-reapply
    /// revert, prior tip on abort). `None` writes state only (leaves the tip put) —
    /// used by test-level mechanic checks that do not exercise the tip.
    pub fn reconcile_store_from(
        &self,
        baseline: &crate::state::StateSnapshot,
        applied_tip: Option<(Hash, u64)>,
    ) -> anyhow::Result<()> {
        self.reconcile_store_from_with_index(baseline, applied_tip, &ReceiptIndexBatch::default())
    }

    /// C1-R: [`Self::reconcile_store_from`] plus receipt-index changes (abandoned
    /// blocks' receipts removed, the newly executed branch's written) in the SAME
    /// fsync'd reorg batch, so the durable receipts always describe the blocks
    /// executed up to the durable applied tip.
    pub fn reconcile_store_from_with_index(
        &self,
        baseline: &crate::state::StateSnapshot,
        applied_tip: Option<(Hash, u64)>,
        index: &ReceiptIndexBatch,
    ) -> anyhow::Result<()> {
        self.reconcile_store_from_with_undo(baseline, applied_tip, index, &[])
    }

    /// [`Self::reconcile_store_from_with_index`] plus the undo records of the
    /// newly executed branch (see [`BlockUndo`]) in the same fsync'd batch, so
    /// the kept records always describe the durable applied chain.
    pub fn reconcile_store_from_with_undo(
        &self,
        baseline: &crate::state::StateSnapshot,
        applied_tip: Option<(Hash, u64)>,
        index: &ReceiptIndexBatch,
        undo: &[BlockUndo],
    ) -> anyhow::Result<()> {
        use std::collections::{HashMap, HashSet};
        let _transition = self.state_transition();
        let store = match &self.state_store {
            Some(s) => s,
            None => return Ok(()),
        };
        let current = self.state_db.snapshot();

        // --- accounts ---
        let base_accts: HashMap<Address, crate::types::AccountState> =
            baseline.account_entries().iter().cloned().collect();
        let cur_accts: HashMap<Address, crate::types::AccountState> =
            current.account_entries().iter().cloned().collect();
        let mut account_puts: Vec<(Address, crate::types::AccountState)> = Vec::new();
        for (addr, acct) in &cur_accts {
            if base_accts.get(addr) != Some(acct) {
                account_puts.push((*addr, acct.clone()));
            }
        }
        let account_dels: Vec<Address> = base_accts
            .keys()
            .filter(|a| !cur_accts.contains_key(*a))
            .copied()
            .collect();

        // --- contract storage ---
        let base_storage = baseline.storage_map();
        let cur_storage = current.storage_map();
        let empty = HashMap::new();
        let contracts: HashSet<Address> = base_storage
            .keys()
            .chain(cur_storage.keys())
            .copied()
            .collect();
        let mut storage_changes: Vec<StateStorageChange> = Vec::new();
        for addr in contracts {
            let b = base_storage.get(&addr).unwrap_or(&empty);
            let c = cur_storage.get(&addr).unwrap_or(&empty);
            let keys: HashSet<&Vec<u8>> = b.keys().chain(c.keys()).collect();
            for key in keys {
                let cur_val = c.get(key);
                if cur_val != b.get(key) {
                    storage_changes.push(StateStorageChange {
                        address: addr,
                        key: key.clone(),
                        // Some(v) writes the slot; None deletes it (see StateStorageChange).
                        value: cur_val.cloned(),
                    });
                }
            }
        }

        // #126: accounts + storage + account-deletes + contract code + the applied-tip
        // pointer commit in ONE fsync'd batch (`write_reorg_batch_sync`). Previously the
        // account/storage diff went through a sync batch WITHOUT the tip, and the deletes,
        // code and tip were SEPARATE (the tip via a non-fsync `put_cf`) — a crash between
        // them tore durable state from the durable tip and forked the node on restart.
        //
        // Contract code deployed on the winning branch is deferred from `set_code`; it is
        // content-addressed, so any leftover code from an abandoned branch is an
        // unreferenced (harmless) orphan.
        let code = self.state_db.take_dirty_code();
        let must_commit = !account_puts.is_empty()
            || !storage_changes.is_empty()
            || !account_dels.is_empty()
            || !code.is_empty()
            || applied_tip.is_some()
            || !index.is_empty()
            || !undo.is_empty();
        if must_commit {
            store.write_reorg_batch_sync(
                &account_puts,
                &storage_changes,
                &account_dels,
                &code,
                applied_tip,
                index,
                undo,
            )?;
        }
        // CV-14: the winning tip's trie nodes, after its state.
        if let Some((_, height)) = applied_tip {
            self.persist_trie_nodes_at(store.as_ref(), height);
        }
        Ok(())
    }

    /// CV-14: hand the current state's new trie nodes to `store`, recorded as
    /// the root of the applied block at `height` (only under the MPT rule).
    /// The node store is a cache (see `StateStoreTrait::get_trie_node`), so a
    /// failed write is logged and the block stays committed: a restart then
    /// rebuilds the trie from state.
    fn persist_trie_nodes_at(&self, store: &dyn StateStoreTrait, height: u64) {
        if !crate::mpt_state_root::mpt_state_root_active(height) {
            return;
        }
        let mut write =
            |root: &Hash, nodes: &[([u8; 32], Vec<u8>)]| store.put_trie_nodes(height, root, nodes);
        match self.state_db.persist_trie_nodes(&mut write) {
            Ok((root, n)) => debug!(
                "trie nodes persisted: height {height}, root {}, {n} new node(s)",
                hex::encode(&root.as_bytes()[..8])
            ),
            Err(e) => {
                warn!("trie nodes not persisted at height {height} (restart will rebuild): {e}")
            }
        }
    }

    /// EXECUTE-ON-RECEIVE — the verified, revertible state-application atom.
    ///
    /// Applies a canonical block's transactions to world state, credits the block's
    /// reward(s), then VERIFIES the resulting state root equals the block's claimed
    /// `state_root`. On any transaction error or a root mismatch it REVERTS — world
    /// state is left byte-identical (invariant I3) — and returns an error, so the caller
    /// rejects the block. On success it persists and returns the verified root.
    ///
    /// `coinbase` feeds the EVM COINBASE opcode + block context (recovered from
    /// `block.header.coinbase` for v>=2 blocks — the field that makes state_root
    /// reproducible by receivers). `reward` computes the post-execution mints the
    /// producer applied, e.g. `[(beneficiary, validator_reward), (treasury, treasury_reward)]`,
    /// from the executed receipts (see [`RewardFn`]) — supplied by the caller so this atom
    /// stays free of reward/economics policy (and so
    /// the VALIDATOR-S1 §R' on-chain reward path can slot in as just another credit list).
    ///
    /// Revert safety: `execute_transaction` drains its journal into `state_db` on commit
    /// (nothing persists to the store until `persist_state_changes`), and
    /// `state_db.snapshot()/restore()` captures/restores the full account+storage+dirty
    /// state — so a rejected block touches neither in-memory state nor the store. The
    /// commit-coordinator version counter is monotonic and advancing it under a reverted
    /// apply is benign for the sequential caller. See
    /// docs/consensus/EXECUTE_ON_RECEIVE_state_application.md §2.2/§2.5.
    pub async fn apply_block(
        &self,
        block: &Block,
        coinbase: [u8; 20],
        reward: RewardFn<'_>,
    ) -> Result<Hash, ExecutionError> {
        self.apply_block_inner(block, coinbase, reward, true, true)
            .await
            .map(|(root, _)| root)
    }

    /// TRUSTED LOCAL REPLAY (canonical recovery): like [`Self::apply_block`]
    /// (executes, settles rewards, persists + advances the applied tip), but SKIPS
    /// the per-block state-root recompute. `calculate_state_root` rebuilds the whole
    /// account trie from scratch every call (SRP purity), so verifying every block
    /// while re-applying tens of thousands of already-validated local blocks is an
    /// ~O(N^2) wall (hours). Execution reads account state from the resident map,
    /// not the trie, so the state still advances correctly; the caller MUST verify
    /// the FINAL head root once (a single wrong block yields a wrong final root).
    /// Only ever used to re-apply blocks this node already validated + stored.
    pub async fn apply_block_trusted(
        &self,
        block: &Block,
        coinbase: [u8; 20],
        reward: RewardFn<'_>,
    ) -> Result<Hash, ExecutionError> {
        self.apply_block_inner(block, coinbase, reward, true, false)
            .await
            .map(|(root, _)| root)
    }

    /// EXECUTE-ON-RECEIVE (reorg): like [`Self::apply_block`], but advances only
    /// IN-MEMORY state — it does NOT persist to the durable store. The reorg
    /// re-applies a candidate branch this way so that an aborted reorg leaves the
    /// store untouched (nothing to roll back), and the driver reconciles the store
    /// once, via [`Self::reconcile_store_from`], only after the reorg fully
    /// succeeds. Revert-on-failure semantics are identical to `apply_block`.
    pub async fn apply_block_no_persist(
        &self,
        block: &Block,
        coinbase: [u8; 20],
        reward: RewardFn<'_>,
    ) -> Result<Hash, ExecutionError> {
        self.apply_block_inner(block, coinbase, reward, false, true)
            .await
            .map(|(root, _)| root)
    }

    /// C1-R: [`Self::apply_block_no_persist`] that also returns the block's
    /// receipts (positionally aligned with `block.transactions`), so the reorg
    /// driver can commit them with the winning branch's store reconcile.
    pub async fn apply_block_no_persist_with_receipts(
        &self,
        block: &Block,
        coinbase: [u8; 20],
        reward: RewardFn<'_>,
    ) -> Result<(Hash, Vec<TransactionReceipt>), ExecutionError> {
        self.apply_block_inner(block, coinbase, reward, false, true)
            .await
    }

    /// Returns the verified (or, for a trusted replay, claimed) state root and the
    /// block's receipts. With `persist`, the receipts are committed to the RPC
    /// receipt index in the same atomic batch as the state and applied tip (C1-R).
    async fn apply_block_inner(
        &self,
        block: &Block,
        coinbase: [u8; 20],
        reward: RewardFn<'_>,
        persist: bool,
        verify_root: bool,
    ) -> Result<(Hash, Vec<TransactionReceipt>), ExecutionError> {
        // Defer eager persistence for the whole apply (execution + reward
        // crediting + contract deploys): set_balance/set_code/set_nonce mutate
        // in-memory + dirty-tracking only, so a `no_persist` apply writes nothing
        // durable. The guard restores the prior value on every exit path (review
        // finding E). Durable writes happen at the end (persist=true) via
        // persist_state_changes, or later via reconcile_store_from (reorg success).
        let _defer_guard = DeferGuard::engage(&self.defer_persist);

        // PBA-R2 import gate, before any state is touched. Below the activation
        // height legacy validity is unchanged (never re-judged).
        self.verify_block_body(block)?;

        let model_job_generation = self.state_db.model_job_generation();
        let snapshot = self.state_db.snapshot();
        let prev_ctx = self.get_block_context();

        // Same block context the producer used: this block's ECVRF beacon as prevrandao,
        // and the committed coinbase for the COINBASE opcode.
        self.set_block_context(crate::revm_adapter::BlockContext {
            coinbase,
            prevrandao: *block.header.vrf_reveal.output.as_bytes(),
            block_hashes: std::collections::HashMap::new(),
            gas_limit: None,
        });

        // Capture receipts so §R' can levy the priority fee on the EXACT gas each
        // tx was charged — the same receipts the producer built. Positionally
        // aligned with `block.transactions` (both iterate the committed list).
        let mut receipts: Vec<TransactionReceipt> = Vec::with_capacity(block.transactions.len());
        for tx in &block.transactions {
            match self.execute_transaction(block, tx).await {
                Ok(receipt) => receipts.push(receipt),
                Err(e) => {
                    // A hard tx error means the block shouldn't have included it → invalid block.
                    self.state_db.restore(snapshot);
                    self.set_block_context(prev_ctx);
                    return Err(e);
                }
            }
        }

        // The basic block-reward credits are derived HERE, after execution, from
        // the executed receipts, via the caller-injected reward function. The
        // producer runs the same function over the same deterministic receipts,
        // so both credit byte-identical mints. An uncomputable reward rejects
        // the block (world state reverted).
        let reward_credits = match reward(block, &receipts) {
            Ok(c) => c,
            Err(e) => {
                self.state_db.restore(snapshot);
                self.set_block_context(prev_ctx);
                return Err(e);
            }
        };
        let reward_credits: &[(Address, U256)] = &reward_credits;

        // Post-execution reward settlement — the SINGLE shared entrypoint the
        // PRODUCER also calls (node/src/producer.rs). It applies the basic block
        // reward `reward_credits` AND, at/above the VALIDATOR-S1 activation, runs
        // the §R' priority-fee vesting + its import rules. Byte-identical to the
        // producer because it is literally the same function on the same inputs.
        // Any rejection reverts world state (invalid block).
        if let Err(e) = self
            .settle_block_rewards(
                block.header.height,
                coinbase,
                *block.header.proposer_pubkey.as_bytes(),
                block.header.base_fee_per_gas,
                &block.transactions,
                &receipts,
                reward_credits,
            )
            .await
        {
            self.state_db.restore(snapshot);
            self.set_block_context(prev_ctx);
            return Err(e);
        }

        let got = if verify_root {
            let computed = self.calculate_state_root();
            if computed != block.state_root {
                self.state_db.restore(snapshot);
                self.set_block_context(prev_ctx);
                return Err(ExecutionError::StateRootMismatch {
                    expected: block.state_root,
                    got: computed,
                });
            }
            computed
        } else {
            // Trusted local replay: skip the O(N) full-trie recompute. The account
            // state is advanced correctly by execution + reward settlement above; the
            // caller verifies the FINAL head root once. We return the block's claimed
            // root unverified (trusted) so persistence records the right pointer.
            block.state_root
        };

        if !persist {
            return Ok((got, receipts));
        }

        // SRP-S3b: persist state AND advance the applied-tip to THIS block atomically, so
        // the durable state and the committed applied tip can never diverge on a crash.
        // C1-R: the block's receipts ride in the same batch, so every node that applies
        // a block (not only its producer) can serve them, with no crash window between
        // "block applied" and "receipts stored".
        let index = ReceiptIndexBatch::for_block(block, &receipts);
        // The block's model/job pre-images ride in the same batch, in its undo
        // record (see `BlockUndo::models_jobs`).
        let models_jobs = self
            .state_db
            .model_job_pre_images(&snapshot, model_job_generation);
        if let Err(e) = self
            .persist_state_changes_with_undo(
                Some((block.header.block_hash, block.header.height)),
                &index,
                Some(&models_jobs),
            )
            .await
        {
            // HIGH-1: a durable-write failure must NOT leave in-memory state
            // advanced while the store (atomic batch — unchanged on failure) and
            // the applied-tip pointer stay behind. Revert in-memory too, so
            // memory == store == pre-block and the caller cleanly rejects; else
            // the next drain re-applies on already-advanced state and the node
            // wedges. `write_state_batch_sync` is a single atomic batch, so on
            // failure the store is untouched and this restore fully reconciles.
            self.state_db.restore(snapshot);
            self.set_block_context(prev_ctx);
            return Err(ExecutionError::Reverted(format!(
                "persist after apply_block: {e}"
            )));
        }
        Ok((got, receipts))
    }

    /// VALIDATOR-S1 §R': the shared handle to the FINALIZED epoch reward policy.
    /// `registry_sync` clones this and rewrites it at each snapshot boundary S(E);
    /// `settle_block_rewards` reads it. Since the whole node shares ONE `Executor`,
    /// producer and receiver read the identical policy.
    pub fn reward_policy_handle(&self) -> crate::block_rewards::SharedRewardPolicy {
        self.reward_policy.clone()
    }

    /// VALIDATOR-S1 §R': set the fleet-wide activation height (see the field docs).
    /// Called once at startup when `CITRATE_VALIDATOR_REGISTRY` is configured, so
    /// `settle_block_rewards` can HARD-REJECT a `None` policy at/above activation
    /// rather than silently skip vesting (which would fork). Idempotent; safe to
    /// call before any snapshot is materialized.
    pub fn set_validator_activation_height(&self, height: u64) {
        self.validator_activation_height
            .store(height, std::sync::atomic::Ordering::SeqCst);
    }

    /// PBA-R2: override the block-validity hardening activation for this
    /// executor (tests / isolated devnets). Production reads the process-wide
    /// value at construction.
    pub fn set_pba_hardening(&self, hardening: citrate_consensus::hardening::PbaHardening) {
        self.pba_hardening_height.store(
            hardening.activation_height().unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::SeqCst,
        );
    }

    /// PBA-R2: the hardened body rules every imported block must satisfy at or
    /// above the activation height. Called by `apply_block_inner` (every import
    /// path: apply_block, apply_block_trusted, apply_block_no_persist).
    fn verify_block_body(&self, block: &Block) -> Result<(), ExecutionError> {
        let pba = self.pba_hardening();
        let height = block.header.height;
        if !pba.active_at(height) {
            return Ok(());
        }
        // PBA-L1b-002: the root must commit to the transactions' contents.
        let expected =
            citrate_consensus::tx_auth::tx_root_for_height(pba, height, &block.transactions);
        if block.tx_root != expected {
            return Err(ExecutionError::InvalidBlockBody(format!(
                "tx_root {} does not commit to the block's transactions (expected {expected})",
                block.tx_root
            )));
        }
        // PBA-L1b-001: every transaction must be signed by its sender — as
        // verified HERE from its contents, never the deserialized
        // `ecdsa_verified` wire flag — carry its canonical id, and be bound to
        // this chain. Before this, any admitted proposer could include a tx
        // "from" any account and the follower executed it.
        for (i, tx) in block.transactions.iter().enumerate() {
            if let Err(e) = citrate_consensus::tx_auth::verify_for_block(tx, self.chain_id) {
                return Err(ExecutionError::InvalidBlockBody(format!(
                    "tx #{i} ({}): {e}",
                    tx.hash
                )));
            }
        }
        Ok(())
    }

    /// r1007 S3-3b: the structural part of the PBA body rule for a chain
    /// block being applied: its tx root binds its own list. Its transactions'
    /// signatures and chain id are checked where they run, when the block is
    /// accepted (`execute_mergeset`), so each tx is authenticated once.
    fn verify_block_body_structure(&self, block: &Block) -> Result<(), ExecutionError> {
        let pba = self.pba_hardening();
        let height = block.header.height;
        if !pba.active_at(height) {
            return Ok(());
        }
        let expected =
            citrate_consensus::tx_auth::tx_root_for_height(pba, height, &block.transactions);
        if block.tx_root != expected {
            return Err(ExecutionError::InvalidBlockBody(format!(
                "tx_root {} does not commit to the block's transactions (expected {expected})",
                block.tx_root
            )));
        }
        Ok(())
    }

    /// PBA-R2: the block-validity hardening this executor enforces.
    pub fn pba_hardening(&self) -> citrate_consensus::hardening::PbaHardening {
        match self
            .pba_hardening_height
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            u64::MAX => citrate_consensus::hardening::PbaHardening::off(),
            h => citrate_consensus::hardening::PbaHardening::at(h),
        }
    }

    /// VALIDATOR-S1 §R': capture the current epoch reward-policy cell (a cheap
    /// clone of the `Option<EpochRewardPolicy>`). Used by the reorg driver to snapshot
    /// the policy alongside world state so a failed reapply can restore BOTH — the
    /// policy is NOT part of `state_snapshot`, so it must be captured explicitly.
    pub fn capture_reward_policy(&self) -> Option<crate::block_rewards::EpochRewardPolicy> {
        self.reward_policy.read().clone()
    }

    /// VALIDATOR-S1 §R': restore a previously [`Self::capture_reward_policy`]d cell.
    /// The reorg driver calls this on every abort arm so a failed reorg never leaves
    /// the shared policy mutated (mirrors `state_restore` for world state).
    pub fn restore_reward_policy(&self, policy: Option<crate::block_rewards::EpochRewardPolicy>) {
        *self.reward_policy.write() = policy;
    }

    /// VALIDATOR-S1 §R' (producer path): run [`Self::settle_block_rewards`] with the
    /// SAME revert-on-error safety the receiver's `apply_block_inner` provides — the
    /// producer calls settle WITHOUT the surrounding snapshot/restore that `apply_block`
    /// wraps its receiver-side settle in, so a settle error (e.g. the absent-proposer
    /// reject arm, which fires AFTER the basic credits at step 1 are applied) would
    /// otherwise leak stray credits into shared state (and, since the producer runs with
    /// eager persistence, into the durable store). This engages the persistence-defer
    /// guard for the whole settle and snapshots world state first, so on ANY error both
    /// in-memory state and the store are left byte-identical (nothing persisted). On
    /// success the credits stay dirty in state_db and are persisted by the producer's
    /// subsequent `persist_state_changes`, exactly as before.
    #[allow(clippy::too_many_arguments)]
    pub async fn settle_block_rewards_guarded(
        &self,
        height: u64,
        coinbase: [u8; 20],
        proposer_pubkey: [u8; 32],
        base_fee_per_gas: u64,
        txs: &[Transaction],
        receipts: &[TransactionReceipt],
        basic_credits: &[(Address, U256)],
    ) -> Result<(), ExecutionError> {
        let _defer_guard = DeferGuard::engage(&self.defer_persist);
        let snapshot = self.state_db.snapshot();
        if let Err(e) = self
            .settle_block_rewards(
                height,
                coinbase,
                proposer_pubkey,
                base_fee_per_gas,
                txs,
                receipts,
                basic_credits,
            )
            .await
        {
            self.state_db.restore(snapshot);
            return Err(e);
        }
        Ok(())
    }

    /// VALIDATOR-S1 §R' — the ONE shared reward-settlement function (producer + receiver).
    ///
    /// Called AFTER all of a block's transactions are applied and BEFORE the state
    /// root is computed, on the identical post-tx state on both paths. Steps:
    ///
    /// 1. credit the deterministic BASIC block reward (`basic_credits`: validator +
    ///    treasury) — unchanged from the pre-§R' behavior.
    /// 2. below the VALIDATOR-S1 activation height (or before any epoch snapshot is
    ///    materialized): STOP — priority fees burn exactly as before.
    /// 3. at/above activation, enforce the §R' import rules and vest the share:
    ///    (a) `base_fee_per_gas` MUST equal the reroll constant (else REJECT);
    ///    (b) resolve the proposer's registered `stakerAddress` from the FINALIZED
    ///    S(E) snapshot — the proposer MUST be present (else REJECT);
    ///    (c) `coinbase` MUST equal that stakerAddress (else REJECT) — a producer
    ///    cannot redirect the reward to itself;
    ///    (d) compute the priority pool (REJECT if any tx `gas_price < base_fee`);
    ///    (e) vest `floor(pool * shareBps / 10000)` via the `creditReward`
    ///    system-call into bonded slashable stake.
    ///
    /// A REJECT (`ExecutionError::RewardSettlement`) means an invalid block; the
    /// receiver reverts world state. On the producer a REJECT aborts production —
    /// a correctly-configured producer (canonical base fee, coinbase == its staker,
    /// only txs with `gas_price >= base_fee`) never trips it.
    #[allow(clippy::too_many_arguments)]
    pub async fn settle_block_rewards(
        &self,
        height: u64,
        coinbase: [u8; 20],
        proposer_pubkey: [u8; 32],
        base_fee_per_gas: u64,
        txs: &[Transaction],
        receipts: &[TransactionReceipt],
        basic_credits: &[(Address, U256)],
    ) -> Result<(), ExecutionError> {
        use crate::block_rewards as br;

        // The world state now becomes the post-state of the block at `height`:
        // its root (taken after settlement by the producer, block import and
        // trusted replay alike) follows that height's storage-root rule. A
        // rejected block restores the pre-block snapshot, which restores the
        // previous height with it.
        self.state_db.set_root_height(height);

        // Crosswalk X17: a basic credit is a mint; a TOK1B genesis holds the whole cap in
        // block 0, so no non-zero basic credit is ever applied there.
        if citrate_consensus::tok1b_hardening::active()
            && basic_credits.iter().any(|(_, a)| !a.is_zero())
        {
            return Err(ExecutionError::RewardSettlement(format!(
                "TOK1B genesis: refusing a basic block-reward mint at height {height} (X17)"
            )));
        }

        // (1) basic block reward — identical to the pre-§R' credit loop, except
        // that on TOK1B a recipient without code earns nothing (E-6: it burns).
        for (addr, amount) in basic_credits {
            if *amount > U256::zero() && !self.tok1b_may_hold(addr, None) {
                warn!(
                    "block {height}: reward recipient 0x{} holds no code on TOK1B; \
                     the reward burns (E-6)",
                    hex::encode(addr.0)
                );
            } else if *amount > U256::zero() {
                // SRP-S4 WP-1.2 diagnostic (env-gated): log what the reward RMW reads
                // and whether the account was RESIDENT or a store read-through, so the
                // producer's and a cold-sync's logs can be diffed at the wedge height.
                let was_resident = std::env::var("CITRATE_SRP_DEBUG").is_ok()
                    && self.state_db.accounts.exists(addr);
                let bal = self.resident_account(addr).balance;
                if std::env::var("CITRATE_SRP_DEBUG").is_ok() {
                    tracing::warn!(
                        target: "srp_s4",
                        "REWARD-READ h={} addr=0x{} resident={} read={} credit=+{}",
                        height,
                        hex::encode(addr.0),
                        was_resident,
                        bal,
                        amount
                    );
                }
                let credited = bal.checked_add(*amount).ok_or_else(|| {
                    ExecutionError::RewardSettlement("basic reward overflows balance".into())
                })?;
                self.set_balance(addr, credited);
            }
        }

        // (2) gate on a materialized snapshot + activation height. Before either,
        // priority fees burn exactly as before (no behavior change pre-reroll).
        //
        // HARD-REJECT (fork remediation): a `None` policy AT/ABOVE the activation
        // height is a FAULT, not a skip — it means the epoch snapshot failed to
        // materialize / rehydrate on THIS node while the fleet has it. Silently
        // returning Ok here would let this node compute a §R'-less state root that
        // diverges from every node that DID materialize the policy — a silent fork.
        // Turning it into an immediate `RewardSettlement` error makes the fault a
        // testable, node-local block rejection instead. Below activation (or when
        // VALIDATOR-S1 is unconfigured — `validator_activation_height == u64::MAX`),
        // a `None` policy still means "skip", exactly as before.
        let policy = match self.reward_policy.read().clone() {
            Some(p) => p,
            None => {
                let activation = self
                    .validator_activation_height
                    .load(std::sync::atomic::Ordering::SeqCst);
                if height >= activation {
                    return Err(ExecutionError::RewardSettlement(format!(
                        "VALIDATOR-S1 reward policy unmaterialized at height {height} \
                         (>= activation {activation}); refusing to settle a divergent \
                         (policy-less) block — epoch snapshot must be rehydrated"
                    )));
                }
                return Ok(());
            }
        };
        if height < policy.activation_height {
            return Ok(());
        }

        // (3a) base-fee validation — the committed header base fee is a reroll
        // constant; any other value is a producer trying to skew the pool.
        if base_fee_per_gas != br::CANONICAL_BASE_FEE_PER_GAS {
            return Err(ExecutionError::RewardSettlement(format!(
                "base_fee_per_gas {base_fee_per_gas} != canonical {}",
                br::CANONICAL_BASE_FEE_PER_GAS
            )));
        }

        // (3b) resolve beneficiary from the FINALIZED snapshot (never the live tip).
        let staker = policy
            .staker_of
            .get(&proposer_pubkey)
            .copied()
            .ok_or_else(|| {
                ExecutionError::RewardSettlement(format!(
                    "proposer {} absent from epoch-{} snapshot",
                    hex::encode(proposer_pubkey),
                    policy.epoch
                ))
            })?;

        // (3c) importer credit-verification: coinbase MUST be the registered staker.
        if coinbase != staker {
            return Err(ExecutionError::RewardSettlement(format!(
                "coinbase {} != registered staker {} for proposer {}",
                hex::encode(coinbase),
                hex::encode(staker),
                hex::encode(proposer_pubkey)
            )));
        }

        // (3d) priority pool (rejects any included sub-base-fee tx).
        // (3d) priority pool (rejects any included sub-base-fee tx) + the flat
        // block subsidy. CBF-S1 / ADR-4: the subsidy is the term that makes a
        // producing validator earn on a chain with no fee volume. Previously only
        // the fee share was vested, so an idle chain took the zero short-circuit
        // below on EVERY block and `creditReward` was never called — four staked
        // validators on 40204 had earned 0.00207 SALT in total.
        //
        // Still short-circuits when the TOTAL is zero, which is the correct
        // behavior for a chain that has governed `blockSubsidy` down to 0 and has
        // no fees: nothing to vest, no system-call, no state change.
        let pool = br::compute_priority_pool(txs, receipts, base_fee_per_gas)?;
        let share = br::total_vested(pool, policy.priority_fee_share_bps, policy.block_subsidy);
        if share.is_zero() {
            return Ok(());
        }

        // (3e) vest the share into bonded slashable stake via the registry.
        self.credit_validator_reward(
            policy.reward_minter,
            policy.registry,
            &proposer_pubkey,
            share,
            height,
        )
        .await?;
        Ok(())
    }

    /// §R' vesting system-call: `rewardMinter -> ValidatorRegistry.creditReward(pubkey,
    /// amount)` with `msg.value == amount`, executed on the current post-tx state.
    ///
    /// `creditReward` is PAYABLE and requires `msg.value == amount` (ETH-backed
    /// vesting), `msg.sender == rewardMinter`, `status == Active`, and honors the
    /// per-epoch emission cap. REVM performs the value transfer + storage writes,
    /// and `StateDBAdapter::commit` now applies REVM's balance changes, so the
    /// transfer lands on its own:
    ///   * SUCCESS: REVM moved `amount` minter → registry. The minter was
    ///     transiently funded +amount below purely to clear REVM's affordability
    ///     precheck, so it nets back to its pre-call value; the registry ends up
    ///     +amount, backing `vestedRewards`. No manual reconciliation.
    ///   * REVERT (NotActive / EmissionCapped / ...): REVM reverted storage and
    ///     balances alike, so we only undo the transient minter funding, leaving
    ///     the fee burned for this block, exactly as before §R'. Deterministic
    ///     either way.
    ///
    /// Until the internal-value-transfer fix this method hand-reconciled the
    /// balances itself, because `commit` discarded REVM's — it was one of only
    /// two sites that did, which is how contract-initiated transfers came to be
    /// dropped chain-wide.
    ///
    /// Returns `Ok(true)` if vested, `Ok(false)` if the contract reverted (burned).
    async fn credit_validator_reward(
        &self,
        reward_minter: [u8; 20],
        registry: [u8; 20],
        pubkey: &[u8; 32],
        amount: U256,
        height: u64,
    ) -> Result<bool, ExecutionError> {
        let minter = Address(reward_minter);
        let registry_addr = Address(registry);
        let calldata = crate::block_rewards::encode_credit_reward(pubkey, amount);

        // Transiently fund the minter so REVM's caller-balance precheck (>= value)
        // passes; gas price is 0 so nothing is charged. Recorded for restore.
        let minter_before = self.resident_account(&minter).balance;
        let funded = minter_before.checked_add(amount).ok_or_else(|| {
            ExecutionError::RewardSettlement("transient minter funding overflows".into())
        })?;
        self.set_balance(&minter, funded);

        // §R' runs at end-of-block for the block at `height`, so it is gated on
        // the same height as user transactions in that block.
        let value_semantics = crate::executor::value_semantics_at(height);
        let block_ctx = self.get_block_context();
        // CHAIN-B-B019: the minter was transiently funded `+amount` above to
        // satisfy REVM's caller-balance precheck; the Ok/Err arms below undo it.
        // But this runs at end-of-block, OUTSIDE `execute_transaction`'s
        // panic-isolation barrier, so a panic inside the system call (e.g. a
        // panicking precompile reached from `creditReward`) would unwind past
        // both restore arms and leave the unbacked mint committed. Poll the
        // sync call under `catch_unwind`; on a caught panic, undo the transient
        // funding and burn the fee this block (mirrors the Err arm). Inert on
        // honest traffic — no panic means `result` is the ordinary `Ok`/`Err`.
        let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::revm_adapter::execute_contract_call_with_context(
                self.state_db.clone(),
                minter,
                registry_addr,
                calldata,
                amount,
                crate::block_rewards::SYSTEM_CALL_GAS_LIMIT,
                U256::zero(), // gasless system call.
                self.chain_id,
                height, // block.number → creditReward's currentEpoch() = height / EPOCH.
                0,      // creditReward ignores block.timestamp; fixed for determinism.
                block_ctx,
                None, // no MVCC WriteSet capture (end-of-block system op, not a user tx).
                None, // no journal buffering — writes go straight to state_db (direct call).
                self.state_store.clone(),
                value_semantics,
            )
        })) {
            Ok(r) => r,
            Err(_) => {
                self.set_balance(&minter, minter_before);
                warn!(
                    "§R': creditReward PANICKED at height {} for proposer {} (amount {}) — transient mint reverted, fee burned this block",
                    height,
                    hex::encode(pubkey),
                    amount
                );
                return Ok(false);
            }
        };

        match result {
            Ok(_) => {
                // At/above activation no manual reconciliation is needed:
                // `commit` applied REVM's balance changes, so the minter is
                // already back at `minter_before` (transiently funded +amount
                // above, then -amount by the transfer) and the registry is
                // +amount. Re-applying here would double-credit the registry.
                //
                // Below activation REVM's balances were dropped, so this
                // hand-reconciliation is what makes the transfer real. It was
                // one of only two such sites chain-wide — the other being the
                // top-level leg in `execute_call` — which is how every other
                // contract-initiated transfer came to be silently discarded.
                if value_semantics == crate::revm_adapter::ValueSemantics::LegacyDropInternal {
                    self.set_balance(&minter, minter_before);
                    let reg_bal = self.resident_account(&registry_addr).balance;
                    let credited = reg_bal.checked_add(amount).ok_or_else(|| {
                        ExecutionError::RewardSettlement("registry credit overflows balance".into())
                    })?;
                    self.set_balance(&registry_addr, credited);
                }
                Ok(true)
            }
            Err(e) => {
                // Storage already reverted by REVM; undo the transient funding only.
                self.set_balance(&minter, minter_before);
                warn!(
                    "§R': creditReward reverted at height {} for proposer {} (amount {}): {} — fee burned this block",
                    height,
                    hex::encode(pubkey),
                    amount,
                    e
                );
                Ok(false)
            }
        }
    }

    /// Execute a transaction via the MVCC path.
    ///
    /// Sprint P950-A-5 WP-A.5.3: parallel execution via journal + CAS.
    ///
    /// Flow:
    /// 1. Pin a fresh per-tx ScratchJournal at the current global version.
    /// 2. Execute the tx; ALL mutations land in the journal, ALL reads
    ///    populate the journal's read set.
    /// 3. `try_commit`: validate read set against current account versions
    ///    under the short commit-lock critical section. On success:
    ///    atomically advance global version + bump per-account versions
    ///    for the write set. On conflict: abort and retry with a fresh pin.
    /// 4. On success: drain the journal into state_db; persist versions.
    /// 5. Fallback-to-serial on retry exhaustion: acquire the async
    ///    `exec_lock` and commit unconditionally. Guarantees progress.
    ///
    /// The former always-serial `exec_lock` on the fast path is gone —
    /// workers now execute concurrently, only synchronized on the short
    /// commit-lock critical section inside `try_commit`.
    pub async fn execute_transaction(
        &self,
        block: &Block,
        tx: &Transaction,
    ) -> Result<TransactionReceipt, ExecutionError> {
        const MAX_RETRIES: usize = 8;
        let coord = &self.commit_coordinator;

        // -- Fast path: bounded CAS retries with NO exec_lock held --
        for _attempt in 0..MAX_RETRIES {
            // S3-7: a traced replay keeps the frames of the committed attempt.
            self.trace_begin_attempt();
            let mut context = ExecutionContext::new(block, tx);
            let pin = coord.current_version();
            context.journal.lock().pin_at(pin);

            let (receipt, writes) =
                match self.execute_tx_into_journal(block, tx, &mut context).await {
                    Ok(pair) => pair,
                    // Validation errors (InvalidNonce, InsufficientBalance) are
                    // deterministic — no point retrying.
                    Err(e) => return Err(e),
                };

            let outcome = {
                let journal = context.journal.lock();
                coord.try_commit(&journal)
            };
            use crate::mvcc::CommitOutcome;
            match outcome {
                CommitOutcome::Committed { new_version } => {
                    self.drain_journal(&context.journal);
                    self.persist_account_versions(&writes, new_version);
                    return Ok(receipt);
                }
                CommitOutcome::Aborted { .. } => {
                    // Nothing drained → nothing to undo.
                    // Journal will be recreated fresh on next attempt.
                    continue;
                }
            }
        }

        // -- Fallback path: serialized via exec_lock --
        //
        // Acquiring the exec_lock guarantees no concurrent CAS attempts;
        // we then commit unconditionally (no read-set validation needed).
        // Progress is guaranteed (TLA+ `Progress` temporal property).
        let _guard = coord.acquire_exec_lock().await;
        self.trace_begin_attempt();
        let mut context = ExecutionContext::new(block, tx);
        context.journal.lock().pin_at(coord.current_version());
        let (receipt, writes) = self
            .execute_tx_into_journal(block, tx, &mut context)
            .await?;
        let new_version = coord.commit_writes_serialized(&writes);
        self.drain_journal(&context.journal);
        self.persist_account_versions(&writes, new_version);
        Ok(receipt)
    }

    /// S3-7: start a new attempt on the RPC call tracer, if one is attached
    /// (never on the consensus executor, whose `call_tracer` is `None`).
    fn trace_begin_attempt(&self) {
        if let Some(t) = &self.call_tracer {
            t.lock().begin_attempt();
        }
    }

    /// Persist per-account + global MVCC versions to RocksDB.
    ///
    /// Sprint P950-A-4 WP-A.4.3. Non-fatal: failures are logged but do
    /// not abort the tx. A restart without persisted versions is
    /// conservatively-safe (in-memory tracker starts at v0).
    fn persist_account_versions(&self, writes: &WriteSet, new_version: crate::mvcc::ReadVersion) {
        if let Some(store) = &self.state_store {
            let entries: Vec<(Address, u64)> =
                writes.iter().map(|a| (*a, new_version.as_u64())).collect();
            if let Err(e) = store.put_account_versions(&entries) {
                warn!("account_versions persistence failed (non-fatal): {}", e);
            }
            if let Err(e) = store.put_global_version(new_version.as_u64()) {
                warn!("global_version persistence failed (non-fatal): {}", e);
            }
        }
    }

    /// Execute a tx into a pre-pinned journal. All mutations land in the
    /// journal (no direct state_db writes); all reads record into the
    /// journal's read_set for CAS validation.
    ///
    /// Sprint P950-A-5 WP-A.5.3. Replaces the former
    /// `execute_transaction_inner` — snapshot/restore is gone (the journal
    /// IS the rollback mechanism: abort means discard pending writes; commit
    /// means drain).
    ///
    /// The caller is responsible for:
    /// - Creating the ExecutionContext with a fresh journal
    /// - Pinning the journal at the current global version
    /// - Either `try_commit` + drain (success) or discard (retry)
    async fn execute_tx_into_journal(
        &self,
        block: &Block,
        tx: &Transaction,
        context: &mut ExecutionContext,
    ) -> Result<(TransactionReceipt, WriteSet), ExecutionError> {
        let from = crate::address_utils::normalize_address(&tx.from);

        // Record sender in the read_set — validation against pinned version
        // at commit time. If another tx commits a write to `from` before
        // we commit, our CAS aborts and retries.
        context.journal.lock().record_read(from);

        // Verify nonce WITHOUT incrementing (C-04: enforce equality).
        // Journal-first for read-your-writes consistency (a prior retry
        // attempt could have left no pending nonce — fall through to
        // state_db).
        {
            let j = context.journal.lock();
            let current_nonce = j
                .pending_nonce(&from)
                .unwrap_or_else(|| self.state_db.accounts.get_nonce(&from));
            if current_nonce != tx.nonce {
                return Err(ExecutionError::InvalidNonce {
                    expected: current_nonce,
                    got: tx.nonce,
                });
            }
        }

        // Check balance for gas, journal-first.
        let gas_cost = gas_fee(tx.gas_limit, tx.gas_price);
        let balance = {
            let j = context.journal.lock();
            j.pending_balance(&from)
                .unwrap_or_else(|| self.state_db.accounts.get_balance(&from))
        };
        // INVARIANT: gas_cost < 2^128 and value < 2^64, so the sum cannot saturate.
        let need = gas_cost.saturating_add(U256::from(tx.value));
        if balance < need {
            return Err(ExecutionError::InsufficientBalance {
                need,
                have: balance,
            });
        }
        // Reject before dispatch rather than overflow the nonce after it.
        let next_nonce = tx
            .nonce
            .checked_add(1)
            .ok_or(ExecutionError::Overflow("sender nonce"))?;

        // Sprint P950-A-5 WP-A.5.2: deduct gas cost into the journal rather
        // than state_db. REVM's `Database::basic` does journal-first lookup
        // so the EVM sees the post-deduction balance during execution.
        context
            .journal
            .lock()
            .record_balance(from, balance.saturating_sub(gas_cost));

        // Parse and execute transaction type.
        let tx_type = Self::parse_transaction_type(tx)?;

        // EXEC-02 / WP-C3 — PANIC ISOLATION.
        //
        // Any panic inside transaction or precompile dispatch (e.g. an
        // unchecked-arithmetic overflow on attacker-controlled input, with
        // `overflow-checks = true` and no other unwind barrier in the crate)
        // would otherwise unwind past `execute_transaction`, out of the block
        // producer / validator task, and abort the process — a one-transaction
        // chain halt. We poll the dispatch future under `catch_unwind` so a
        // panic becomes an ordinary `Err`, which the failure arm below turns
        // into a revert: `journal.discard_writes()` drops every partial
        // mutation the panicking tx recorded (both pending balances/nonces and
        // pending storage), so NOTHING it wrote is drained to `state_db`; only
        // gas is burned and the nonce advances. The journal is a
        // `parking_lot::Mutex` (non-poisoning) and every lock guard is released
        // during unwinding, so it is safe to touch afterward. `AssertUnwindSafe`
        // is sound precisely because we discard all writes on the caught-panic
        // path — no logically-inconsistent state escapes.
        use futures::future::FutureExt;
        let result = match std::panic::AssertUnwindSafe(
            self.execute_transaction_type(tx_type, context, from),
        )
        .catch_unwind()
        .await
        {
            Ok(r) => r,
            Err(panic_payload) => {
                let msg = panic_payload_message(panic_payload.as_ref());
                error!(
                    "EXEC-02: panic isolated during tx {} dispatch, reverting: {}",
                    tx.hash, msg
                );
                Err(ExecutionError::ExecutionPanicked(msg))
            }
        };

        // TOK1B E-6: a transaction that leaves SALT at a codeless, non-exempt
        // address reverts (its writes are discarded below like any failure).
        let result = match result {
            Ok(()) => match self.tok1b_codeless_gain(&context.journal.lock()) {
                Some(addr) => Err(ExecutionError::Tok1bCodelessHolder(hex::encode(addr.0))),
                None => Ok(()),
            },
            failed => failed,
        };

        // DPF-VM-1 WP-8 — capture the human-readable failure reason
        // before `result` is moved into the match below. Surfaced
        // via `receipt.revert_reason` so eth_call / eth_estimateGas
        // can propagate it as a JSON-RPC error instead of returning
        // `0x` with no signal (which is exactly how the CANCUN bug
        // stayed undiagnosed).
        let revert_reason: Option<String> = match &result {
            Ok(()) => None,
            Err(e) => Some(format!("{}", e)),
        };

        // Handle execution result — all journal-routed.
        let status = match result {
            Ok(()) => {
                // Success: nonce increment + gas refund via journal.
                // CHAIN-B-B010: `saturating_sub` on the money path. A bare
                // `gas_limit - gas_used` panics under overflow-checks (or, with
                // checks off, underflows to a ~2^64 refund = a SALT mint). On
                // honest traffic `gas_used <= gas_limit`, so this equals the
                // subtraction; it only diverges on the (attacker/underflow) edge.
                let refund = gas_fee(tx.gas_limit.saturating_sub(context.gas_used), tx.gas_price);
                let current_balance = {
                    let j = context.journal.lock();
                    j.pending_balance(&from)
                        .unwrap_or_else(|| self.state_db.accounts.get_balance(&from))
                };
                {
                    let mut j = context.journal.lock();
                    j.record_nonce(from, next_nonce);
                    // INVARIANT: balances are bounded by total supply (< 2^80 wei), so
                    // adding a refund (< 2^128) cannot saturate.
                    j.record_balance(from, current_balance.saturating_add(refund));
                }
                true
            }
            Err(e) => {
                warn!("Transaction execution failed: {}", e);
                // Failure: discard pending writes, re-record only gas-burn
                // + nonce-increment. No state_db rollback needed since
                // nothing was written to state_db during execution.
                let mut j = context.journal.lock();
                j.discard_writes();
                j.record_balance(from, balance.saturating_sub(gas_cost));
                j.record_nonce(from, next_nonce);
                false
            }
        };

        // R2-RES-04 — receipt gas_used MUST equal the gas the sender was
        // actually CHARGED, not the pre-failure work meter.
        //
        // A FAILED/reverted tx pays its FULL gas limit: the failure arm above
        // records `balance - gas_cost` with `gas_cost = gas_limit * gas_price`
        // and grants NO refund, so the sender is debited `gas_limit`. But the
        // receipt used to report `context.gas_used` (the gas burned up to the
        // point of the revert), which is strictly smaller. That under-report
        // fed two consensus-visible, block-hash fields: the header `gas_used`
        // (sum of receipt gas_used, node/src/producer.rs) and `receipt_root`
        // (which hashes receipt.gas_used). Observed: 1000 reverting txs charged
        // 30M gas but the header reported ~700k.
        //
        // A SUCCESSFUL tx is refunded `(gas_limit - gas_used) * gas_price`, so
        // its charged gas IS `context.gas_used` — reported unchanged.
        //
        // ACTIVATION: unconditional / always-on. This changes `receipt_root`,
        // a block-hash field, but the fix ships with the fresh reroll genesis —
        // that genesis IS the activation boundary, so no mid-chain height gate
        // is needed (the current chain never runs this binary pre-reroll).
        let charged_gas_used = if status {
            context.gas_used
        } else {
            tx.gas_limit
        };

        // Create receipt
        let receipt = TransactionReceipt {
            tx_hash: tx.hash,
            block_hash: block.hash(),
            block_number: block.header.height,
            from,
            to: tx.to.map(|pk| crate::address_utils::normalize_address(&pk)),
            gas_used: charged_gas_used,
            status,
            logs: context.logs.clone(),
            output: context.output.clone(),
            eth_tx_type: tx.eth_tx_type,
            effective_gas_price: tx.gas_price,
            revert_reason,
            acceptance: None,
        };

        info!(
            "Transaction {} executed: status={}, gas_used={} (pre-failure meter={})",
            tx.hash, status, charged_gas_used, context.gas_used
        );

        // Assemble the final WriteSet for MVCC version bumping:
        // - REVM-captured accounts (storage/code writes), if any
        // - sender (always touched: nonce + balance)
        // - recipient (touched if present)
        let mut writes = WriteSet::new();
        {
            let revm_captured = context.writes_handle.lock();
            for addr in revm_captured.iter() {
                writes.record_write(*addr);
            }
        }
        writes.record_write(receipt.from);
        if let Some(to) = receipt.to {
            writes.record_write(to);
        }
        // From the activation height precompile storage and the model / job
        // registries are journaled under their own slot addresses; carry
        // those into the version bump the serial fallback commits with.
        if Self::tx_writes_journaled(context) {
            let j = context.journal.lock();
            for addr in j.write_set().iter() {
                writes.record_write(*addr);
            }
        }

        Ok((receipt, writes))
    }

    /// Apply a pinned scratch journal's pending mutations to state_db.
    ///
    /// Sprint P950-A-5 WP-A.5.3. Extracted so both the serial path and
    /// (future) the CAS-retry path use the same drain logic. Code writes
    /// go through `self.set_code` so state_store persistence is applied
    /// uniformly with direct code deploys.
    fn drain_journal(&self, journal: &crate::mvcc::JournalHandle) {
        let journal = journal.lock();
        for ((addr, key), value) in journal.iter_storage_writes() {
            self.state_db.set_storage(*addr, key.clone(), value.clone());
        }
        // Disjoint from the writes above (the later of a write and a delete to
        // one slot wins inside the journal), so the order is immaterial.
        for (addr, key) in journal.iter_storage_deletes() {
            self.state_db.delete_storage(*addr, key);
        }
        for (addr, pending) in journal.iter_writes() {
            if let Some(new_balance) = pending.new_balance {
                self.state_db.accounts.set_balance(*addr, new_balance);
            }
            if let Some(new_nonce) = pending.new_nonce {
                self.state_db.accounts.set_nonce(*addr, new_nonce);
            }
            if let Some(code) = &pending.new_code {
                self.state_db.accounts.create_account_if_not_exists(*addr);
                self.set_code(addr, code.clone());
            }
        }
        for (id, model) in journal.iter_models() {
            self.state_db.apply_journaled_model(*id, model.clone());
        }
        for (id, job) in journal.iter_jobs() {
            self.state_db.apply_journaled_job(*id, job.clone());
        }
    }

    /// Simulate a transaction without persisting state changes.
    ///
    /// Used by eth_call and eth_estimateGas. Gives the sender unlimited balance
    /// and aligns nonce so read-only calls don't fail, then unconditionally
    /// restores the snapshot afterward. This avoids a race condition where the
    /// block producer's persist_state_changes() could persist the inflated
    /// balance to RocksDB between set_balance and restore.
    /// Build a throwaway executor over an ISOLATED copy of the current committed state,
    /// sharing only the read-only machinery (state store for read-through, precompiles,
    /// service adapters, chain id, block context, reward policy). It has its OWN
    /// `state_db` and a FRESH `CommitCoordinator`, so anything it mutates — balance/nonce
    /// overrides, read-through hydration, journal writes — is invisible to the shared
    /// consensus `state_db` and to the block producer's lock-free root fold.
    ///
    /// SRP-S4 ROOT CAUSE: the previous `simulate_transaction` mutated the SHARED
    /// `state_db` under `exec_lock`, but the producer's `settle_block_rewards` +
    /// `calculate_state_root` take only `advance_lock` (a DISJOINT lock; the fold takes
    /// none), so a concurrent `eth_call`/`eth_estimateGas` was observed by the fold and
    /// its transient `u128::MAX` sender balance was sealed into the committed state root —
    /// a root no cold-sync reproduces (the block-5,406 non-injective wedge). Isolating
    /// simulation removes the shared mutation entirely, so no lock coupling is needed.
    fn isolated_for_simulation(&self) -> Executor {
        self.isolated_for_simulation_with(self.state_store.clone(), false)
    }

    /// [`Self::isolated_for_simulation`] over `state_store` in place of the
    /// node's store (RPC-AA: the overriding RPC simulation passes a
    /// [`crate::sim_override::SimulationStore`]). The copy is a
    /// [`StateDB::simulation_clone`]: override code stays private to it.
    /// `skip_eip3607`: its EVM runs without the EIP-3607 sender check (RPC
    /// call semantics, as geth's `eth_call`; never for admission).
    fn isolated_for_simulation_with(
        &self,
        state_store: Option<Arc<dyn StateStoreTrait>>,
        skip_eip3607: bool,
    ) -> Executor {
        // Copy the current committed state into an isolated db that SHARES the immutable
        // code map (so contract execution finds bytecode). A concurrent producer write
        // can make this copy slightly torn, but it only affects THIS throwaway simulation
        // result — the shared consensus state_db is never mutated, so the committed root
        // is safe.
        let iso_db = Arc::new(self.state_db.simulation_clone(skip_eip3607));
        Executor {
            state_db: iso_db,
            state_store,
            gas_schedule: self.gas_schedule.clone(),
            inference_service: self.inference_service.clone(),
            artifact_service: self.artifact_service.clone(),
            ai_storage: self.ai_storage.clone(),
            model_registry: self.model_registry.clone(),
            precompile_executor: self.precompile_executor.clone(),
            chain_id: self.chain_id,
            block_context: std::sync::RwLock::new(self.get_block_context()),
            // Share the coordinator so MVCC versions match the copied state exactly (the
            // isolated `state_db` is a snapshot of `self.state_db`, so its per-account
            // versions align with `self.commit_coordinator`). The simulation discards its
            // journal + WriteSet, so no version bumps escape — identical to the prior
            // in-place simulate, minus the shared-state mutation.
            commit_coordinator: self.commit_coordinator.clone(),
            defer_persist: std::sync::atomic::AtomicBool::new(false),
            read_gate: parking_lot::RwLock::new(()),
            reward_policy: self.reward_policy.clone(),
            validator_activation_height: std::sync::atomic::AtomicU64::new(
                self.validator_activation_height
                    .load(std::sync::atomic::Ordering::SeqCst),
            ),
            pba_hardening_height: std::sync::atomic::AtomicU64::new(
                self.pba_hardening_height
                    .load(std::sync::atomic::Ordering::SeqCst),
            ),
            // S3-7: a traced replay executor's simulation stays traced
            // (`debug_traceCall`); `None` on every other executor.
            call_tracer: self.call_tracer.clone(),
            genesis_hash_recorder: self.genesis_hash_recorder,
        }
    }

    /// S3-7 (CNV-RPC): a throwaway executor over `state` for an RPC replay
    /// (historical `eth_call`, `debug_traceTransaction`, `debug_traceCall`).
    ///
    /// Isolated from the node by construction:
    /// - its own `StateDB`, restored from `state` (nothing is shared with the
    ///   consensus state, not even the code map);
    /// - its own MVCC `CommitCoordinator`, so committing replayed transactions
    ///   never bumps the node's versions;
    /// - `store` in place of the node's state store. The caller passes a
    ///   store whose writes are discarded (the RPC passes a code-only reader,
    ///   `citrate_api::historical_state`), or `None`.
    ///
    /// Chain id, gas schedule, reward policy, activation heights and the
    /// inference/artifact adapters are copied from `self`, so a replayed
    /// transaction runs under the rules the node runs it under.
    pub fn replay_executor(
        &self,
        state: crate::state::StateSnapshot,
        store: Option<Arc<dyn StateStoreTrait>>,
    ) -> Executor {
        let db = StateDB::new();
        db.restore(state);
        Executor {
            state_db: Arc::new(db),
            state_store: store,
            gas_schedule: self.gas_schedule.clone(),
            inference_service: self.inference_service.clone(),
            artifact_service: self.artifact_service.clone(),
            ai_storage: self.ai_storage.clone(),
            model_registry: self.model_registry.clone(),
            precompile_executor: self.precompile_executor.clone(),
            chain_id: self.chain_id,
            block_context: std::sync::RwLock::new(crate::revm_adapter::BlockContext::default()),
            commit_coordinator: Arc::new(CommitCoordinator::new()),
            defer_persist: std::sync::atomic::AtomicBool::new(false),
            read_gate: parking_lot::RwLock::new(()),
            reward_policy: self.reward_policy.clone(),
            validator_activation_height: std::sync::atomic::AtomicU64::new(
                self.validator_activation_height
                    .load(std::sync::atomic::Ordering::SeqCst),
            ),
            pba_hardening_height: std::sync::atomic::AtomicU64::new(
                self.pba_hardening_height
                    .load(std::sync::atomic::Ordering::SeqCst),
            ),
            call_tracer: None,
            genesis_hash_recorder: self.genesis_hash_recorder,
        }
    }

    /// S3-7: attach an RPC call tracer (`crate::trace`). Every REVM call or
    /// create this executor runs for a transaction is recorded into `tracer`.
    /// The inspector only observes; results are those of the untraced path.
    pub fn with_call_tracer(mut self, tracer: crate::trace::CallTraceHandle) -> Self {
        self.call_tracer = Some(tracer);
        self
    }

    /// Simulate `tx` on an isolated copy of the latest state (nothing is
    /// committed). Transaction semantics: the EIP-3607 sender-has-code check
    /// applies, as it does at admission (the mempool's fee-exempt simulation
    /// calls this) and in blocks. RPC calls use [`Self::simulate_rpc_call`].
    pub async fn simulate_transaction(
        &self,
        block: &Block,
        tx: &Transaction,
    ) -> Result<TransactionReceipt, ExecutionError> {
        self.simulate_on(
            self.isolated_for_simulation(),
            block,
            tx,
            &crate::sim_override::StateOverrides::default(),
        )
        .await
    }

    /// RPC-AA: an `eth_call` / `eth_estimateGas` simulation, with geth's
    /// semantics: the geth-style state `overrides` (third parameter) are
    /// applied to the simulation's isolated copy only (see
    /// [`crate::sim_override`]), and the EIP-3607 sender-has-code check does
    /// not apply (a bundler simulates from the EntryPoint). Admission and
    /// block execution are unchanged and keep EIP-3607.
    ///
    /// The sender is funded with `u128::MAX` as before, unless `overrides`
    /// sets its balance (then that balance is used). The sender's nonce is the
    /// transaction's, unless `overrides` sets it (then the transaction runs at
    /// the overridden nonce).
    pub async fn simulate_rpc_call(
        &self,
        block: &Block,
        tx: &Transaction,
        overrides: &crate::sim_override::StateOverrides,
    ) -> Result<TransactionReceipt, ExecutionError> {
        overrides
            .validate()
            .map_err(|e| ExecutionError::Reverted(e.to_string()))?;
        let store: Option<Arc<dyn StateStoreTrait>> = if overrides.is_empty() {
            self.state_store.clone()
        } else {
            Some(Arc::new(crate::sim_override::SimulationStore::new(
                self.state_store.clone(),
                overrides.replaced_storage(),
            )))
        };
        let sim = self.isolated_for_simulation_with(store, true);
        self.simulate_on(sim, block, tx, overrides).await
    }

    /// Run `tx` on `sim` (an isolated simulation copy of `self`) after the
    /// sender funding and `overrides`; nothing reaches `self`.
    async fn simulate_on(
        &self,
        sim: Executor,
        block: &Block,
        tx: &Transaction,
        overrides: &crate::sim_override::StateOverrides,
    ) -> Result<TransactionReceipt, ExecutionError> {
        // SRP-S4: run the WHOLE simulation on an ISOLATED state (never the shared
        // consensus state_db), so the block producer's lock-free root fold can never
        // observe the simulation's temporary balance/nonce overrides. No `exec_lock`
        // needed — there is no shared mutation to serialize.
        let from = crate::address_utils::normalize_address(&tx.from);
        // Load the sender and every overridden account into the copy first, so
        // a field the caller (or the sender funding below) sets does not stand
        // in for the whole account (its code hash, nonce and balance stay).
        sim.hydrate_for_simulation(&from);
        for raw in overrides.accounts.keys() {
            sim.hydrate_for_simulation(&Address(*raw));
        }
        sim.apply_state_overrides(overrides)?;

        // Fund the sender ON THE ISOLATED state only (unless overridden).
        if !overrides.overrides_balance(&from) {
            sim.state_db
                .accounts
                .set_balance(from, U256::from(u128::MAX));
        }
        let mut tx = tx.clone();
        let sender_nonce_overridden = overrides
            .accounts
            .get(&from.0)
            .is_some_and(|o| o.nonce.is_some());
        let current_nonce = sim.state_db.accounts.get_nonce(&from);
        if sender_nonce_overridden {
            tx.nonce = current_nonce;
        } else if tx.nonce != current_nonce {
            sim.state_db.accounts.set_nonce(from, tx.nonce);
        }
        let tx = &tx;

        // Execute into a pinned (never-committed) journal on the isolated executor.
        let mut context = ExecutionContext::new(block, tx);
        context
            .journal
            .lock()
            .pin_at(sim.commit_coordinator.current_version());
        let result = sim.execute_tx_into_journal(block, tx, &mut context).await;

        // The isolated executor + its journal are dropped on return: nothing lands on
        // the shared state, no MVCC version bumps escape.
        result.map(|(receipt, _writes)| receipt)
    }

    /// RPC-AA: load `address` into this (simulation) executor's working set
    /// from the store when it is not resident, without marking it dirty (the
    /// REVM adapter's cold-cache rule, done up front).
    fn hydrate_for_simulation(&self, address: &Address) {
        if self.state_db.accounts.exists(address) {
            return;
        }
        if let Some(account) = self.get_account_from_store(address) {
            self.state_db.accounts.load_account(*address, account);
        }
    }

    /// RPC-AA: write `overrides` into this executor's state. Called only on
    /// the isolated copy [`Self::simulate_rpc_call`] builds;
    /// refused on any db that is not a simulation copy.
    fn apply_state_overrides(
        &self,
        overrides: &crate::sim_override::StateOverrides,
    ) -> Result<(), ExecutionError> {
        use crate::sim_override::StorageOverride;
        if overrides.is_empty() {
            return Ok(());
        }
        if !self.state_db.is_simulation() {
            return Err(ExecutionError::Reverted(
                "state overrides apply only to a simulation".into(),
            ));
        }
        for (raw, o) in &overrides.accounts {
            let address = Address(*raw);
            if let Some(balance) = o.balance {
                self.state_db.accounts.set_balance(address, balance);
            }
            if let Some(nonce) = o.nonce {
                self.state_db.accounts.set_nonce(address, nonce);
            }
            if let Some(code) = &o.code {
                self.state_db.set_simulation_code(address, code.clone());
            }
            match &o.storage {
                Some(StorageOverride::Replace(slots)) => {
                    self.state_db.clear_simulation_storage(&address);
                    for (k, v) in slots {
                        self.state_db.set_storage(address, k.to_vec(), v.to_vec());
                    }
                }
                Some(StorageOverride::Diff(slots)) => {
                    for (k, v) in slots {
                        self.state_db.set_storage(address, k.to_vec(), v.to_vec());
                    }
                }
                None => {}
            }
        }
        Ok(())
    }

    /// Parse transaction data into type.
    ///
    /// Pure (reads only the transaction). Public so the mempool admits only
    /// what this exact parser accepts: a payload rejected here fails before a
    /// receipt exists, so it must never reach block selection.
    pub fn parse_transaction_type(tx: &Transaction) -> Result<TransactionType, ExecutionError> {
        // Simple parsing based on transaction data
        // In production, this would use proper ABI encoding/decoding

        if tx.data.is_empty() {
            // Simple transfer
            // Use proper address normalization to handle both formats
            let to = tx
                .to
                .map(|pk| crate::address_utils::normalize_address(&pk))
                .ok_or(ExecutionError::InvalidInput)?;

            Ok(TransactionType::Transfer {
                to,
                value: U256::from(tx.value),
            })
        } else if tx.to.is_none() {
            // Contract deployment
            Ok(TransactionType::Deploy {
                code: tx.data.clone(),
                init_data: vec![],
            })
        } else {
            // Contract call or special operation
            // Safety: this branch is only reached when tx.to.is_some() (else clause of is_none check)
            let to_pk = match tx.to {
                Some(ref pk) => pk,
                None => return Err(ExecutionError::InvalidInput),
            };
            let to = crate::address_utils::normalize_address(to_pk);

            // Dispatch on the shared classifier (the mempool and producer use
            // the same one, so selection and execution agree on what an AI
            // operation is).
            match citrate_consensus::types::AiOpKind::classify(true, &tx.data) {
                Some(citrate_consensus::types::AiOpKind::RegisterModel) => {
                    Self::parse_register_model(ai_op_args(&tx.data)?)
                }
                Some(citrate_consensus::types::AiOpKind::InferenceRequest) => {
                    Self::parse_inference_request(ai_op_args(&tx.data)?)
                }
                Some(citrate_consensus::types::AiOpKind::UpdateModel) => {
                    Self::parse_update_model(ai_op_args(&tx.data)?)
                }
                None => Ok(TransactionType::Call {
                    to,
                    data: tx.data.clone(),
                    value: U256::from(tx.value),
                }),
            }
        }
    }

    /// Parse register model transaction
    fn parse_register_model(data: &[u8]) -> Result<TransactionType, ExecutionError> {
        let mut offset = 0;
        let model_hash = Hash::new(take_array::<32>(data, &mut offset)?);
        let meta_len = u32::from_be_bytes(take_array::<4>(data, &mut offset)?) as usize;
        let metadata_bytes = take(data, &mut offset, meta_len)?;

        let mut metadata: ModelMetadata =
            serde_json::from_slice(metadata_bytes).map_err(|_| ExecutionError::InvalidInput)?;

        if metadata.name.is_empty() {
            metadata.name = format!("Model-{}", hex::encode(&model_hash.as_bytes()[..4]));
        }
        if metadata.version.is_empty() {
            metadata.version = "1.0.0".to_string();
        }
        if metadata.description.is_empty() {
            metadata.description = "Registered AI model".to_string();
        }
        if metadata.framework.is_empty() {
            metadata.framework = "Unknown".to_string();
        }
        if metadata.input_shape.is_empty() {
            metadata.input_shape = vec![1];
        }
        if metadata.output_shape.is_empty() {
            metadata.output_shape = vec![1];
        }

        let [policy_byte] = take_array::<1>(data, &mut offset)?;

        let access_policy = match policy_byte {
            0 => AccessPolicy::Public,
            1 => AccessPolicy::Private,
            2 => AccessPolicy::Restricted(Vec::new()),
            3 => AccessPolicy::PayPerUse {
                fee: U256::from_big_endian(take(data, &mut offset, 32)?),
            },
            _ => AccessPolicy::Public,
        };

        let artifact_cid = parse_optional_cid(data, &mut offset)?;

        Ok(TransactionType::RegisterModel {
            model_hash,
            metadata,
            access_policy,
            artifact_cid,
        })
    }

    /// Parse inference request
    fn parse_inference_request(data: &[u8]) -> Result<TransactionType, ExecutionError> {
        let mut offset = 0;
        let model_id = ModelId(Hash::new(take_array::<32>(data, &mut offset)?));
        let input_data = data.get(offset..).unwrap_or_default().to_vec();

        Ok(TransactionType::InferenceRequest {
            model_id,
            input_data,
            max_gas: 1_000_000,
        })
    }

    /// Parse update model transaction
    fn parse_update_model(data: &[u8]) -> Result<TransactionType, ExecutionError> {
        let mut offset = 0;
        let model_id = ModelId(Hash::new(take_array::<32>(data, &mut offset)?));
        let meta_len = u32::from_be_bytes(take_array::<4>(data, &mut offset)?) as usize;
        let metadata_bytes = take(data, &mut offset, meta_len)?;

        let mut metadata: ModelMetadata =
            serde_json::from_slice(metadata_bytes).map_err(|_| ExecutionError::InvalidInput)?;

        if metadata.name.is_empty() {
            metadata.name = format!("Model-{}", hex::encode(&model_id.0.as_bytes()[..4]));
        }
        if metadata.version.is_empty() {
            metadata.version = "1.0.1".to_string();
        }
        if metadata.framework.is_empty() {
            metadata.framework = "Unknown".to_string();
        }
        if metadata.input_shape.is_empty() {
            metadata.input_shape = vec![1];
        }
        if metadata.output_shape.is_empty() {
            metadata.output_shape = vec![1];
        }

        // created_at is already set from deserialization

        let artifact_cid = parse_optional_cid(data, &mut offset)?;

        Ok(TransactionType::UpdateModel {
            model_id,
            metadata,
            artifact_cid,
        })
    }

    /// Execute transaction type
    async fn execute_transaction_type(
        &self,
        tx_type: TransactionType,
        context: &mut ExecutionContext,
        from: Address,
    ) -> Result<(), ExecutionError> {
        match tx_type {
            TransactionType::Transfer { to, value } => {
                // TOK1B (`crate::tok1b_exec`): empty calldata to an account with
                // code, or to a precompile, is an ordinary call, so `receive()` /
                // `fallback()` or the precompile runs and may refuse the value, as
                // on Ethereum. Off on every genesis without the rule (r1006,
                // r1007): the plain transfer below, unchanged.
                if crate::tok1b_exec::code_account_transfers_active()
                    && self.transfer_target_runs_code(&to, context.block_number)
                {
                    self.execute_call(from, to, Vec::new(), value, context)
                        .await
                } else {
                    self.execute_transfer(from, to, value, context).await
                }
            }

            TransactionType::Deploy { code, init_data } => {
                self.execute_deploy(from, code, init_data, context).await
            }

            TransactionType::Call { to, data, value } => {
                self.execute_call(from, to, data, value, context).await
            }

            TransactionType::RegisterModel {
                model_hash,
                metadata,
                access_policy,
                artifact_cid,
            } => {
                self.execute_register_model(
                    from,
                    model_hash,
                    metadata,
                    access_policy,
                    artifact_cid,
                    context,
                )
                .await
            }

            TransactionType::UpdateModel {
                model_id,
                metadata,
                artifact_cid,
            } => {
                self.execute_update_model(from, model_id, metadata, artifact_cid, context)
                    .await
            }

            TransactionType::InferenceRequest {
                model_id,
                input_data,
                max_gas,
            } => {
                self.execute_inference(from, model_id, input_data, max_gas, context)
                    .await
            }

            TransactionType::SubmitGradient {
                job_id,
                gradient_data,
                proof,
            } => {
                self.execute_submit_gradient(from, job_id, gradient_data, proof, context)
                    .await
            }
        }
    }

    /// TOK1B: whether a value transfer to `to` must run code: `to` has code (its
    /// code hash is neither unset nor the empty-code hash), or it is a native
    /// Citrate precompile, or REVM registers a precompile there at this height.
    /// The code hash is read through `resident_account`, which loads a cold
    /// account from the persistent store, as `execute_call` does.
    fn transfer_target_runs_code(&self, to: &Address, block_number: u64) -> bool {
        let code_hash = self.resident_account(to).code_hash;
        let has_code = code_hash != Hash::default()
            && *code_hash.as_bytes() != crate::state::mpt::KECCAK_EMPTY;
        has_code
            || self.is_precompile_address(to)
            || crate::revm_adapter::is_revm_precompile_at(to, block_number)
    }

    /// Execute transfer — value transfer routed through the per-tx journal
    /// (WP-A.5.2). Sender/recipient balance updates land in the journal's
    /// pending map; the executor drains them into state_db at commit time.
    /// REVM-adjacent paths read balances via journal-first lookup so the
    /// in-flight transfer is visible within this tx.
    ///
    /// WP-A.5.3: records both parties into the journal's read_set so
    /// concurrent commits against either account invalidate this tx and
    /// force a retry.
    async fn execute_transfer(
        &self,
        from: Address,
        to: Address,
        value: U256,
        context: &mut ExecutionContext,
    ) -> Result<(), ExecutionError> {
        context.use_gas(self.gas_schedule.transfer)?;

        // Self-transfer: balance net-zero, no-op.
        if from == to {
            return Ok(());
        }

        // Read journal-first so we see this tx's pending gas deduction
        // (and any prior transfers routed through the journal).
        // Record both accounts into the read_set for CAS validation.
        let (from_balance, to_balance) = {
            let mut j = context.journal.lock();
            j.record_read(from);
            j.record_read(to);
            let fb = j
                .pending_balance(&from)
                .unwrap_or_else(|| self.state_db.accounts.get_balance(&from));
            let tb = j
                .pending_balance(&to)
                .unwrap_or_else(|| self.state_db.accounts.get_balance(&to));
            (fb, tb)
        };

        if from_balance < value {
            return Err(ExecutionError::InsufficientBalance {
                need: value,
                have: from_balance,
            });
        }

        let new_to = to_balance
            .checked_add(value)
            .ok_or(ExecutionError::Overflow("recipient balance"))?;
        {
            let mut j = context.journal.lock();
            // Guarded by the `from_balance < value` check above.
            j.record_balance(from, from_balance.saturating_sub(value));
            j.record_balance(to, new_to);
        }

        // PIL-48b: Native value transfers emit no logs — that's how Ethereum
        // mainnet works. Pre-fix, this site emitted a hand-rolled `Log` with
        // a 32-byte ASCII string `"Transfer000…"` as the topic. The bytes were
        // never the keccak256 of any real event signature, so any indexer
        // filtering on the standard ERC20 `Transfer(address,address,uint256)`
        // topic silently saw nothing. Block explorers should track native
        // transfers via call traces (`debug_traceTransaction`), not logs.

        debug!("Transfer: {} -> {} : {}", from, to, value);
        Ok(())
    }

    // ─────────────── in-tx state access (journal routing) ───────────────
    //
    // From `supply_hardening_height` every state write a transaction makes
    // goes into its journal: governance-precompile storage, the model
    // registry and its artifact / proof index, training jobs and the rewards
    // they pay. The journal is drained over `state_db` only when the tx
    // commits; a revert discards it (keeping gas burn + nonce) and a lost
    // MVCC check drops it, so neither leaves anything behind. Reads are
    // journal-first so a tx sees its own writes, and are recorded in the read
    // set so a concurrent commit to the same entry forces a retry.
    //
    // Below the height each helper is exactly the legacy direct call, so
    // historical blocks replay to the roots they were produced with.

    /// Whether this tx's writes go through its journal.
    fn tx_writes_journaled(context: &ExecutionContext) -> bool {
        crate::supply_hardening::supply_hardening_active(context.block_number)
    }

    /// The MVCC slot address standing for one model-registry or training-job
    /// entry (those stores are not keyed by account). Derived by hashing, so it
    /// cannot coincide with a real account in practice; it never holds state.
    fn registry_slot(tag: &[u8], id: &Hash) -> Address {
        use sha3::{Digest, Keccak256};
        let mut h = Keccak256::new();
        h.update(b"citrate.exec.registry-slot:");
        h.update(tag);
        h.update(id.as_bytes());
        let d: [u8; 32] = h.finalize().into();
        let mut a = [0u8; 20];
        a.copy_from_slice(&d[12..]);
        Address(a)
    }

    fn tx_get_storage(
        &self,
        context: &ExecutionContext,
        addr: &Address,
        key: &[u8],
    ) -> Option<Vec<u8>> {
        if Self::tx_writes_journaled(context) {
            let mut j = context.journal.lock();
            j.record_read(*addr);
            if let Some(entry) = j.storage_entry(addr, key) {
                return entry.map(|v| v.to_vec());
            }
        }
        self.state_db.get_storage(addr, key)
    }

    fn tx_set_storage(
        &self,
        context: &ExecutionContext,
        addr: Address,
        key: Vec<u8>,
        value: Vec<u8>,
    ) {
        if Self::tx_writes_journaled(context) {
            context
                .journal
                .lock()
                .record_storage_write(addr, key, value);
        } else {
            // LEGACY-PRE-SUPPLY-HARDENING
            self.state_db.set_storage(addr, key, value);
        }
    }

    fn tx_delete_storage(&self, context: &ExecutionContext, addr: Address, key: &[u8]) {
        if Self::tx_writes_journaled(context) {
            context
                .journal
                .lock()
                .record_storage_delete(addr, key.to_vec());
        } else {
            // LEGACY-PRE-SUPPLY-HARDENING
            self.state_db.delete_storage(addr, key);
        }
    }

    fn tx_get_model(&self, context: &ExecutionContext, id: &ModelId) -> Option<ModelState> {
        if Self::tx_writes_journaled(context) {
            let mut j = context.journal.lock();
            j.record_read(Self::registry_slot(b"model", &id.0));
            if let Some(m) = j.pending_model(id) {
                return Some(m.clone());
            }
        }
        self.state_db.get_model(id)
    }

    /// Register a new model. Same error as `StateDB::register_model` when the
    /// id is already taken, judged on this tx's journal-first view.
    fn tx_register_model(
        &self,
        context: &ExecutionContext,
        id: ModelId,
        model: ModelState,
    ) -> Result<(), ExecutionError> {
        if Self::tx_writes_journaled(context) {
            if self.tx_get_model(context, &id).is_some() {
                return Err(ExecutionError::Reverted("Model already exists".to_string()));
            }
            let mut j = context.journal.lock();
            j.mark_written(Self::registry_slot(b"model", &id.0));
            j.record_model(id, model);
            Ok(())
        } else {
            // LEGACY-PRE-SUPPLY-HARDENING
            self.state_db.register_model(id, model)
        }
    }

    /// Replace an existing model. Same error as `StateDB::update_model` when
    /// the id is unknown, judged on this tx's journal-first view.
    fn tx_update_model(
        &self,
        context: &ExecutionContext,
        id: ModelId,
        model: ModelState,
    ) -> Result<(), ExecutionError> {
        if Self::tx_writes_journaled(context) {
            if self.tx_get_model(context, &id).is_none() {
                return Err(ExecutionError::ModelNotFound(id));
            }
            let mut j = context.journal.lock();
            j.mark_written(Self::registry_slot(b"model", &id.0));
            j.record_model(id, model);
            Ok(())
        } else {
            // LEGACY-PRE-SUPPLY-HARDENING
            self.state_db.update_model(id, model)
        }
    }

    fn tx_get_job(
        &self,
        context: &ExecutionContext,
        id: &JobId,
    ) -> Option<crate::types::TrainingJob> {
        if Self::tx_writes_journaled(context) {
            let mut j = context.journal.lock();
            j.record_read(Self::registry_slot(b"job", &id.0));
            if let Some(job) = j.pending_job(id) {
                return Some(job.clone());
            }
        }
        self.state_db.get_training_job(id)
    }

    /// Replace an existing training job (same error as
    /// `StateDB::update_training_job` when it is unknown).
    fn tx_update_job(
        &self,
        context: &ExecutionContext,
        id: JobId,
        job: crate::types::TrainingJob,
    ) -> Result<(), ExecutionError> {
        if Self::tx_writes_journaled(context) {
            if self.tx_get_job(context, &id).is_none() {
                return Err(ExecutionError::Reverted("Job not found".to_string()));
            }
            let mut j = context.journal.lock();
            j.mark_written(Self::registry_slot(b"job", &id.0));
            j.record_job(id, job);
            Ok(())
        } else {
            // LEGACY-PRE-SUPPLY-HARDENING
            self.state_db.update_training_job(id, job)
        }
    }

    /// An account balance as this tx sees it.
    fn tx_get_balance(&self, context: &ExecutionContext, addr: &Address) -> U256 {
        if Self::tx_writes_journaled(context) {
            let mut j = context.journal.lock();
            j.record_read(*addr);
            if let Some(b) = j.pending_balance(addr) {
                return b;
            }
        }
        self.state_db.accounts.get_balance(addr)
    }

    fn tx_set_balance(&self, context: &ExecutionContext, addr: Address, balance: U256) {
        if Self::tx_writes_journaled(context) {
            context.journal.lock().record_balance(addr, balance);
        } else {
            // LEGACY-PRE-SUPPLY-HARDENING
            self.state_db.accounts.set_balance(addr, balance);
        }
    }

    /// Journal-routed value transfer for REVM-adjacent paths (precompile
    /// calls, post-REVM transfer in `execute_call`). Sprint P950-A-5
    /// WP-A.5.2.
    ///
    /// Unlike `execute_transfer`, this does NOT charge transfer gas — the
    /// caller has already accounted for gas via the REVM / precompile
    /// pathway. Balance reads are journal-first so pending mutations from
    /// earlier in the same tx are visible.
    fn journal_transfer(
        &self,
        from: Address,
        to: Address,
        value: U256,
        context: &mut ExecutionContext,
    ) -> Result<(), ExecutionError> {
        if from == to {
            return Ok(());
        }

        let (from_balance, to_balance) = {
            let mut j = context.journal.lock();
            j.record_read(from);
            j.record_read(to);
            let fb = j
                .pending_balance(&from)
                .unwrap_or_else(|| self.state_db.accounts.get_balance(&from));
            let tb = j
                .pending_balance(&to)
                .unwrap_or_else(|| self.state_db.accounts.get_balance(&to));
            (fb, tb)
        };

        if from_balance < value {
            return Err(ExecutionError::InsufficientBalance {
                need: value,
                have: from_balance,
            });
        }

        let new_to = to_balance
            .checked_add(value)
            .ok_or(ExecutionError::Overflow("recipient balance"))?;
        {
            let mut j = context.journal.lock();
            // Guarded by the `from_balance < value` check above.
            j.record_balance(from, from_balance.saturating_sub(value));
            j.record_balance(to, new_to);
        }

        Ok(())
    }

    /// Execute contract deployment
    async fn execute_deploy(
        &self,
        from: Address,
        code: Vec<u8>,
        _init_data: Vec<u8>,
        context: &mut ExecutionContext,
    ) -> Result<(), ExecutionError> {
        context.use_gas(self.gas_schedule.create)?;
        // r1007 T2 (spec 06 §3.12): under supply hardening the deployment's
        // value moves to the created contract. Below the activation (r1006
        // history) it is checked against the balance and never transferred.
        let value = if crate::supply_hardening::supply_hardening_active(context.block_number) {
            U256::from(context.value)
        } else {
            U256::zero()
        };

        // Execute deployment bytecode using revm (battle-tested EVM)
        // Revm will calculate the correct CREATE address and create the account
        // WP-Z.2: Pass block context so PREVRANDAO opcode returns real VRF output
        let gas_remaining = context.gas_limit.saturating_sub(context.gas_used);
        let result = crate::revm_adapter::execute_contract_create_traced(
            self.state_db.clone(),
            from,
            code,
            value,
            gas_remaining,
            U256::from(context.gas_price),
            self.chain_id,
            context.block_number,
            context.timestamp,
            self.get_block_context(),
            Some(context.writes_handle.clone()),
            Some(context.journal.clone()),
            // Constructor code can CALL out with value, and from supply
            // hardening the deployment carries its own value, so the same
            // height gate applies.
            crate::executor::value_semantics_at(context.block_number),
            // S3-7: `None` except on an RPC trace replay executor.
            self.call_tracer.as_ref(),
        );

        match result {
            Ok((deployed_address, runtime_code, gas_used, revm_logs)) => {
                // Charge gas for execution
                context.use_gas(gas_used)?;

                // Use the address returned by revm (it calculates CREATE correctly)
                info!(
                    "Contract deployed at: {} with {} bytes of runtime code",
                    deployed_address,
                    runtime_code.len()
                );

                // Store the runtime bytecode at revm's calculated address.
                // Sprint P950-A-5 WP-A.5.3: route through journal for
                // concurrent isolation. Drain time applies the code write
                // via `state_db.set_code` (which also updates the account's
                // code_hash) and persists to the code store.
                if runtime_code.is_empty() {
                    warn!("Contract deployment returned empty runtime code");
                }
                context
                    .journal
                    .lock()
                    .record_code(deployed_address, runtime_code);

                // Set contract address in output
                context.output = deployed_address.0.to_vec();

                // PIL-48: forward REVM-emitted logs from constructor execution
                // (e.g. OpenZeppelin's Initialized() event) so they land in the
                // receipt and are indexable via eth_getLogs. The prior synthetic
                // "ContractDeployed0000..." topic was a hand-rolled ASCII string
                // that never matched any real keccak256 event signature; tools
                // looking for the contract's actual constructor events silently
                // saw nothing.
                for log in revm_logs {
                    context.add_log(log);
                }

                Ok(())
            }
            Err(e) => {
                error!("Contract deployment execution failed: {}", e);
                Err(e)
            }
        }
    }

    /// Execute contract call with AI opcode support
    async fn execute_call(
        &self,
        from: Address,
        to: Address,
        data: Vec<u8>,
        value: U256,
        context: &mut ExecutionContext,
    ) -> Result<(), ExecutionError> {
        // EXEC-02 tripwire hook (test-only): a call to the sentinel address
        // 0xEE..EE deliberately panics inside dispatch, exercising the
        // `catch_unwind` panic-isolation barrier in `execute_tx_into_journal`.
        // Compiled out of every non-test build.
        #[cfg(test)]
        if to == Address([0xEE; 20]) {
            panic!("EXEC-02 deliberate test panic in dispatch");
        }

        context.use_gas(self.gas_schedule.call)?;

        // Precompile dispatch first (value transfer handled by precompile if needed)
        if self.is_precompile_address(&to) {
            // Sprint P950-A-5 WP-A.5.2: route precompile value transfer
            // through the journal for concurrent isolation.
            if value > U256::zero() {
                self.journal_transfer(from, to, value, context)?;
            }
            self.execute_precompile(&to, &data, from, context).await?;
            return Ok(());
        }

        // Execute contract code with VM (unified path).
        //
        // PIL-13b: route the code lookup through the storage-loading
        // wrappers, not the in-memory cache directly. Pre-fix this gate
        // used `state_db.accounts.get_code_hash(&to)` (in-memory only),
        // which returned the zero hash on cold cache after a node
        // restart. `state_db.get_code(zero_hash)` then returned `None`,
        // and the whole `if let` branch was silently skipped — REVM
        // never ran, `context.output` stayed empty, and `eth_call`
        // emitted `0x` for every view function against every deployed
        // contract.
        //
        // `get_code_hash` (executor wrapper at line 686) already loads
        // the account from the persistent store on cache miss. Pairing
        // it with a parallel `state_store.get_code` fallback hydrates
        // the bytecode cache before REVM needs it.
        let code_hash = self.resident_account(&to).code_hash;
        let cached_code = self.state_db.get_code(&code_hash);
        let code_opt = match cached_code {
            Some(c) => Some(c),
            None => {
                if code_hash == Hash::default() {
                    None
                } else if let Some(store) = &self.state_store {
                    match store.get_code(&code_hash) {
                        Ok(Some(bytes)) => {
                            self.state_db.cache_code(code_hash, bytes.clone());
                            Some(bytes)
                        }
                        _ => None,
                    }
                } else {
                    None
                }
            }
        };

        // D3 (reroll): a top-level call to a code-less address that REVM
        // registers as a precompile takes the same REVM path as a
        // contract-internal CALL to it. That set is the CANCUN standard
        // 0x01–0x09 (0x0a KZG is not built without revm's `c-kzg` feature),
        // the bridged Citrate families, the agent fork addresses and, once
        // the hardening is active, the always-failing reserved addresses.
        // Before this, such a call found no code and returned `0x` without
        // running the precompile, so `eth_call` and transactions disagreed
        // with contract code about what lives at those addresses. Gated on
        // the hardening activation (40204 pins it at genesis on the reroll)
        // so pre-activation history replays unchanged.
        //
        // r1007 T1 (spec 06 §3.12): under supply hardening a call to an account
        // without code runs in REVM like any other call, so its value moves and
        // it pays EVM gas. Below the activation (r1006 history) nothing runs and
        // no value moves, unchanged.
        let code_len = match &code_opt {
            Some(code) => Some(code.len()),
            None if crate::activation::pba_hardening_active(context.block_number)
                && crate::revm_adapter::is_revm_precompile_at(&to, context.block_number) =>
            {
                Some(0)
            }
            None if crate::supply_hardening::supply_hardening_active(context.block_number) => {
                Some(0)
            }
            None => None,
        };

        if let Some(code_len) = code_len {
            // Route standard EVM calls through REVM for correct CALL/CREATE/DELEGATECALL.
            //
            // Gas and nonce are the executor's on both sides of the activation.
            // Balance ownership is height-dependent: at/above
            // VALUE_TRANSFER_ACTIVATION_HEIGHT REVM owns it (and is handed a zero
            // gas price so it charges none); below, REVM's balance changes are
            // dropped and only the top-level leg is re-applied by hand below.
            let value_semantics = crate::executor::value_semantics_at(context.block_number);
            debug!(
                "Executing contract at {} with {} bytes of code via REVM",
                to, code_len
            );
            let available_gas = context.gas_limit.saturating_sub(context.gas_used);
            // WP-Z.2: Pass block context so PREVRANDAO opcode returns real VRF output
            match crate::revm_adapter::execute_contract_call_traced(
                self.state_db.clone(),
                from,
                to,
                data.clone(),
                value,
                available_gas,
                U256::from(context.gas_price),
                self.chain_id,
                context.block_number,
                context.timestamp,
                self.get_block_context(),
                Some(context.writes_handle.clone()),
                Some(context.journal.clone()),
                // PIL-13b: pass the executor's state store so REVM can
                // hydrate account / code / storage on cold cache miss.
                self.state_store.clone(),
                value_semantics,
                // S3-7: `None` except on an RPC trace replay executor.
                self.call_tracer.as_ref(),
            ) {
                Ok((output, gas_used, revm_logs)) => {
                    VM_EXECUTIONS_TOTAL.with_label_values(&["ok"]).inc();
                    if gas_used > 0 {
                        context.use_gas(gas_used)?;
                    }
                    VM_GAS_USED.observe(gas_used as f64);
                    context.output = output;

                    // At/above the activation height, value transfer is REVM's:
                    // `StateDBAdapter::commit` applies its balance changes, which
                    // cover the top-level `from → to` leg AND every transfer the
                    // contract performs itself. Re-applying the top-level leg here
                    // would double-credit `to`.
                    //
                    // Below it, this hand-patch IS the only value movement that
                    // lands — which is exactly why contract-initiated transfers
                    // went missing chain-wide. Retained so history replays.
                    if value_semantics == crate::revm_adapter::ValueSemantics::LegacyDropInternal
                        && value > U256::zero()
                    {
                        self.journal_transfer(from, to, value, context)?;
                    }

                    // PIL-48: forward REVM-emitted logs to the receipt with their
                    // real keccak256 event topics. Pre-fix, all REVM logs were
                    // discarded and a single hardcoded "ContractExecuted0000..."
                    // topic was synthesised per call — making eth_getLogs useless
                    // for real Solidity events (ProviderRegistered, Transfer,
                    // Approval, ChatRegistered, etc.).
                    for log in revm_logs {
                        context.add_log(log);
                    }
                }
                Err(e) => {
                    VM_EXECUTIONS_TOTAL.with_label_values(&["err"]).inc();
                    return Err(e);
                }
            }
        }

        Ok(())
    }

    // ---------- Precompile handling ----------
    fn is_precompile_address(&self, addr: &Address) -> bool {
        let model = Self::model_precompile_address();
        let artifact = Self::artifact_precompile_address();
        let governance = Self::governance_precompile_address();
        *addr == model || *addr == artifact || *addr == governance
    }

    fn model_precompile_address() -> Address {
        // 0x0000000000000000000000000000000000001000
        let mut a = [0u8; 20];
        a[18] = 0x10;
        a[19] = 0x00;
        Address(a)
    }

    fn artifact_precompile_address() -> Address {
        // 0x0000000000000000000000000000000000001002
        let mut a = [0u8; 20];
        a[18] = 0x10;
        a[19] = 0x02;
        Address(a)
    }

    fn governance_precompile_address() -> Address {
        // 0x0000000000000000000000000000000000001003
        let mut a = [0u8; 20];
        a[18] = 0x10;
        a[19] = 0x03;
        Address(a)
    }

    async fn execute_precompile(
        &self,
        to: &Address,
        data: &[u8],
        from: Address,
        context: &mut ExecutionContext,
    ) -> Result<(), ExecutionError> {
        if *to == Self::model_precompile_address() {
            let res = self.execute_model_precompile(data, from, context).await;
            match &res {
                Ok(()) => PRECOMPILE_CALLS_TOTAL
                    .with_label_values(&["model", "unknown", "ok"])
                    .inc(),
                Err(_) => PRECOMPILE_CALLS_TOTAL
                    .with_label_values(&["model", "unknown", "err"])
                    .inc(),
            }
            res
        } else if *to == Self::artifact_precompile_address() {
            PRECOMPILE_CALLS_TOTAL
                .with_label_values(&["artifact", "noop", "ok"])
                .inc();
            Ok(())
        } else if *to == Self::governance_precompile_address() {
            let res = self
                .execute_governance_precompile(data, from, context)
                .await;
            match &res {
                Ok(()) => PRECOMPILE_CALLS_TOTAL
                    .with_label_values(&["governance", "unknown", "ok"])
                    .inc(),
                Err(_) => PRECOMPILE_CALLS_TOTAL
                    .with_label_values(&["governance", "unknown", "err"])
                    .inc(),
            }
            res
        } else {
            Err(ExecutionError::InvalidInput)
        }
    }

    async fn execute_governance_precompile(
        &self,
        data: &[u8],
        from: Address,
        context: &mut ExecutionContext,
    ) -> Result<(), ExecutionError> {
        // Shorter than a selector is invalid input.
        let selector = data.get(0..4).ok_or(ExecutionError::InvalidInput)?;
        let args = data.get(4..).ok_or(ExecutionError::InvalidInput)?;

        let sel_set_admin = &selector4(b"setAdmin(address)");
        let sel_queue = &selector4(b"queueSetParam(bytes32,bytes,uint64)");
        let sel_execute = &selector4(b"executeSetParam(bytes32)");
        let sel_get = &selector4(b"getParam(bytes32)");

        let gov_addr = Self::governance_precompile_address();

        // RM-B1 / WP-B3.3 (audit C-04): read current admin from
        // state. NO 0x11..11 fallback — if admin is unset, the
        // governance precompile is "uninitialized" and only
        // genesis-context calls (block.height == 0) can call
        // `setAdmin` to bootstrap. Pre-fix the fallback to
        // 0x11..11 meant any sender controlling that well-known
        // burner address could take over governance on a fresh
        // chain.
        let admin_key = b"ADMIN".to_vec();
        let current_admin: Option<Address> = self
            .tx_get_storage(context, &gov_addr, &admin_key)
            .and_then(|v| v.first_chunk::<20>().map(|a| Address(*a)));

        if selector == sel_set_admin {
            // RM-B1 / WP-B3.3: admin can be set in two ways —
            //   (a) by the existing admin (rotation), or
            //   (b) by anyone in the genesis-block context
            //       (block.height == 0). Genesis is the bootstrap
            //       window where the chain has no admin yet.
            // Outside both cases, refuse.
            let allowed = match current_admin {
                Some(admin) => from == admin,
                None => context.block_number == 0,
            };
            if !allowed {
                return Err(ExecutionError::AccessDenied);
            }
            if args.len() < 32 {
                return Err(ExecutionError::InvalidInput);
            }
            let mut addr = [0u8; 20];
            addr.copy_from_slice(args.get(12..32).ok_or(ExecutionError::InvalidInput)?);
            self.tx_set_storage(context, gov_addr, admin_key, addr.to_vec());
            return Ok(());
        }

        // For all non-setAdmin governance ops, the admin MUST be
        // initialized AND the caller must be that admin.
        let current_admin = match current_admin {
            Some(a) => a,
            None => return Err(ExecutionError::AccessDenied),
        };

        if selector == sel_queue {
            if from != current_admin {
                return Err(ExecutionError::AccessDenied);
            }
            if args.len() < 96 {
                return Err(ExecutionError::InvalidInput);
            }
            let key = args.get(0..32).ok_or(ExecutionError::InvalidInput)?;
            let mut offb = [0u8; 32];
            offb.copy_from_slice(args.get(32..64).ok_or(ExecutionError::InvalidInput)?);
            let off = primitive_types::U256::from_big_endian(&offb);
            let off_usize: usize = off.try_into().unwrap_or(usize::MAX);
            if off_usize == usize::MAX {
                return Err(ExecutionError::InvalidInput);
            }
            let mut eta_bytes = [0u8; 32];
            eta_bytes.copy_from_slice(args.get(64..96).ok_or(ExecutionError::InvalidInput)?);
            let eta_u256 = primitive_types::U256::from_big_endian(&eta_bytes);
            let eta: u64 = eta_u256.try_into().unwrap_or(u64::MAX);
            // CHAIN-B-B002 variant: `off_usize == usize::MAX` is rejected above,
            // but `usize::MAX - 3` still overflows `4 + off_usize`. Use checked
            // arithmetic so a malformed offset reverts rather than panicking.
            let dyn_start = off_usize
                .checked_add(4)
                .ok_or(ExecutionError::InvalidInput)?;
            let dyn_end = dyn_start
                .checked_add(32)
                .ok_or(ExecutionError::InvalidInput)?;
            if data.len() < dyn_end {
                return Err(ExecutionError::InvalidInput);
            }
            let mut lenb = [0u8; 32];
            lenb.copy_from_slice(
                data.get(dyn_start..dyn_end)
                    .ok_or(ExecutionError::InvalidInput)?,
            );
            let len = primitive_types::U256::from_big_endian(&lenb);
            let l: usize = len.try_into().unwrap_or(usize::MAX);
            let val_start = dyn_end;
            let val_end = val_start
                .checked_add(l)
                .ok_or(ExecutionError::InvalidInput)?;
            if data.len() < val_end {
                return Err(ExecutionError::InvalidInput);
            }
            let value = data
                .get(val_start..val_end)
                .ok_or(ExecutionError::InvalidInput)?;
            // Store pending
            let mut pending_key = b"PENDING:".to_vec();
            pending_key.extend_from_slice(key);
            let mut stored = eta.to_le_bytes().to_vec();
            stored.extend_from_slice(value);
            self.tx_set_storage(context, gov_addr, pending_key, stored);
            return Ok(());
        }

        if selector == sel_execute {
            if from != current_admin {
                return Err(ExecutionError::AccessDenied);
            }
            if args.len() < 32 {
                return Err(ExecutionError::InvalidInput);
            }
            let key = args.get(0..32).ok_or(ExecutionError::InvalidInput)?;
            let mut pending_key = b"PENDING:".to_vec();
            pending_key.extend_from_slice(key);
            if let Some(stored) = self.tx_get_storage(context, &gov_addr, &pending_key) {
                if stored.len() < 8 {
                    return Err(ExecutionError::InvalidInput);
                }
                let mut eta_bytes = [0u8; 8];
                eta_bytes.copy_from_slice(stored.get(..8).ok_or(ExecutionError::InvalidInput)?);
                let eta = u64::from_le_bytes(eta_bytes);
                if context.timestamp < eta {
                    return Err(ExecutionError::Reverted("Timelock not expired".into()));
                }
                let value = stored.get(8..).ok_or(ExecutionError::InvalidInput)?;
                let mut param_key = b"PARAM:".to_vec();
                param_key.extend_from_slice(key);
                self.tx_set_storage(context, gov_addr, param_key, value.to_vec());
                self.tx_delete_storage(context, gov_addr, &pending_key);
                return Ok(());
            } else {
                return Err(ExecutionError::Reverted("No such pending param".into()));
            }
        }

        if selector == sel_get {
            if args.len() < 32 {
                return Err(ExecutionError::InvalidInput);
            }
            let key = args.get(0..32).ok_or(ExecutionError::InvalidInput)?;
            let mut param_key = b"PARAM:".to_vec();
            param_key.extend_from_slice(key);
            if let Some(value) = self.tx_get_storage(context, &gov_addr, &param_key) {
                context.output = value;
            } else {
                context.output = Vec::new();
            }
            return Ok(());
        }

        Err(ExecutionError::InvalidInput)
    }

    async fn execute_model_precompile(
        &self,
        data: &[u8],
        from: Address,
        context: &mut ExecutionContext,
    ) -> Result<(), ExecutionError> {
        // Shorter than a selector is invalid input.
        let selector = data.get(0..4).ok_or(ExecutionError::InvalidInput)?;
        let args = data.get(4..).ok_or(ExecutionError::InvalidInput)?;

        let sel_register = &selector4(b"registerModel(bytes32,string)");
        let sel_register_ex = &selector4(b"registerModel(bytes32,string,uint8,uint256)");
        let sel_infer = &selector4(b"executeInference(bytes32,bytes)");
        let sel_pin = &selector4(b"pin(string,uint256)");
        let sel_status = &selector4(b"status(string)");

        if selector == sel_register || selector == sel_register_ex {
            if args.len() < 64 {
                return Err(ExecutionError::InvalidInput);
            }
            let mut mh = [0u8; 32];
            mh.copy_from_slice(args.get(0..32).ok_or(ExecutionError::InvalidInput)?);
            let model_hash = Hash::new(mh);

            let mut off = [0u8; 32];
            off.copy_from_slice(args.get(32..64).ok_or(ExecutionError::InvalidInput)?);
            let offset = primitive_types::U256::from_big_endian(&off);
            let offset_usize: usize = offset.try_into().unwrap_or(usize::MAX);
            if offset_usize == usize::MAX {
                return Err(ExecutionError::InvalidInput);
            }
            // CHAIN-B-B002: checked ABI-offset arithmetic (variant of pin/status;
            // `offset_usize` can be `usize::MAX - 3` and still overflow `4 + off`).
            let dyn_start = offset_usize
                .checked_add(4)
                .ok_or(ExecutionError::InvalidInput)?;
            let dyn_end = dyn_start
                .checked_add(32)
                .ok_or(ExecutionError::InvalidInput)?;
            if data.len() < dyn_end {
                return Err(ExecutionError::InvalidInput);
            }
            let mut lb = [0u8; 32];
            lb.copy_from_slice(
                data.get(dyn_start..dyn_end)
                    .ok_or(ExecutionError::InvalidInput)?,
            );
            let len = primitive_types::U256::from_big_endian(&lb);
            let len_usize: usize = len.try_into().unwrap_or(usize::MAX);
            let cid_start = dyn_end;
            let cid_end = cid_start
                .checked_add(len_usize)
                .ok_or(ExecutionError::InvalidInput)?;
            if data.len() < cid_end {
                return Err(ExecutionError::InvalidInput);
            }
            let cid = String::from_utf8_lossy(
                data.get(cid_start..cid_end)
                    .ok_or(ExecutionError::InvalidInput)?,
            )
            .to_string();

            let md = ModelMetadata {
                name: "OnchainModel".to_string(),
                version: "1.0".to_string(),
                description: "Registered via precompile".to_string(),
                framework: "Unknown".to_string(),
                input_shape: vec![1],
                output_shape: vec![1],
                size_bytes: 0,
                created_at: context.timestamp,
            };
            let access_policy = if selector == sel_register_ex {
                if args.len() < 128 {
                    return Err(ExecutionError::InvalidInput);
                }
                let pol_u8 = *args.get(95).ok_or(ExecutionError::InvalidInput)?;
                match pol_u8 {
                    0 => AccessPolicy::Public,
                    1 => AccessPolicy::Private,
                    2 => AccessPolicy::Restricted(Vec::new()),
                    3 => {
                        let mut pb = [0u8; 32];
                        pb.copy_from_slice(args.get(96..128).ok_or(ExecutionError::InvalidInput)?);
                        let fee = primitive_types::U256::from_big_endian(&pb);
                        AccessPolicy::PayPerUse { fee }
                    }
                    _ => AccessPolicy::Public,
                }
            } else {
                AccessPolicy::Public
            };

            let res = self
                .execute_register_model(
                    from,
                    model_hash,
                    md,
                    access_policy,
                    Some(cid.clone()),
                    context,
                )
                .await;

            match &res {
                Ok(()) => PRECOMPILE_CALLS_TOTAL
                    .with_label_values(&["model", "registerModel", "ok"])
                    .inc(),
                Err(_) => PRECOMPILE_CALLS_TOTAL
                    .with_label_values(&["model", "registerModel", "err"])
                    .inc(),
            }
            res
        } else if selector == sel_infer {
            if args.len() < 64 {
                return Err(ExecutionError::InvalidInput);
            }
            let mut mh = [0u8; 32];
            mh.copy_from_slice(args.get(0..32).ok_or(ExecutionError::InvalidInput)?);
            let model_id = ModelId(Hash::new(mh));

            let mut off = [0u8; 32];
            off.copy_from_slice(args.get(32..64).ok_or(ExecutionError::InvalidInput)?);
            let offset = primitive_types::U256::from_big_endian(&off);
            let offset_usize: usize = offset.try_into().unwrap_or(usize::MAX);
            if offset_usize == usize::MAX {
                return Err(ExecutionError::InvalidInput);
            }
            // CHAIN-B-B002: checked ABI-offset arithmetic (variant of pin/status;
            // `offset_usize` can be `usize::MAX - 3` and still overflow `4 + off`).
            let dyn_start = offset_usize
                .checked_add(4)
                .ok_or(ExecutionError::InvalidInput)?;
            let dyn_end = dyn_start
                .checked_add(32)
                .ok_or(ExecutionError::InvalidInput)?;
            if data.len() < dyn_end {
                return Err(ExecutionError::InvalidInput);
            }
            let mut lb = [0u8; 32];
            lb.copy_from_slice(
                data.get(dyn_start..dyn_end)
                    .ok_or(ExecutionError::InvalidInput)?,
            );
            let len = primitive_types::U256::from_big_endian(&lb);
            let len_usize: usize = len.try_into().unwrap_or(usize::MAX);
            let bytes_start = dyn_end;
            let bytes_end = bytes_start
                .checked_add(len_usize)
                .ok_or(ExecutionError::InvalidInput)?;
            if data.len() < bytes_end {
                return Err(ExecutionError::InvalidInput);
            }
            let input_data = data
                .get(bytes_start..bytes_end)
                .ok_or(ExecutionError::InvalidInput)?
                .to_vec();

            let res = self
                .execute_inference(
                    from,
                    model_id,
                    input_data,
                    context.gas_limit.saturating_sub(context.gas_used),
                    context,
                )
                .await;
            match &res {
                Ok(()) => PRECOMPILE_CALLS_TOTAL
                    .with_label_values(&["model", "executeInference", "ok"])
                    .inc(),
                Err(_) => PRECOMPILE_CALLS_TOTAL
                    .with_label_values(&["model", "executeInference", "err"])
                    .inc(),
            }
            res
        } else if selector == sel_pin {
            // pin(string cid, uint256 replicas)
            // args: offset(32) | replicas(32)
            if args.len() < 64 {
                return Err(ExecutionError::InvalidInput);
            }
            let mut off = [0u8; 32];
            off.copy_from_slice(args.get(0..32).ok_or(ExecutionError::InvalidInput)?);
            let offset = primitive_types::U256::from_big_endian(&off);
            // CHAIN-B-B002: the ABI offset word is attacker-controlled.
            // `unwrap_or(usize::MAX)` followed by `4 + off_usize` overflows and,
            // under `overflow-checks = true` with no unwind barrier, PANICS the
            // validator (chain halt). Use checked arithmetic so a malformed
            // offset becomes a revert (`InvalidInput`), never a panic.
            let off_usize: usize = offset.try_into().unwrap_or(usize::MAX);
            let mut repb = [0u8; 32];
            repb.copy_from_slice(args.get(32..64).ok_or(ExecutionError::InvalidInput)?);
            let replicas_u256 = primitive_types::U256::from_big_endian(&repb);
            let replicas: usize = replicas_u256.try_into().unwrap_or(1);
            let dyn_start = off_usize
                .checked_add(4)
                .ok_or(ExecutionError::InvalidInput)?;
            let dyn_end = dyn_start
                .checked_add(32)
                .ok_or(ExecutionError::InvalidInput)?;
            if data.len() < dyn_end {
                return Err(ExecutionError::InvalidInput);
            }
            let mut lenb = [0u8; 32];
            lenb.copy_from_slice(
                data.get(dyn_start..dyn_end)
                    .ok_or(ExecutionError::InvalidInput)?,
            );
            let len = primitive_types::U256::from_big_endian(&lenb);
            let l: usize = len.try_into().unwrap_or(usize::MAX);
            let s = dyn_end;
            let e = s.checked_add(l).ok_or(ExecutionError::InvalidInput)?;
            if data.len() < e {
                return Err(ExecutionError::InvalidInput);
            }
            let cid = String::from_utf8_lossy(data.get(s..e).ok_or(ExecutionError::InvalidInput)?)
                .to_string();
            if let Some(art) = &self.artifact_service {
                art.pin(&cid, replicas).await?;
            }
            context.output = b"ok".to_vec();
            Ok(())
        } else if selector == sel_status {
            // status(string cid)
            if args.len() < 32 {
                return Err(ExecutionError::InvalidInput);
            }
            let mut off = [0u8; 32];
            off.copy_from_slice(args.get(0..32).ok_or(ExecutionError::InvalidInput)?);
            let offset = primitive_types::U256::from_big_endian(&off);
            // CHAIN-B-B002: see pin() above — checked arithmetic so an
            // attacker-controlled ABI offset reverts instead of panicking.
            let off_usize: usize = offset.try_into().unwrap_or(usize::MAX);
            let dyn_start = off_usize
                .checked_add(4)
                .ok_or(ExecutionError::InvalidInput)?;
            let dyn_end = dyn_start
                .checked_add(32)
                .ok_or(ExecutionError::InvalidInput)?;
            if data.len() < dyn_end {
                return Err(ExecutionError::InvalidInput);
            }
            let mut lenb = [0u8; 32];
            lenb.copy_from_slice(
                data.get(dyn_start..dyn_end)
                    .ok_or(ExecutionError::InvalidInput)?,
            );
            let len = primitive_types::U256::from_big_endian(&lenb);
            let l: usize = len.try_into().unwrap_or(usize::MAX);
            let s = dyn_end;
            let e = s.checked_add(l).ok_or(ExecutionError::InvalidInput)?;
            if data.len() < e {
                return Err(ExecutionError::InvalidInput);
            }
            let cid = String::from_utf8_lossy(data.get(s..e).ok_or(ExecutionError::InvalidInput)?)
                .to_string();
            let status = if let Some(art) = &self.artifact_service {
                art.status(&cid).await?
            } else {
                "unknown".to_string()
            };
            context.output = status.into_bytes();
            Ok(())
        } else {
            Err(ExecutionError::InvalidInput)
        }
    }

    fn artifact_index_key(model_hash: &Hash) -> Vec<u8> {
        let mut k = b"MODEL_ARTS:".to_vec();
        k.extend_from_slice(model_hash.as_bytes());
        k
    }

    /// Append `cid` to a model's artifact list inside a transaction.
    fn tx_add_model_artifact(&self, context: &ExecutionContext, model_hash: &Hash, cid: &str) {
        self.tx_append_index(context, Self::artifact_index_key(model_hash), cid);
    }

    /// Append `cid` to the JSON list at `key` under the artifact precompile
    /// address (no-op when already present). Same bytes as the legacy
    /// `add_model_artifact` / `add_model_proof_artifact`.
    fn tx_append_index(&self, context: &ExecutionContext, key: Vec<u8>, cid: &str) {
        let addr = Self::artifact_precompile_address();
        let mut list: Vec<String> = if let Some(bytes) = self.tx_get_storage(context, &addr, &key) {
            serde_json::from_slice(&bytes).unwrap_or_default()
        } else {
            Vec::new()
        };
        if !list.iter().any(|c| c == cid) {
            list.push(cid.to_string());
        }
        if let Ok(bytes) = serde_json::to_vec(&list) {
            self.tx_set_storage(context, addr, key, bytes);
        }
    }

    /// Append `cid` to a model's artifact list outside any transaction (API
    /// path). Never call this from transaction execution.
    pub fn add_model_artifact(&self, model_hash: &Hash, cid: &str) {
        let addr = Self::artifact_precompile_address();
        let key = Self::artifact_index_key(model_hash);
        let mut list: Vec<String> = if let Some(bytes) = self.state_db.get_storage(&addr, &key) {
            serde_json::from_slice(&bytes).unwrap_or_default()
        } else {
            Vec::new()
        };
        if !list.iter().any(|c| c == cid) {
            list.push(cid.to_string());
        }
        if let Ok(bytes) = serde_json::to_vec(&list) {
            self.state_db.set_storage(addr, key, bytes);
        }
    }

    pub fn list_model_artifacts(&self, model_hash: &Hash) -> Vec<String> {
        let addr = Self::artifact_precompile_address();
        let key = Self::artifact_index_key(model_hash);
        if let Some(bytes) = self.state_db.get_storage(&addr, &key) {
            serde_json::from_slice(&bytes).unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    fn proof_index_key(model_hash: &Hash) -> Vec<u8> {
        let mut k = b"MODEL_PROOFS:".to_vec();
        k.extend_from_slice(model_hash.as_bytes());
        k
    }

    fn tx_add_model_proof_artifact(
        &self,
        context: &ExecutionContext,
        model_hash: &Hash,
        cid: &str,
    ) {
        self.tx_append_index(context, Self::proof_index_key(model_hash), cid);
    }

    pub fn list_model_proofs(&self, model_hash: &Hash) -> Vec<String> {
        let addr = Self::artifact_precompile_address();
        let key = Self::proof_index_key(model_hash);
        if let Some(bytes) = self.state_db.get_storage(&addr, &key) {
            serde_json::from_slice(&bytes).unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    pub async fn artifact_pin(&self, cid: &str, replicas: usize) -> Result<(), ExecutionError> {
        if let Some(svc) = &self.artifact_service {
            svc.pin(cid, replicas).await
        } else {
            Err(ExecutionError::Reverted(
                "Artifact service not configured".into(),
            ))
        }
    }

    pub async fn artifact_status(&self, cid: &str) -> Result<String, ExecutionError> {
        if let Some(svc) = &self.artifact_service {
            svc.status(cid).await
        } else {
            Ok("unknown".into())
        }
    }

    fn default_artifact_replicas(&self) -> usize {
        // Read from governance: PARAM:artifact_replication
        let gov_addr = Self::governance_precompile_address();
        if let Some(bytes) = self
            .state_db
            .get_storage(&gov_addr, b"PARAM:artifact_replication")
        {
            if let Some(&first) = bytes.first() {
                return first.max(1) as usize;
            }
        }
        1
    }

    /// Execute an inference using the configured inference service without mutating state.
    pub async fn run_inference_preview(
        &self,
        from: Address,
        model_id: ModelId,
        input_data: Vec<u8>,
        max_gas: u64,
    ) -> Result<InferencePreview, ExecutionError> {
        let model = self
            .state_db
            .get_model(&model_id)
            .ok_or(ExecutionError::ModelNotFound(model_id))?;

        // SECREM-01 INFER-1 (defense in depth): the zero address is the
        // ANONYMOUS caller — the RPC layer maps every unsigned request to
        // it (inference_auth.rs). Anonymous callers reach Public models
        // only, even if a model's owner or allow-list somehow contains
        // the zero address. The signature check lives at the RPC boundary;
        // this guard makes the executor safe even for callers that skip it.
        if from == Address([0u8; 20]) && !matches!(model.access_policy, AccessPolicy::Public) {
            return Err(ExecutionError::AccessDenied);
        }

        match &model.access_policy {
            AccessPolicy::Public => {}
            AccessPolicy::Private if model.owner == from => {}
            AccessPolicy::Restricted(allowed) if allowed.contains(&from) => {}
            AccessPolicy::PayPerUse { .. } => {
                if model.owner != from {
                    return Err(ExecutionError::AccessDenied);
                }
            }
            _ => return Err(ExecutionError::AccessDenied),
        }

        if let Some(svc) = &self.inference_service {
            let start = Instant::now();
            let (output, gas_used, provider, provider_fee, proof) =
                svc.run_inference(model_id, input_data, max_gas).await?;
            let latency_ms = start.elapsed().as_millis() as u64;

            Ok(InferencePreview {
                output,
                gas_used,
                provider,
                provider_fee,
                proof,
                latency_ms,
            })
        } else {
            Ok(InferencePreview {
                output: vec![0x01, 0x02, 0x03, 0x04],
                gas_used: 0,
                provider: Address([0; 20]),
                provider_fee: U256::zero(),
                proof: None,
                latency_ms: 0,
            })
        }
    }

    /// Execute model registration
    async fn execute_register_model(
        &self,
        from: Address,
        model_hash: Hash,
        mut metadata: ModelMetadata,
        access_policy: AccessPolicy,
        artifact_cid: Option<String>,
        context: &mut ExecutionContext,
    ) -> Result<(), ExecutionError> {
        context.use_gas(self.gas_schedule.model_register)?;

        let model_id = ModelId(model_hash);
        metadata.created_at = context.timestamp;

        let model_state = ModelState {
            owner: from,
            model_hash,
            version: 1,
            metadata,
            access_policy,
            usage_stats: Default::default(),
        };
        let persisted_state = model_state.clone();

        self.tx_register_model(context, model_id, model_state)?;

        if let Some(cid) = artifact_cid.clone() {
            let art_addr = Self::artifact_precompile_address();
            let mut key = b"MODEL_CID:".to_vec();
            key.extend_from_slice(model_hash.as_bytes());
            self.tx_set_storage(context, art_addr, key, cid.clone().into_bytes());

            self.tx_add_model_artifact(context, &model_hash, &cid);
            // Note: artifact pinning is handled by the IPFS add call (add?pin=true)
            // or by the caller. We skip explicit pin here to avoid deadlocking
            // when execute_register_model is called via futures::executor::block_on
            // (which lacks tokio's I/O driver needed for async reqwest operations).

            if let Some(storage) = &self.ai_storage {
                if let Err(err) = storage.register_model(model_id, &persisted_state, &cid) {
                    warn!(
                        "AI storage registration failed for model {:?}: {}",
                        model_id, err
                    );
                }
            }

            if let Some(adapter) = &self.model_registry {
                if let Err(err) = adapter
                    .register_model(model_id, &persisted_state, Some(&cid))
                    .await
                {
                    warn!(
                        "Model registry adapter failed for model {:?}: {}",
                        model_id, err
                    );
                }
            }
        } else if let Some(adapter) = &self.model_registry {
            if let Err(err) = adapter
                .register_model(model_id, &persisted_state, None)
                .await
            {
                warn!(
                    "Model registry adapter failed for model {:?}: {}",
                    model_id, err
                );
            }
        }

        // PIL-48c: emit a properly-hashed event topic for the model-registry
        // precompile path. PIL-48's REVM-side fix doesn't reach here because
        // this code synthesises the log directly (the precompile bypasses
        // REVM). The hash below is `keccak256("ModelRegistered(bytes32)")`,
        // matching the Solidity event signature an indexer would filter on.
        // The model hash sits in topics[1] as the indexed field.
        const MODEL_REGISTERED_TOPIC: [u8; 32] = [
            0xa4, 0xb0, 0xaf, 0x38, 0xd0, 0x49, 0xba, 0x81, 0x70, 0x3a, 0x0d, 0x0e, 0x46, 0xcc,
            0x2f, 0xf3, 0x96, 0x81, 0x21, 0x03, 0x02, 0x13, 0x40, 0x46, 0x23, 0x71, 0x11, 0xa8,
            0xfb, 0x7d, 0xee, 0x72,
        ];
        context.add_log(Log {
            address: from,
            topics: vec![Hash::new(MODEL_REGISTERED_TOPIC), model_hash],
            data: vec![],
        });

        info!("Model registered: {:?} by {}", model_id, from);
        Ok(())
    }

    /// Execute model update
    async fn execute_update_model(
        &self,
        from: Address,
        model_id: ModelId,
        new_metadata: ModelMetadata,
        artifact_cid: Option<String>,
        context: &mut ExecutionContext,
    ) -> Result<(), ExecutionError> {
        context.use_gas(self.gas_schedule.model_update)?;

        let mut model = self
            .tx_get_model(context, &model_id)
            .ok_or(ExecutionError::ModelNotFound(model_id))?;

        // Check ownership
        if model.owner != from {
            return Err(ExecutionError::AccessDenied);
        }

        model.metadata = new_metadata;
        model.metadata.created_at = context.timestamp;
        model.version = model
            .version
            .checked_add(1)
            .ok_or(ExecutionError::Overflow("model version"))?;
        let updated_model = model.clone();

        self.tx_update_model(context, model_id, model)?;

        if let Some(cid) = artifact_cid.clone() {
            self.tx_add_model_artifact(context, &updated_model.model_hash, &cid);
            if let Some(art) = &self.artifact_service {
                let replicas = self.default_artifact_replicas();
                if let Err(err) = art.pin(&cid, replicas).await {
                    warn!("Failed to pin updated model artifact {}: {}", cid, err);
                }
            }
            if let Some(storage) = &self.ai_storage {
                if let Err(err) =
                    storage.update_model_weights(model_id, &cid, updated_model.version)
                {
                    warn!(
                        "AI storage weight update failed for {:?}: {}",
                        model_id, err
                    );
                }
            }
            if let Some(adapter) = &self.model_registry {
                if let Err(err) = adapter
                    .update_model(model_id, &updated_model, Some(&cid))
                    .await
                {
                    warn!(
                        "Model registry adapter update failed for {:?}: {}",
                        model_id, err
                    );
                }
            }
        } else if let Some(adapter) = &self.model_registry {
            if let Err(err) = adapter.update_model(model_id, &updated_model, None).await {
                warn!(
                    "Model registry adapter update failed for {:?}: {}",
                    model_id, err
                );
            }
        }

        info!(
            "Model updated: {:?} to version {}",
            model_id, updated_model.version
        );
        Ok(())
    }

    /// Execute inference request
    /// Move a model-access or provider fee inside a transaction.
    ///
    /// At/after `supply_hardening_height` the fee moves through the per-tx
    /// journal ([`Self::journal_transfer`]), like every other value movement:
    /// the payer debit and the credit commit together when the transaction
    /// succeeds and are discarded together when it reverts. Below the height
    /// the legacy direct state write is kept so historical blocks replay to
    /// the roots they were produced with.
    fn model_fee_transfer(
        &self,
        from: Address,
        to: Address,
        value: U256,
        context: &mut ExecutionContext,
    ) -> Result<(), ExecutionError> {
        if crate::supply_hardening::supply_hardening_active(context.block_number) {
            self.journal_transfer(from, to, value, context)
        } else {
            // LEGACY-PRE-SUPPLY-HARDENING
            self.state_db.accounts.transfer(&from, &to, value)?;
            Ok(())
        }
    }

    async fn execute_inference(
        &self,
        from: Address,
        model_id: ModelId,
        input_data: Vec<u8>,
        max_gas: u64,
        context: &mut ExecutionContext,
    ) -> Result<(), ExecutionError> {
        // Base gas cost
        context.use_gas(self.gas_schedule.inference_base)?;

        // At/after `pba_hardening_height` block execution does not consult a
        // node-local model runtime: the request reverts deterministically
        // (base gas burned, nonce advanced, no model-state or balance writes)
        // on every node.
        if crate::activation::pba_hardening_active(context.block_number) {
            return Err(ExecutionError::Reverted(
                "in-consensus inference is disabled: node-local model \
                 execution is not part of block execution; submit inference \
                 results as signed transactions instead"
                    .to_string(),
            ));
        }

        // Additional gas per MB of input
        let input_mb = (input_data.len() / 1_048_576) as u64;
        // CHAIN-B-B010: `saturating_mul` on an attacker-sized input length;
        // `use_gas` then rejects if the (capped) cost exceeds the limit,
        // rather than panicking on an overflowing multiply.
        context.use_gas(self.gas_schedule.inference_per_mb.saturating_mul(input_mb))?;

        // Check gas limit
        if context.gas_used > max_gas {
            return Err(ExecutionError::OutOfGas);
        }

        let mut model = self
            .tx_get_model(context, &model_id)
            .ok_or(ExecutionError::ModelNotFound(model_id))?;

        // Check access policy
        match &model.access_policy {
            AccessPolicy::Public => {}
            AccessPolicy::Private if model.owner == from => {}
            AccessPolicy::Restricted(allowed) if allowed.contains(&from) => {}
            AccessPolicy::PayPerUse { fee } => {
                // Split fee: 10% protocol treasury, 90% to model owner
                let treasury_address = Address([0x11; 20]);
                let treasury_cut = fee
                    .checked_div(U256::from(10u8))
                    .ok_or(ExecutionError::Overflow("treasury cut"))?;
                // treasury_cut <= fee, so this cannot saturate.
                let owner_cut = fee.saturating_sub(treasury_cut);
                let owner = model.owner;
                self.model_fee_transfer(from, owner, owner_cut, context)?;
                if treasury_cut > U256::zero() {
                    self.model_fee_transfer(from, treasury_address, treasury_cut, context)?;
                }
                // Lifetime accumulator (CHAIN-B-B010 convention): saturate, never panic.
                model.usage_stats.total_fees_earned =
                    model.usage_stats.total_fees_earned.saturating_add(*fee);
            }
            _ => return Err(ExecutionError::AccessDenied),
        }

        // Delegate to inference service if configured, otherwise simulate
        if let Some(svc) = &self.inference_service {
            let remaining = context.gas_limit.saturating_sub(context.gas_used);
            let (out, gas_used, provider_addr, provider_fee, proof_bytes_opt) = svc
                .run_inference(model_id, input_data.clone(), remaining)
                .await?;
            // Charge compute gas
            if gas_used > 0 {
                context.use_gas(gas_used)?;
            }
            // Pay provider
            if provider_fee > U256::zero() {
                self.model_fee_transfer(from, provider_addr, provider_fee, context)?;
            }
            // Store proof artifact if provided
            if let Some(proof_bytes) = proof_bytes_opt {
                if let Some(art) = &self.artifact_service {
                    // Add to first provider, then pin across others via pin()
                    if let Ok(cid) = art.add(&proof_bytes).await {
                        self.tx_add_model_proof_artifact(context, &model_id.0, &cid);
                        let _ = art.pin(&cid, self.default_artifact_replicas()).await;
                    }
                }
            }
            context.output = out;
        } else {
            // Simulate inference output
            context.output = vec![0x01, 0x02, 0x03, 0x04];
        }

        // Update usage stats
        model.usage_stats.total_inferences = model.usage_stats.total_inferences.saturating_add(1);
        // CHAIN-B-B010: monotonically-growing accumulator over a model's
        // lifetime; `saturating_add` so a long-lived model cannot panic here.
        model.usage_stats.total_gas_used = model
            .usage_stats
            .total_gas_used
            .saturating_add(context.gas_used);
        model.usage_stats.last_used = context.timestamp;
        self.tx_update_model(context, model_id, model)?;

        info!("Inference executed: model={:?}, from={}", model_id, from);
        Ok(())
    }

    /// Execute gradient submission
    async fn execute_submit_gradient(
        &self,
        from: Address,
        job_id: JobId,
        _gradient_data: Vec<u8>,
        _proof: Vec<u8>,
        context: &mut ExecutionContext,
    ) -> Result<(), ExecutionError> {
        context.use_gas(self.gas_schedule.training_submit)?;

        let mut job = self
            .tx_get_job(context, &job_id)
            .ok_or(ExecutionError::Reverted("Job not found".to_string()))?;

        // Check job status
        if job.status != JobStatus::Active {
            return Err(ExecutionError::Reverted("Job not active".to_string()));
        }

        // Add participant if not already
        if !job.participants.contains(&from) {
            job.participants.push(from);
        }

        job.gradients_submitted = job
            .gradients_submitted
            .checked_add(1)
            .ok_or(ExecutionError::Overflow("gradients submitted"))?;

        // Check if job complete
        if job.gradients_submitted >= job.gradients_required {
            job.status = JobStatus::Completed;
            job.completed_at = Some(context.timestamp);

            // Distribute rewards
            // `participants` is non-empty: `from` was pushed above if absent.
            let reward_per_participant = job
                .reward_pool
                .checked_div(U256::from(job.participants.len()))
                .ok_or(ExecutionError::Overflow("reward per participant"))?;
            // Compute every credit before writing any, so an overflow leaves no
            // partial distribution behind.
            let credits = job
                .participants
                .iter()
                .map(|participant| {
                    self.tx_get_balance(context, participant)
                        .checked_add(reward_per_participant)
                        .map(|balance| (*participant, balance))
                        .ok_or(ExecutionError::Overflow("participant reward"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            for (participant, balance) in credits {
                self.tx_set_balance(context, participant, balance);
            }
        }

        self.tx_update_job(context, job_id, job)?;

        info!("Gradient submitted: job={:?}, from={}", job_id, from);
        Ok(())
    }
}

thread_local! {
    /// How many [`StateTransition`]s this thread holds (re-entrancy).
    static TRANSITIONS_HELD: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// The exclusive side of [`Executor::state_transition`]. Not `Send`: it is
/// held across synchronous code on one thread, never across an `.await`.
pub struct StateTransition<'a> {
    _exclusive: Option<parking_lot::RwLockWriteGuard<'a, ()>>,
}

impl<'a> StateTransition<'a> {
    fn enter(gate: &'a parking_lot::RwLock<()>) -> Self {
        let outer = TRANSITIONS_HELD.with(|n| {
            let held = n.get();
            n.set(held.saturating_add(1));
            held == 0
        });
        Self {
            _exclusive: if outer { Some(gate.write()) } else { None },
        }
    }

    /// Whether this thread holds a transition (its own reads then skip the
    /// shared gate instead of waiting on itself).
    fn held_here() -> bool {
        TRANSITIONS_HELD.with(|n| n.get() > 0)
    }
}

impl Drop for StateTransition<'_> {
    fn drop(&mut self) {
        TRANSITIONS_HELD.with(|n| n.set(n.get().saturating_sub(1)));
    }
}

#[cfg(test)]
#[path = "executor_journal_routing_tests.rs"]
mod journal_routing_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use citrate_consensus::types::{BlockBuilder, PublicKey, Signature, VrfProof};
    use parking_lot::Mutex;
    use serde_json::json;
    use sha3::{Digest, Keccak256};
    use std::sync::Arc;

    struct RecordingStorage {
        records: Arc<Mutex<Vec<(ModelId, String)>>>,
        updates: Arc<Mutex<Vec<(ModelId, String, u32)>>>,
    }

    impl RecordingStorage {
        #[allow(clippy::type_complexity)]
        fn new() -> (
            Self,
            Arc<Mutex<Vec<(ModelId, String)>>>,
            Arc<Mutex<Vec<(ModelId, String, u32)>>>,
        ) {
            let records = Arc::new(Mutex::new(Vec::new()));
            let updates = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    records: records.clone(),
                    updates: updates.clone(),
                },
                records,
                updates,
            )
        }
    }

    impl AIModelStorage for RecordingStorage {
        fn register_model(
            &self,
            model_id: ModelId,
            _model_state: &ModelState,
            weight_cid: &str,
        ) -> anyhow::Result<()> {
            self.records.lock().push((model_id, weight_cid.to_string()));
            Ok(())
        }

        fn update_model_weights(
            &self,
            model_id: ModelId,
            weight_cid: &str,
            new_version: u32,
        ) -> anyhow::Result<()> {
            self.updates
                .lock()
                .push((model_id, weight_cid.to_string(), new_version));
            Ok(())
        }
    }

    #[allow(clippy::type_complexity)]
    struct RecordingRegistry {
        records: Arc<Mutex<Vec<(ModelId, Option<String>)>>>,
    }

    impl RecordingRegistry {
        #[allow(clippy::type_complexity)]
        fn new() -> (Self, Arc<Mutex<Vec<(ModelId, Option<String>)>>>) {
            let records = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    records: records.clone(),
                },
                records,
            )
        }
    }

    #[async_trait]
    impl ModelRegistryAdapter for RecordingRegistry {
        async fn register_model(
            &self,
            model_id: ModelId,
            _model_state: &ModelState,
            artifact_cid: Option<&str>,
        ) -> anyhow::Result<()> {
            self.records
                .lock()
                .push((model_id, artifact_cid.map(|s| s.to_string())));
            Ok(())
        }
    }

    fn create_test_block() -> Block {
        BlockBuilder::new()
            .height(100)
            .timestamp(1000000)
            .build_unhashed()
    }

    fn create_test_tx(
        from: PublicKey,
        to: Option<PublicKey>,
        value: u64,
        nonce: u64,
    ) -> Transaction {
        Transaction {
            hash: Hash::new([1; 32]),
            nonce,
            from,
            to,
            value: value as u128,
            gas_limit: 100000,
            gas_price: 1000000000,
            data: vec![],
            signature: Signature::new([0; 64]),
            tx_type: None,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn test_transfer_execution() {
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());

        let alice = PublicKey::new([1; 32]);
        let bob = PublicKey::new([2; 32]);
        let alice_addr = Address::from_public_key(&alice);
        let bob_addr = Address::from_public_key(&bob);

        // Setup alice with balance (needs enough for gas + transfer value)
        state_db
            .accounts
            .set_balance(alice_addr, U256::from(1_000_000_000_000_000u128));

        let block = create_test_block();
        let tx = create_test_tx(alice, Some(bob), 1000, 0);

        let receipt = executor.execute_transaction(&block, &tx).await.unwrap();

        assert!(receipt.status);
        assert_eq!(state_db.accounts.get_balance(&bob_addr), U256::from(1000));
    }

    // ─────────────────────────────────────────────────────────────────────
    // TOK1B E-6: no transaction leaves SALT at a codeless, non-exempt address.
    // ─────────────────────────────────────────────────────────────────────

    fn tok1b_on() -> citrate_consensus::tok1b_eoa::EoaPolicy {
        citrate_consensus::tok1b_eoa::EoaPolicy::Tok1b(None)
    }

    /// A value transfer to a codeless address reverts on TOK1B: the recipient
    /// gets nothing, the sender keeps its value, the nonce advances. Every
    /// other genesis is unchanged.
    #[tokio::test]
    async fn tok1b_e6_value_to_a_codeless_address_reverts() {
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());
        let alice = PublicKey::new([1; 32]);
        let bob = PublicKey::new([2; 32]);
        let alice_addr = Address::from_public_key(&alice);
        let bob_addr = Address::from_public_key(&bob);
        let funds = U256::from(1_000_000_000_000_000u128);
        state_db.accounts.set_balance(alice_addr, funds);
        // The sender's state nonce, read at run time (no fixed nonce value).
        let mut tx = create_test_tx(
            alice,
            Some(bob),
            1000,
            state_db.accounts.get_nonce(&alice_addr),
        );
        tx.gas_price = 0;

        let receipt = with_eoa_policy(
            tok1b_on(),
            executor.execute_transaction(&create_test_block(), &tx),
        )
        .await
        .expect("a revert is a receipt");
        assert!(!receipt.status, "E-6 reverts the transfer");
        assert!(
            receipt
                .revert_reason
                .as_deref()
                .is_some_and(|r| r.contains("E-6")),
            "{:?}",
            receipt.revert_reason
        );
        assert_eq!(state_db.accounts.get_balance(&bob_addr), U256::zero());
        assert_eq!(state_db.accounts.get_balance(&alice_addr), funds);
        assert_eq!(state_db.accounts.get_nonce(&alice_addr), 1);

        // Every other genesis: the same transfer lands.
        let mut tx2 = create_test_tx(
            alice,
            Some(bob),
            1000,
            state_db.accounts.get_nonce(&alice_addr),
        );
        tx2.gas_price = 0;
        let receipt = executor
            .execute_transaction(&create_test_block(), &tx2)
            .await
            .expect("receipt");
        assert!(receipt.status);
        assert_eq!(state_db.accounts.get_balance(&bob_addr), U256::from(1000));
    }

    /// A value transfer to an address that holds code is not affected.
    #[tokio::test]
    async fn tok1b_e6_value_to_an_account_with_code_lands() {
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());
        let alice = PublicKey::new([1; 32]);
        let alice_addr = Address::from_public_key(&alice);
        state_db
            .accounts
            .set_balance(alice_addr, U256::from(1_000_000_000_000_000u128));
        // A contract that accepts value: STOP.
        let mut k = [0u8; 32];
        k[..20].copy_from_slice(&[0xc0; 20]);
        let account = PublicKey::new(k);
        let account_addr = Address::from_public_key(&account);
        executor.set_code(&account_addr, vec![0x00]);
        let mut tx = create_test_tx(
            alice,
            Some(account),
            1000,
            state_db.accounts.get_nonce(&alice_addr),
        );
        tx.gas_price = 0;
        let receipt = with_eoa_policy(
            tok1b_on(),
            executor.execute_transaction(&create_test_block(), &tx),
        )
        .await
        .expect("receipt");
        assert!(receipt.status, "{:?}", receipt.revert_reason);
        assert_eq!(
            state_db.accounts.get_balance(&account_addr),
            U256::from(1000)
        );
    }

    /// The coinbase must hold code on TOK1B: a basic reward to a codeless
    /// coinbase is not credited (it burns); elsewhere it is credited.
    #[tokio::test]
    async fn tok1b_e6_reward_to_a_codeless_coinbase_burns() {
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());
        let codeless = Address([0x44; 20]);
        let with_code = Address([0x45; 20]);
        executor.set_code(&with_code, vec![0x00]);
        let credits = [(codeless, U256::from(7u64)), (with_code, U256::from(9u64))];
        with_eoa_policy(
            tok1b_on(),
            executor.settle_block_rewards(1, codeless.0, [0; 32], 0, &[], &[], &credits),
        )
        .await
        .expect("settles");
        assert_eq!(state_db.accounts.get_balance(&codeless), U256::zero());
        assert_eq!(state_db.accounts.get_balance(&with_code), U256::from(9u64));
        executor
            .settle_block_rewards(2, codeless.0, [0; 32], 0, &[], &[], &credits)
            .await
            .expect("settles");
        assert_eq!(state_db.accounts.get_balance(&codeless), U256::from(7u64));
    }

    // ─────────────────────────────────────────────────────────────────────
    // EXECUTE-ON-RECEIVE — apply_block atom (docs/consensus/EXECUTE_ON_RECEIVE_*).
    // ─────────────────────────────────────────────────────────────────────

    /// Build a block carrying `txs` + a claimed `state_root`, with a VRF output so the
    /// prevrandao context matches, at height 100.
    fn block_with(txs: Vec<Transaction>, state_root: Hash) -> Block {
        BlockBuilder::new()
            .height(100)
            .timestamp(1000000)
            .vrf_reveal(VrfProof {
                proof: vec![],
                output: Hash::new([0x5A; 32]),
            })
            .transactions(txs)
            .state_root(state_root)
            .build_unhashed()
    }

    const CB: [u8; 20] = [0x33; 20];

    #[tokio::test]
    async fn test_apply_block_good_advances_and_verifies() {
        let alice = PublicKey::new([1; 32]);
        let bob = PublicKey::new([2; 32]);
        let alice_addr = Address::from_public_key(&alice);
        let bob_addr = Address::from_public_key(&bob);
        let cb_addr = Address(CB);
        let reward = U256::from(500u64);
        let fund = U256::from(1_000_000_000_000_000u128);

        // 1) Compute the expected post-state root by mirroring apply_block on a throwaway db.
        let expected = {
            let sdb = Arc::new(StateDB::new());
            let exec = Executor::new(sdb.clone());
            sdb.accounts.set_balance(alice_addr, fund);
            exec.set_block_context(crate::revm_adapter::BlockContext {
                coinbase: CB,
                prevrandao: [0x5A; 32],
                block_hashes: std::collections::HashMap::new(),
                gas_limit: None,
            });
            let tx = create_test_tx(alice, Some(bob), 1000, 0);
            let blk = block_with(vec![tx.clone()], Hash::default());
            exec.execute_transaction(&blk, &tx).await.unwrap();
            let bal = exec.get_balance(&cb_addr);
            exec.set_balance(&cb_addr, bal + reward);
            exec.calculate_state_root()
        };

        // 2) apply_block on a fresh, identical executor must reproduce that root + advance state.
        let sdb = Arc::new(StateDB::new());
        let exec = Executor::new(sdb.clone());
        sdb.accounts.set_balance(alice_addr, fund);
        let tx = create_test_tx(alice, Some(bob), 1000, 0);
        let blk = block_with(vec![tx], expected);

        let got = exec
            .apply_block(&blk, CB, &fixed_reward(&[(cb_addr, reward)]))
            .await
            .expect("valid block must apply");
        assert_eq!(
            got, expected,
            "apply_block must reproduce the claimed state_root"
        );
        assert_eq!(
            exec.get_balance(&bob_addr),
            U256::from(1000u64),
            "tx effect applied"
        );
        assert_eq!(exec.get_balance(&cb_addr), reward, "reward credited");
    }

    #[tokio::test]
    async fn test_apply_block_bad_root_rejects_and_leaves_state_untouched() {
        let alice = PublicKey::new([1; 32]);
        let bob = PublicKey::new([2; 32]);
        let alice_addr = Address::from_public_key(&alice);
        let bob_addr = Address::from_public_key(&bob);
        let cb_addr = Address(CB);
        let fund = U256::from(1_000_000_000_000_000u128);

        let sdb = Arc::new(StateDB::new());
        let exec = Executor::new(sdb.clone());
        sdb.accounts.set_balance(alice_addr, fund);
        let root_before = exec.calculate_state_root();

        let tx = create_test_tx(alice, Some(bob), 1000, 0);
        // Claim a bogus state_root → must be rejected.
        let blk = block_with(vec![tx], Hash::new([0xFF; 32]));

        let err = exec
            .apply_block(&blk, CB, &fixed_reward(&[(cb_addr, U256::from(500u64))]))
            .await
            .expect_err("bad state_root must be rejected");
        assert!(
            matches!(err, ExecutionError::StateRootMismatch { .. }),
            "expected StateRootMismatch, got {err:?}"
        );

        // Invariant I3: world state byte-identical to before the rejected attempt.
        assert_eq!(
            exec.calculate_state_root(),
            root_before,
            "state must be reverted"
        );
        assert_eq!(
            exec.get_balance(&bob_addr),
            U256::zero(),
            "tx effect reverted"
        );
        assert_eq!(exec.get_balance(&cb_addr), U256::zero(), "reward reverted");
        assert_eq!(
            exec.get_balance(&alice_addr),
            fund,
            "sender balance restored"
        );
    }

    /// PIN-P1(d): end-to-end proof that the block-execution entrypoint surfaces
    /// consensus randomness via the standard EVM `block.prevrandao` opcode.
    ///
    /// The block producer (`node/src/producer.rs::produce_block`) calls
    /// `executor.set_block_context(BlockContext { prevrandao:
    /// *header.vrf_reveal.output.as_bytes(), .. })` before executing the block's
    /// transactions. This test reproduces that wiring at the executor boundary:
    /// it sets a block context carrying a known (non-zero) VRF output, then runs
    /// a real transaction through `execute_transaction` to a contract whose
    /// runtime returns `block.prevrandao`. The receipt output must equal the VRF
    /// bytes — proving `set_block_context` → `get_block_context` → REVM block env
    /// → PREVRANDAO opcode is intact for the production execution path (not just
    /// the revm adapter in isolation).
    #[tokio::test]
    async fn test_prevrandao_from_block_context_e2e() {
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());

        let alice = PublicKey::new([1; 32]);
        let contract_pk = PublicKey::new([7; 32]);
        let alice_addr = Address::from_public_key(&alice);
        let contract_addr = Address::from_public_key(&contract_pk);

        state_db
            .accounts
            .set_balance(alice_addr, U256::from(1_000_000_000_000_000u128));

        // Runtime: PREVRANDAO; PUSH1 0; MSTORE; PUSH1 0x20; PUSH1 0; RETURN
        // -> returns the 32-byte block.prevrandao value.
        let runtime_code = vec![0x44, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
        executor.set_code(&contract_addr, runtime_code);

        // Known VRF output (stands in for header.vrf_reveal.output).
        let vrf_output: [u8; 32] = [
            0xCA, 0xFE, 0xBA, 0xBE, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A,
            0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
            0x19, 0x1A, 0x1B, 0x1C,
        ];

        // This mirrors exactly what produce_block does with the block header.
        executor.set_block_context(crate::revm_adapter::BlockContext {
            coinbase: [0x42; 20],
            prevrandao: vrf_output,
            block_hashes: std::collections::HashMap::new(),
            gas_limit: None,
        });

        let block = create_test_block();
        // Non-empty, non-reserved calldata so the executor routes to a contract
        // Call (empty data is a plain Transfer that never runs code). The
        // contract ignores calldata and returns block.prevrandao unconditionally.
        let tx = Transaction {
            data: vec![0xAA, 0xBB, 0xCC, 0xDD],
            ..create_test_tx(alice, Some(contract_pk), 0, 0)
        };

        let receipt = executor.execute_transaction(&block, &tx).await.unwrap();

        assert!(receipt.status, "contract call should succeed");
        assert_eq!(
            receipt.output.as_slice(),
            &vrf_output[..],
            "block.prevrandao surfaced by the executor must equal the VRF output set via set_block_context"
        );
        assert_ne!(
            receipt.output.as_slice(),
            &[0u8; 32][..],
            "VRF-fed prevrandao must be non-zero (regression guard against the old always-zero default)"
        );
    }

    #[tokio::test]
    async fn test_register_model_via_transaction_payload() {
        let state_db = Arc::new(StateDB::new());
        let (storage_adapter, storage_records, _) = RecordingStorage::new();
        let (registry_adapter, registry_records) = RecordingRegistry::new();

        let executor = Executor::new(state_db.clone())
            .with_ai_storage_adapter(Arc::new(storage_adapter))
            .with_model_registry_adapter(Arc::new(registry_adapter));

        let sender_pk = PublicKey::new([4; 32]);
        let from_addr = Address::from_public_key(&sender_pk);
        state_db
            .accounts
            .set_balance(from_addr, U256::from(1_000_000_000_000_000u128));

        let block = create_test_block();
        let mut target_addr = [0u8; 32];
        target_addr[18] = 0x10;
        target_addr[19] = 0x00;
        let target_pk = PublicKey::new(target_addr);

        let model_hash_bytes = [0xAB; 32];
        let metadata_json = json!({
            "name": "CLI Model",
            "version": "1.2.3",
            "description": "Integration test model",
            "framework": "onnx",
            "input_shape": [1, 4],
            "output_shape": [1],
            "size_bytes": 2048
        });
        let metadata_bytes = serde_json::to_vec(&metadata_json).unwrap();
        let metadata_len = metadata_bytes.len() as u32;
        let artifact_cid = "bafyModelCID123";

        let mut data = Vec::new();
        data.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        data.extend_from_slice(&model_hash_bytes);
        data.extend_from_slice(&metadata_len.to_be_bytes());
        data.extend_from_slice(&metadata_bytes);
        data.push(0); // public policy
        data.extend_from_slice(&(artifact_cid.len() as u32).to_be_bytes());
        data.extend_from_slice(artifact_cid.as_bytes());

        let tx = citrate_consensus::types::Transaction {
            hash: Hash::new([5; 32]),
            nonce: 0,
            from: sender_pk,
            to: Some(target_pk),
            value: 0,
            gas_limit: 200000,
            gas_price: 1_000_000_000,
            data,
            signature: Signature::new([0; 64]),
            tx_type: None,
            ..Default::default()
        };

        let receipt = executor.execute_transaction(&block, &tx).await.unwrap();
        assert!(receipt.status);

        let model_id = ModelId(Hash::new(model_hash_bytes));
        let stored_model = state_db.get_model(&model_id).expect("model stored");
        assert_eq!(stored_model.metadata.name, "CLI Model");
        assert_eq!(stored_model.metadata.framework, "onnx");
        assert_eq!(stored_model.metadata.input_shape, vec![1, 4]);

        let stored_records = storage_records.lock();
        assert_eq!(stored_records.len(), 1);
        assert_eq!(stored_records[0].0, model_id);
        assert_eq!(stored_records[0].1, artifact_cid);
        drop(stored_records);

        let registry_records_guard = registry_records.lock();
        assert_eq!(registry_records_guard.len(), 1);
        assert_eq!(registry_records_guard[0].0, model_id);
        assert_eq!(registry_records_guard[0].1.as_deref(), Some(artifact_cid));
    }

    #[tokio::test]
    async fn test_model_precompile_register_and_infer() {
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());

        // Sender and dummy block
        let sender_pk = PublicKey::new([3; 32]);
        let from_addr = Address::from_public_key(&sender_pk);
        state_db
            .accounts
            .set_balance(from_addr, U256::from(1_000_000_000_000_000u128));

        let block = create_test_block();

        // Build precompile public key whose first 20 bytes are the model precompile address
        let mut pc_bytes = [0u8; 32];
        // 0x...1000 in last two bytes of 20-byte address
        pc_bytes[18] = 0x10;
        pc_bytes[19] = 0x00;
        let precompile_pk = PublicKey::new(pc_bytes);

        // registerModel(bytes32,string)
        let mut reg_data = Vec::new();
        let reg_sel = &Keccak256::digest(b"registerModel(bytes32,string)")[..4];
        reg_data.extend_from_slice(reg_sel);
        let model_hash = [9u8; 32];
        reg_data.extend_from_slice(&model_hash); // bytes32
        reg_data.extend_from_slice(&[0u8; 31]);
        reg_data.push(64); // offset = 64 (0x40)
                           // dynamic part
        reg_data.extend_from_slice(&[0u8; 31]);
        reg_data.push(3); // length = 3
        reg_data.extend_from_slice(b"cid");
        // pad to 32
        reg_data.extend_from_slice(&[0u8; 29]);

        // Execute register call
        let tx_reg = citrate_consensus::types::Transaction {
            hash: Hash::new([2; 32]),
            nonce: 0,
            from: sender_pk,
            to: Some(precompile_pk),
            value: 0,
            gas_limit: 200000,
            gas_price: 1_000_000_000,
            data: reg_data,
            signature: Signature::new([0; 64]),
            tx_type: None,
            ..Default::default()
        };
        let _ = executor.execute_transaction(&block, &tx_reg).await.unwrap();

        // Verify model registered
        let mid = ModelId(Hash::new(model_hash));
        let model = state_db.get_model(&mid).expect("model exists");
        assert_eq!(model.owner, from_addr);

        // executeInference(bytes32,bytes)
        let mut inf_data = Vec::new();
        let inf_sel = &Keccak256::digest(b"executeInference(bytes32,bytes)")[..4];
        inf_data.extend_from_slice(inf_sel);
        inf_data.extend_from_slice(&model_hash);
        inf_data.extend_from_slice(&[0u8; 31]);
        inf_data.push(64); // offset to bytes
                           // dynamic bytes
        inf_data.extend_from_slice(&[0u8; 31]);
        inf_data.push(4); // len = 4
        inf_data.extend_from_slice(&[1, 2, 3, 4]); // bytes
        inf_data.extend_from_slice(&[0u8; 28]); // pad

        let tx_inf = citrate_consensus::types::Transaction {
            hash: Hash::new([3; 32]),
            nonce: 1,
            from: sender_pk,
            to: Some(precompile_pk),
            value: 0,
            gas_limit: 200000,
            gas_price: 1_000_000_000,
            data: inf_data,
            signature: Signature::new([0; 64]),
            tx_type: None,
            ..Default::default()
        };
        let receipt = executor.execute_transaction(&block, &tx_inf).await.unwrap();
        assert!(receipt.status);
        // Output set by executor inference simulation
        assert_eq!(receipt.output, vec![0x01, 0x02, 0x03, 0x04]);
    }

    #[tokio::test]
    async fn test_governance_precompile_timelock_and_params() {
        use sha3::{Digest, Keccak256};

        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());

        // Set sender to admin address.
        let mut admin_pk_bytes = [0u8; 32];
        admin_pk_bytes[..20].copy_from_slice(&[0x11; 20]);
        let admin_pk = PublicKey::new(admin_pk_bytes);
        let admin_addr = Address([0x11; 20]);
        state_db
            .accounts
            .set_balance(admin_addr, U256::from(1_000_000_000_000_000u128));

        let mut block = create_test_block();
        block.header.timestamp = 1_000_000;

        // Build governance precompile address as in executor
        let gov_addr = {
            let mut a = [0u8; 20];
            a[18] = 0x10;
            a[19] = 0x03;
            Address(a)
        };

        // RM-B1 / WP-B3.3 (audit C-04): the executor no longer
        // defaults `current_admin` to 0x11..11. We pre-seed the
        // ADMIN storage slot here to mirror what genesis-block
        // bootstrap code does on a real chain, so the test can
        // continue exercising the queue/execute/get path.
        state_db.set_storage(gov_addr, b"ADMIN".to_vec(), admin_addr.0.to_vec());
        let mut gov_pk = [0u8; 32];
        gov_pk[..20].copy_from_slice(&gov_addr.0);
        let gov_pk = PublicKey::new(gov_pk);

        // 1) setAdmin(address) to same admin (no-op but exercises path)
        let mut set_admin = Vec::new();
        let sel_set_admin = &Keccak256::digest(b"setAdmin(address)")[..4];
        set_admin.extend_from_slice(sel_set_admin);
        // abi-encode address as 32-byte, right-aligned: pad 12 zeros then 20-byte addr
        set_admin.extend_from_slice(&[0u8; 12]);
        set_admin.extend_from_slice(&admin_addr.0);
        let tx_set = Transaction {
            hash: Hash::new([10; 32]),
            nonce: 0,
            from: admin_pk,
            to: Some(gov_pk),
            value: 0,
            gas_limit: 200000,
            gas_price: 1_000_000_000,
            data: set_admin,
            signature: Signature::new([0; 64]),
            tx_type: None,
            ..Default::default()
        };
        let _ = executor.execute_transaction(&block, &tx_set).await.unwrap();

        // 2) queueSetParam(bytes32 key, bytes value, uint64 eta)
        let key = [0xAAu8; 32];
        let value: Vec<u8> = vec![0xDE, 0xAD, 0xBE, 0xEF];
        let eta: u64 = block.header.timestamp + 60;

        let mut queue = Vec::new();
        let sel_queue = &Keccak256::digest(b"queueSetParam(bytes32,bytes,uint64)")[..4];
        queue.extend_from_slice(sel_queue);
        // key (32)
        queue.extend_from_slice(&key);
        // offset to dynamic bytes: 0x60 (96), counting from after selector per ABI (impl adds +4)
        let mut off = [0u8; 32];
        off[31] = 96;
        queue.extend_from_slice(&off);
        // eta (uint64) as 32-byte big-endian
        let mut eta_be = [0u8; 32];
        eta_be[24..32].copy_from_slice(&eta.to_be_bytes());
        queue.extend_from_slice(&eta_be);
        // dynamic bytes: length (32) + data + padding
        let mut lenb = [0u8; 32];
        lenb[31] = value.len() as u8;
        queue.extend_from_slice(&lenb);
        queue.extend_from_slice(&value);
        // pad to 32
        queue.extend_from_slice(&vec![0u8; (32 - (value.len() % 32)) % 32]);

        let tx_q = Transaction {
            hash: Hash::new([11; 32]),
            nonce: 1,
            from: admin_pk,
            to: Some(gov_pk),
            value: 0,
            gas_limit: 300000,
            gas_price: 1_000_000_000,
            data: queue,
            signature: Signature::new([0; 64]),
            tx_type: None,
            ..Default::default()
        };
        let _ = executor.execute_transaction(&block, &tx_q).await.unwrap();

        // 3) executeSetParam(bytes32 key) before eta → expect revert
        let mut exec = Vec::new();
        let sel_exec = &Keccak256::digest(b"executeSetParam(bytes32)")[..4];
        exec.extend_from_slice(sel_exec);
        exec.extend_from_slice(&key);
        let tx_e_early = Transaction {
            hash: Hash::new([12; 32]),
            nonce: 2,
            from: admin_pk,
            to: Some(gov_pk),
            value: 0,
            gas_limit: 300000,
            gas_price: 1_000_000_000,
            data: exec.clone(),
            signature: Signature::new([0; 64]),
            tx_type: None,
            ..Default::default()
        };
        let res = executor.execute_transaction(&block, &tx_e_early).await;
        assert!(res.is_ok());
        // Even on revert, receipt.status=false, but our test harness doesn’t expose; this ensures path runs.

        // Advance time and execute again
        block.header.timestamp = eta + 1;
        // Build a fresh tx with incremented nonce now that previous attempts affected nonce accounting
        let tx_e_late = Transaction {
            nonce: 3,
            ..tx_e_early
        };
        let rcpt_ok = executor
            .execute_transaction(&block, &tx_e_late)
            .await
            .unwrap();
        assert!(rcpt_ok.status);

        // 4) getParam(bytes32 key) returns value in output
        let mut getp = Vec::new();
        let sel_get = &Keccak256::digest(b"getParam(bytes32)")[..4];
        getp.extend_from_slice(sel_get);
        getp.extend_from_slice(&key);
        let tx_g = Transaction {
            hash: Hash::new([13; 32]),
            nonce: 4,
            from: admin_pk,
            to: Some(gov_pk),
            value: 0,
            gas_limit: 200000,
            gas_price: 1_000_000_000,
            data: getp,
            signature: Signature::new([0; 64]),
            tx_type: None,
            ..Default::default()
        };
        let rcpt_get = executor.execute_transaction(&block, &tx_g).await.unwrap();
        assert!(rcpt_get.status);
        assert_eq!(rcpt_get.output, value);
    }

    // ==================== C-04 governance ADMIN init tests ====================

    /// C-04.1: at genesis (block.height == 0) anyone can call
    /// setAdmin to bootstrap. This is the only way an
    /// uninitialized governance precompile gets an admin.
    #[tokio::test]
    async fn c04_genesis_setadmin_bootstraps_uninitialized() {
        use sha3::{Digest, Keccak256};
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());

        // Bootstrap caller: any address (we use 0xCAFE..).
        let mut caller_pk_bytes = [0u8; 32];
        caller_pk_bytes[..20].copy_from_slice(&[0xCA; 20]);
        let caller_pk = PublicKey::new(caller_pk_bytes);
        let caller_addr = Address([0xCA; 20]);
        state_db
            .accounts
            .set_balance(caller_addr, U256::from(1_000_000_000_000_000u128));

        let gov_addr = {
            let mut a = [0u8; 20];
            a[18] = 0x10;
            a[19] = 0x03;
            Address(a)
        };
        let mut gov_pk = [0u8; 32];
        gov_pk[..20].copy_from_slice(&gov_addr.0);
        let gov_pk = PublicKey::new(gov_pk);

        // Build a GENESIS block (height = 0).
        let mut block = BlockBuilder::new()
            .height(0)
            .timestamp(1_000_000)
            .build_unhashed();
        block.header.timestamp = 1_000_000;

        let mut set_admin = Vec::new();
        let sel_set_admin = &Keccak256::digest(b"setAdmin(address)")[..4];
        set_admin.extend_from_slice(sel_set_admin);
        set_admin.extend_from_slice(&[0u8; 12]);
        set_admin.extend_from_slice(&caller_addr.0);

        let tx = Transaction {
            hash: Hash::new([42; 32]),
            nonce: 0,
            from: caller_pk,
            to: Some(gov_pk),
            value: 0,
            gas_limit: 200000,
            gas_price: 1_000_000_000,
            data: set_admin,
            signature: Signature::new([0; 64]),
            tx_type: None,
            ..Default::default()
        };
        let receipt = executor
            .execute_transaction(&block, &tx)
            .await
            .expect("genesis-context setAdmin must succeed");
        assert!(receipt.status, "C-04: genesis setAdmin must commit");
    }

    /// C-04.2: post-genesis (block.height > 0) setAdmin from an
    /// uninitialized state is REFUSED. Pre-fix, the implicit
    /// 0x11..11 fallback let any sender controlling that burner
    /// address grab governance on a fresh chain.
    #[tokio::test]
    async fn c04_post_genesis_setadmin_uninitialized_refused() {
        use sha3::{Digest, Keccak256};
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());

        // Caller derives to 0x11..11 (the pre-fix implicit admin).
        let mut caller_pk_bytes = [0u8; 32];
        caller_pk_bytes[..20].copy_from_slice(&[0x11; 20]);
        let caller_pk = PublicKey::new(caller_pk_bytes);
        let caller_addr = Address([0x11; 20]);
        state_db
            .accounts
            .set_balance(caller_addr, U256::from(1_000_000_000_000_000u128));

        let gov_addr = {
            let mut a = [0u8; 20];
            a[18] = 0x10;
            a[19] = 0x03;
            Address(a)
        };
        let mut gov_pk = [0u8; 32];
        gov_pk[..20].copy_from_slice(&gov_addr.0);
        let gov_pk = PublicKey::new(gov_pk);

        // Post-genesis block — height > 0.
        let block = BlockBuilder::new()
            .height(100)
            .timestamp(1_000_000)
            .build_unhashed();

        let mut set_admin = Vec::new();
        let sel_set_admin = &Keccak256::digest(b"setAdmin(address)")[..4];
        set_admin.extend_from_slice(sel_set_admin);
        set_admin.extend_from_slice(&[0u8; 12]);
        set_admin.extend_from_slice(&caller_addr.0);

        let tx = Transaction {
            hash: Hash::new([43; 32]),
            nonce: 0,
            from: caller_pk,
            to: Some(gov_pk),
            value: 0,
            gas_limit: 200000,
            gas_price: 1_000_000_000,
            data: set_admin,
            signature: Signature::new([0; 64]),
            tx_type: None,
            ..Default::default()
        };
        let receipt = executor
            .execute_transaction(&block, &tx)
            .await
            .expect("tx itself must execute (gas accounted)");
        assert!(
            !receipt.status,
            "C-04: post-genesis setAdmin from uninitialized state MUST be refused"
        );

        // Verify ADMIN storage slot is still empty.
        let admin_storage = state_db.get_storage(&gov_addr, b"ADMIN");
        assert!(
            admin_storage.is_none(),
            "C-04: rejected setAdmin must NOT persist any admin"
        );
    }

    /// C-04.3: even at genesis, only `setAdmin` can be called on
    /// an uninitialized governance precompile. `queueSetParam` etc.
    /// are refused.
    #[tokio::test]
    async fn c04_genesis_other_ops_still_refused_when_uninitialized() {
        use sha3::{Digest, Keccak256};
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());

        let mut caller_pk_bytes = [0u8; 32];
        caller_pk_bytes[..20].copy_from_slice(&[0xCA; 20]);
        let caller_pk = PublicKey::new(caller_pk_bytes);
        let caller_addr = Address([0xCA; 20]);
        state_db
            .accounts
            .set_balance(caller_addr, U256::from(1_000_000_000_000_000u128));

        let gov_addr = {
            let mut a = [0u8; 20];
            a[18] = 0x10;
            a[19] = 0x03;
            Address(a)
        };
        let mut gov_pk = [0u8; 32];
        gov_pk[..20].copy_from_slice(&gov_addr.0);
        let gov_pk = PublicKey::new(gov_pk);

        let block = BlockBuilder::new()
            .height(0)
            .timestamp(1_000_000)
            .build_unhashed();

        // Try queueSetParam at genesis without ADMIN being set.
        let key = [0xAAu8; 32];
        let mut queue = Vec::new();
        let sel_queue = &Keccak256::digest(b"queueSetParam(bytes32,bytes,uint64)")[..4];
        queue.extend_from_slice(sel_queue);
        queue.extend_from_slice(&key);
        let mut off = [0u8; 32];
        off[31] = 96;
        queue.extend_from_slice(&off);
        let mut eta_be = [0u8; 32];
        eta_be[24..32].copy_from_slice(&60u64.to_be_bytes());
        queue.extend_from_slice(&eta_be);
        let mut lenb = [0u8; 32];
        lenb[31] = 4;
        queue.extend_from_slice(&lenb);
        queue.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        queue.extend_from_slice(&[0u8; 28]);

        let tx = Transaction {
            hash: Hash::new([44; 32]),
            nonce: 0,
            from: caller_pk,
            to: Some(gov_pk),
            value: 0,
            gas_limit: 300000,
            gas_price: 1_000_000_000,
            data: queue,
            signature: Signature::new([0; 64]),
            tx_type: None,
            ..Default::default()
        };
        let receipt = executor.execute_transaction(&block, &tx).await.unwrap();
        assert!(
            !receipt.status,
            "C-04: queueSetParam against uninitialized admin must fail"
        );
    }

    // ─────────────────────────────────────────────────────────────────────
    // WP-C2/C3 — execution panic isolation (CHAIN-B-B002 + EXEC-02).
    // ─────────────────────────────────────────────────────────────────────

    /// CHAIN-B-B002 tripwire: `pin(string,uint256)` and `status(string)` with
    /// an ABI offset word of `U256::MAX` must REVERT as `InvalidInput`, never
    /// panic the executor via `4 + off_usize` overflow. Calls the precompile
    /// dispatcher directly (below the EXEC-02 `catch_unwind` barrier), so this
    /// pins the arithmetic fix on its own: on the unfixed code it panics with
    /// "attempt to add with overflow" (RED); fixed, it returns `Err` (GREEN).
    #[tokio::test]
    async fn tripwire_b002_model_precompile_offset_overflow_reverts() {
        use sha3::{Digest, Keccak256};
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db);
        let block = create_test_block();
        let from = Address([0xAB; 20]);
        let tx = create_test_tx(PublicKey::new([1; 32]), Some(PublicKey::new([2; 32])), 0, 0);

        // pin(string,uint256): args = offset(32) | replicas(32).
        let sel_pin = &Keccak256::digest(b"pin(string,uint256)")[..4];
        let mut pin_data = Vec::new();
        pin_data.extend_from_slice(sel_pin);
        pin_data.extend_from_slice(&[0xFF; 32]); // offset = U256::MAX
        pin_data.extend_from_slice(&[0u8; 32]); // replicas
        let mut ctx = ExecutionContext::new(&block, &tx);
        let res = executor
            .execute_model_precompile(&pin_data, from, &mut ctx)
            .await;
        assert!(
            matches!(res, Err(ExecutionError::InvalidInput)),
            "pin() with overflowing ABI offset must revert as InvalidInput, got {:?}",
            res
        );

        // status(string): args = offset(32).
        let sel_status = &Keccak256::digest(b"status(string)")[..4];
        let mut status_data = Vec::new();
        status_data.extend_from_slice(sel_status);
        status_data.extend_from_slice(&[0xFF; 32]); // offset = U256::MAX
        let mut ctx2 = ExecutionContext::new(&block, &tx);
        let res2 = executor
            .execute_model_precompile(&status_data, from, &mut ctx2)
            .await;
        assert!(
            matches!(res2, Err(ExecutionError::InvalidInput)),
            "status() with overflowing ABI offset must revert as InvalidInput, got {:?}",
            res2
        );
    }

    /// EXEC-02 tripwire: a panic raised inside transaction dispatch must be
    /// isolated by `catch_unwind` and surface as a reverted receipt
    /// (`status == false`) — the executor process must SURVIVE. Without the
    /// barrier the panic unwinds out of `execute_transaction` and the test
    /// (and, in production, the validator) aborts (RED).
    #[tokio::test]
    async fn tripwire_exec02_dispatch_panic_isolated_as_revert() {
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());

        // Sender with funds for gas.
        let mut from_pk = [0u8; 32];
        from_pk[..20].copy_from_slice(&[0xAA; 20]);
        let from_pk = PublicKey::new(from_pk);
        let from_addr = Address([0xAA; 20]);
        state_db
            .accounts
            .set_balance(from_addr, U256::from(1_000_000_000_000_000u128));

        // Recipient 0xEE..EE triggers the test-only deliberate panic in
        // execute_call (embedded-EVM pubkey: first 20 bytes = addr, rest zero).
        let mut to_pk = [0u8; 32];
        to_pk[..20].copy_from_slice(&[0xEE; 20]);
        let to_pk = PublicKey::new(to_pk);

        let block = create_test_block();
        let tx = Transaction {
            hash: Hash::new([0x77; 32]),
            nonce: 0,
            from: from_pk,
            to: Some(to_pk),
            value: 0,
            gas_limit: 100000,
            gas_price: 1_000_000_000,
            data: vec![0xAB, 0xCD, 0xEF, 0x01], // non-empty → generic Call → panic hook
            signature: Signature::new([0; 64]),
            tx_type: None,
            ..Default::default()
        };

        let receipt = executor
            .execute_transaction(&block, &tx)
            .await
            .expect("panic in dispatch must be isolated as a revert, not propagated");
        assert!(
            !receipt.status,
            "a panicking transaction must revert (status=false), not commit"
        );
        assert_eq!(
            state_db.accounts.get_nonce(&from_addr),
            1,
            "nonce must advance on the isolated-panic revert (sender paid gas)"
        );
    }

    // ─────────────────────────────────────────────────────────────────────
    // PANIC-S1 WP-2a: executor decode + money-path conversions.
    // ─────────────────────────────────────────────────────────────────────

    fn register_model_data(policy: u8, fee: Option<u8>, cid: Option<&[u8]>) -> Vec<u8> {
        let meta = serde_json::to_vec(&ModelMetadata {
            name: "m".into(),
            ..Default::default()
        })
        .expect("metadata json");
        let mut d = vec![0xAB; 32];
        d.extend_from_slice(&(meta.len() as u32).to_be_bytes());
        d.extend_from_slice(&meta);
        d.push(policy);
        if let Some(f) = fee {
            let mut word = [0u8; 32];
            word[31] = f;
            d.extend_from_slice(&word);
        }
        if let Some(c) = cid {
            d.extend_from_slice(&(c.len() as u32).to_be_bytes());
            d.extend_from_slice(c);
        }
        d
    }

    #[test]
    fn panic_s1_register_model_decode_round_trips() {
        let data = register_model_data(3, Some(7), Some(b"bafyCID"));
        match Executor::parse_register_model(&data).expect("valid") {
            TransactionType::RegisterModel {
                model_hash,
                metadata,
                access_policy,
                artifact_cid,
            } => {
                assert_eq!(model_hash, Hash::new([0xAB; 32]));
                assert_eq!(metadata.name, "m");
                assert!(
                    matches!(access_policy, AccessPolicy::PayPerUse { fee } if fee == U256::from(7u8))
                );
                assert_eq!(artifact_cid.as_deref(), Some("bafyCID"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Every truncation of a valid payload decodes or rejects; none panics. A cut
    /// inside the declared CID is invalid, a cut before its length word means "no CID".
    #[test]
    fn panic_s1_register_model_decode_every_truncation() {
        let data = register_model_data(3, Some(7), Some(b"bafyCID"));
        let cid_len_at = data.len() - 7 - 4;
        for cut in 0..=data.len() {
            let prefix = &data[..cut];
            let parsed = Executor::parse_register_model(prefix);
            if cut < cid_len_at {
                // Only the full header + fee prefix (exactly `cid_len_at` bytes) parses.
                assert!(parsed.is_err(), "cut {cut}");
            } else if cut == cid_len_at || cut < cid_len_at + 4 {
                match parsed.expect("no-cid prefix parses") {
                    TransactionType::RegisterModel { artifact_cid, .. } => {
                        assert!(artifact_cid.is_none(), "cut {cut}")
                    }
                    other => panic!("unexpected {other:?}"),
                }
            } else if cut < data.len() {
                assert!(parsed.is_err(), "cut {cut} lands inside the CID");
            } else {
                assert!(parsed.is_ok());
            }
        }
    }

    #[test]
    fn panic_s1_optional_cid_and_ai_op_args() {
        let mut off = 0;
        assert_eq!(parse_optional_cid(&[0, 0, 0], &mut off).unwrap(), None);
        let mut off = 0;
        assert_eq!(parse_optional_cid(&[0, 0, 0, 0], &mut off).unwrap(), None);
        assert_eq!(off, 4);
        let mut off = 0;
        assert!(parse_optional_cid(&[0, 0, 0, 5, b'a'], &mut off).is_err());
        let mut off = 1;
        assert_eq!(
            parse_optional_cid(&[9, 0, 0, 0, 2, b'h', b'i'], &mut off).unwrap(),
            Some("hi".to_string())
        );

        assert!(ai_op_args(&[1, 2, 3]).is_err());
        assert_eq!(ai_op_args(&[1, 2, 3, 4]).unwrap(), &[] as &[u8]);
        assert_eq!(ai_op_args(&[1, 2, 3, 4, 5]).unwrap(), &[5]);

        let mut off = usize::MAX;
        assert!(
            take(&[1, 2], &mut off, 1).is_err(),
            "offset overflow rejects"
        );
    }

    #[test]
    fn panic_s1_gas_fee_and_selector_are_exact() {
        assert_eq!(
            gas_fee(u64::MAX, u64::MAX),
            U256::from(u64::MAX) * U256::from(u64::MAX)
        );
        assert_eq!(gas_fee(21_000, 3), U256::from(63_000u64));
        assert_eq!(
            selector4(b"transfer(address,uint256)"),
            [0xa9, 0x05, 0x9c, 0xbb]
        );
    }

    /// A sender at nonce u64::MAX cannot advance: the tx is rejected before dispatch
    /// and nothing (balance, nonce) changes. Pre-PANIC-S1 this panicked after dispatch.
    #[tokio::test]
    async fn panic_s1_nonce_at_max_is_rejected_not_panicked() {
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());
        let alice = PublicKey::new([1; 32]);
        let bob = PublicKey::new([2; 32]);
        let alice_addr = Address::from_public_key(&alice);
        let fund = U256::from(1_000_000_000_000_000u128);
        state_db.accounts.set_balance(alice_addr, fund);
        state_db.accounts.set_nonce(alice_addr, u64::MAX);

        let tx = create_test_tx(alice, Some(bob), 1000, u64::MAX);
        let err = executor
            .execute_transaction(&create_test_block(), &tx)
            .await
            .expect_err("nonce overflow must reject");
        assert!(
            matches!(err, ExecutionError::Overflow("sender nonce")),
            "{err}"
        );
        assert_eq!(state_db.accounts.get_balance(&alice_addr), fund);
        assert_eq!(state_db.accounts.get_nonce(&alice_addr), u64::MAX);
    }

    #[test]
    fn panic_s1_register_model_policy_2_is_restricted() {
        let data = register_model_data(2, None, None);
        match Executor::parse_register_model(&data).expect("valid") {
            TransactionType::RegisterModel { access_policy, .. } => {
                assert!(matches!(access_policy, AccessPolicy::Restricted(ref v) if v.is_empty()))
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// PANIC-S1 mutation: a sender holding EXACTLY gas + value can transact; one wei
    /// less is rejected before dispatch.
    #[tokio::test]
    async fn panic_s1_exact_balance_boundary() {
        let alice = PublicKey::new([1; 32]);
        let bob = PublicKey::new([2; 32]);
        let alice_addr = Address::from_public_key(&alice);
        let tx = create_test_tx(alice, Some(bob), 1000, 0);
        let need = gas_fee(tx.gas_limit, tx.gas_price) + U256::from(1000u64);

        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());
        state_db.accounts.set_balance(alice_addr, need);
        let receipt = executor
            .execute_transaction(&create_test_block(), &tx)
            .await
            .expect("exact balance suffices");
        assert!(receipt.status);

        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());
        state_db
            .accounts
            .set_balance(alice_addr, need - U256::one());
        let err = executor
            .execute_transaction(&create_test_block(), &tx)
            .await
            .expect_err("one wei short");
        assert!(
            matches!(err, ExecutionError::InsufficientBalance { .. }),
            "{err}"
        );
    }

    #[test]
    fn panic_s1_governance_and_model_precompiles_reject_short_selector() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db);
        let block = create_test_block();
        let tx = create_test_tx(PublicKey::new([1; 32]), None, 0, 0);
        let mut ctx = ExecutionContext::new(&block, &tx);
        for short in [&[][..], &[1, 2, 3][..]] {
            assert!(matches!(
                rt.block_on(executor.execute_governance_precompile(
                    short,
                    Address([1; 20]),
                    &mut ctx
                )),
                Err(ExecutionError::InvalidInput)
            ));
            assert!(matches!(
                rt.block_on(executor.execute_model_precompile(short, Address([1; 20]), &mut ctx)),
                Err(ExecutionError::InvalidInput)
            ));
        }
    }

    // ── PANIC-S1 G4: tests for live paths the mutation run found unpinned ──

    fn big_gas_ctx(block: &Block) -> ExecutionContext {
        let mut tx = create_test_tx(PublicKey::new([9; 32]), None, 0, 0);
        tx.gas_limit = 50_000_000;
        ExecutionContext::new(block, &tx)
    }

    fn test_model(owner: Address, policy: AccessPolicy) -> ModelState {
        ModelState {
            owner,
            model_hash: Hash::new([0x77; 32]),
            version: 1,
            metadata: ModelMetadata {
                name: "m".into(),
                ..Default::default()
            },
            access_policy: policy,
            usage_stats: crate::types::UsageStats::default(),
        }
    }

    #[test]
    fn panic_s1_genesis_model_is_registered_under_its_content_hash() {
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());
        executor.register_genesis_model_from_bytes(b"onnx-bytes", "genesis", 7);
        let id = ModelId(Hash::new(Keccak256::digest(b"onnx-bytes").into()));
        let model = state_db.get_model(&id).expect("registered");
        assert_eq!(model.metadata.name, "genesis");
        assert_eq!(model.metadata.size_bytes, 10);
        assert_eq!(model.metadata.created_at, 7);
    }

    #[tokio::test]
    async fn panic_s1_update_model_bumps_version_for_owner_only() {
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());
        let owner = Address([1; 20]);
        let id = ModelId(Hash::new([0x42; 32]));
        state_db
            .register_model(id, test_model(owner, AccessPolicy::Public))
            .unwrap();
        let block = create_test_block();
        let mut ctx = big_gas_ctx(&block);
        let md = ModelMetadata {
            name: "v2".into(),
            ..Default::default()
        };
        executor
            .execute_update_model(owner, id, md.clone(), None, &mut ctx)
            .await
            .unwrap();
        let m = state_db.get_model(&id).unwrap();
        assert_eq!(m.version, 2);
        assert_eq!(m.metadata.name, "v2");
        assert!(matches!(
            executor
                .execute_update_model(Address([2; 20]), id, md, None, &mut ctx)
                .await,
            Err(ExecutionError::AccessDenied)
        ));
    }

    #[tokio::test]
    async fn panic_s1_pay_per_use_inference_splits_fee_90_10() {
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());
        let owner = Address([1; 20]);
        let caller = Address([2; 20]);
        let treasury = Address([0x11; 20]);
        let id = ModelId(Hash::new([0x43; 32]));
        state_db
            .register_model(
                id,
                test_model(
                    owner,
                    AccessPolicy::PayPerUse {
                        fee: U256::from(1000u64),
                    },
                ),
            )
            .unwrap();
        state_db.accounts.set_balance(caller, U256::from(10_000u64));
        let block = create_test_block();
        let mut ctx = big_gas_ctx(&block);
        executor
            .execute_inference(caller, id, vec![1, 2], 10_000_000, &mut ctx)
            .await
            .unwrap();
        assert_eq!(state_db.accounts.get_balance(&caller), U256::from(9_000u64));
        assert_eq!(state_db.accounts.get_balance(&owner), U256::from(900u64));
        assert_eq!(state_db.accounts.get_balance(&treasury), U256::from(100u64));
        let m = state_db.get_model(&id).unwrap();
        assert_eq!(m.usage_stats.total_fees_earned, U256::from(1000u64));
        assert_eq!(m.usage_stats.total_inferences, 1);
    }

    #[tokio::test]
    async fn panic_s1_gradient_completion_splits_pool_between_participants() {
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());
        let job_id = JobId(Hash::new([0x44; 32]));
        state_db
            .create_training_job(crate::types::TrainingJob {
                id: job_id,
                owner: Address([9; 20]),
                model_id: ModelId(Hash::new([1; 32])),
                dataset_hash: Hash::new([2; 32]),
                participants: vec![],
                gradients_submitted: 0,
                gradients_required: 2,
                reward_pool: U256::from(100u64),
                status: JobStatus::Active,
                created_at: 0,
                completed_at: None,
            })
            .unwrap();
        let block = create_test_block();
        let mut ctx = big_gas_ctx(&block);
        let (a, b) = (Address([3; 20]), Address([4; 20]));
        executor
            .execute_submit_gradient(a, job_id, vec![], vec![], &mut ctx)
            .await
            .unwrap();
        assert_eq!(
            state_db.accounts.get_balance(&a),
            U256::zero(),
            "not complete yet"
        );
        executor
            .execute_submit_gradient(b, job_id, vec![], vec![], &mut ctx)
            .await
            .unwrap();
        let job = state_db.get_training_job(&job_id).unwrap();
        assert_eq!(job.status, JobStatus::Completed);
        assert_eq!(job.gradients_submitted, 2);
        assert_eq!(state_db.accounts.get_balance(&a), U256::from(50u64));
        assert_eq!(state_db.accounts.get_balance(&b), U256::from(50u64));
    }

    #[test]
    fn panic_s1_artifact_replicas_reads_governance_param() {
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());
        assert_eq!(executor.default_artifact_replicas(), 1, "unset");
        let gov = Executor::governance_precompile_address();
        let key = b"PARAM:artifact_replication".to_vec();
        state_db.set_storage(gov, key.clone(), vec![3]);
        assert_eq!(executor.default_artifact_replicas(), 3);
        state_db.set_storage(gov, key, vec![0]);
        assert_eq!(executor.default_artifact_replicas(), 1, "floored at 1");
    }

    #[tokio::test]
    async fn panic_s1_model_precompile_register_ex_pay_per_use() {
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());
        let block = create_test_block();
        let mut ctx = big_gas_ctx(&block);
        let mut data = selector4(b"registerModel(bytes32,string,uint8,uint256)").to_vec();
        data.extend_from_slice(&[0x45; 32]); // model hash
        let mut word = [0u8; 32];
        word[31] = 128; // string offset (relative to args)
        data.extend_from_slice(&word);
        let mut pol = [0u8; 32];
        pol[31] = 3; // PayPerUse
        data.extend_from_slice(&pol);
        let mut fee = [0u8; 32];
        fee[31] = 77;
        data.extend_from_slice(&fee);
        let mut len = [0u8; 32];
        len[31] = 3;
        data.extend_from_slice(&len);
        data.extend_from_slice(b"cid");
        executor
            .execute_model_precompile(&data, Address([1; 20]), &mut ctx)
            .await
            .unwrap();
        let m = state_db
            .get_model(&ModelId(Hash::new([0x45; 32])))
            .expect("registered");
        assert!(
            matches!(m.access_policy, AccessPolicy::PayPerUse { fee } if fee == U256::from(77u8))
        );
    }

    /// PANIC-S1 G4: value sent to a precompile moves through the journal.
    #[tokio::test]
    async fn panic_s1_value_to_precompile_moves_through_journal() {
        let state_db = Arc::new(StateDB::new());
        let executor = Executor::new(state_db.clone());
        let from = Address([5; 20]);
        state_db.accounts.set_balance(from, U256::from(100u64));
        let gov = Executor::governance_precompile_address();
        state_db.set_storage(gov, b"ADMIN".to_vec(), from.0.to_vec());
        let block = create_test_block();
        let mut ctx = big_gas_ctx(&block);
        let mut data = selector4(b"getParam(bytes32)").to_vec();
        data.extend_from_slice(&[0u8; 32]);
        executor
            .execute_call(from, gov, data, U256::from(30u64), &mut ctx)
            .await
            .unwrap();
        let j = ctx.journal.lock();
        assert_eq!(j.pending_balance(&from), Some(U256::from(70u64)));
        assert_eq!(j.pending_balance(&gov), Some(U256::from(30u64)));
    }
}
