// citrate/core/execution/src/executor/mergeset.rs
//
// r1007 S3-3b (ADR CV-4a, spec 06 §3): mergeset execution. The ONE function
// the producer (sealing C) and every applier (draining, reorging, rebuilding
// to C) run: execute the transactions of Mergeset(C), in consensus order, on
// post(SP(C)), with class-B skips, the ACCEPT gas budget and settlement per
// recipient block; then commit (state_root, accepted_root, receipt_root,
// gas_used).

// The parent module's PANIC-S1 lints apply here too.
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

use super::{DeferGuard, Executor, ReceiptIndexBatch};
use crate::acceptance::{
    accepted_root, receipt_root, AcceptedBlock, MergesetExecution, Occurrence, OccurrenceOutcome,
    SkipReason,
};
use crate::types::{Address, ExecutionError, ReceiptAcceptance, TransactionReceipt};
use citrate_consensus::acceptance::{
    EmissionAttribution, InclusionColor, RedFeeRecipient, ACCEPT_GAS_LIMIT, EMISSION_ATTRIBUTION,
    RED_FEE_RECIPIENT,
};
use citrate_consensus::types::{Block, BlockHeader, Hash, Transaction};
use primitive_types::U256;
use tracing::{debug, warn};

/// The per-chain-block emission R(h) (spec 06 §3.8 step 3): the validator
/// part, split among the accepted blue blocks, and the treasury part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Emission {
    pub validator: U256,
    pub treasury: Address,
    pub treasury_amount: U256,
}

/// The node's emission rule for the accepting block at `height`, from the
/// transactions it executed and their receipts (the reward bonuses count
/// executed transactions). Injected so this crate stays free of economics,
/// exactly as [`super::RewardFn`] is for the legacy single-block apply.
pub type EmissionFn<'a> = &'a (dyn Fn(u64, &[Transaction], &[TransactionReceipt]) -> Result<Emission, ExecutionError>
         + Send
         + Sync);

/// Integer split of `total` into `n` equal shares; the remainder goes to the
/// first share (spec 06 §3.8 step 3: SP's share).
fn split_equally(total: U256, n: usize) -> Vec<U256> {
    if n == 0 {
        return Vec::new();
    }
    let n_u = U256::from(n as u64);
    let each = total.checked_div(n_u).unwrap_or_default();
    let rem = total.checked_rem(n_u).unwrap_or_default();
    let mut out = vec![each; n];
    if let Some(first) = out.first_mut() {
        *first = first.saturating_add(rem);
    }
    out
}

/// D1 (owner decision 2026-12-10): each member proposer key's payee on the TOK1B genesis, the
/// owner of its ValidatorRegistryV2 operator token, resolved at the parent state, or why it
/// has none.
type Tok1bPayees =
    std::collections::BTreeMap<[u8; 32], Result<Address, crate::tok1b_settlement::PayeeRefusal>>;

/// One fee-and-reward recipient of an accepting block (spec 06 §3.8).
struct Recipient {
    proposer: [u8; 32],
    coinbase: [u8; 20],
    /// The block whose transactions' priority fees this recipient earns.
    fee_blocks: Vec<Hash>,
    /// Emission share (validator part), already split.
    emission: U256,
    /// §R' subsidy share, already split.
    subsidy: U256,
}

/// Why a TOK1B settlement recipient was not paid, as the node logs it. Log only: it is built
/// after the settlement has decided (the share stays in the pool either way) and never feeds
/// back into state, receipts or roots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PayeeNotice {
    /// The coinbase is not the proposer's operator owner.
    CoinbaseNotOwner { coinbase: [u8; 20], owner: Address },
    /// D1 found no payee for the proposer.
    NoPayee(crate::tok1b_settlement::PayeeRefusal),
    /// No payee was resolved for the proposer.
    Unresolved,
}

/// How many distinct (proposer, notice) pairs one process remembers. Past it a new pair is
/// still logged at WARN every time (never silenced), and the memory stays bounded however
/// many proposer keys appear.
const PAYEE_NOTICE_CAP: usize = 4096;

/// The (proposer, notice) pairs this process has already logged at WARN. While producers are
/// unbound (runbook J2) every block repeats the same notice for the same proposer; the first
/// is a WARN and the repeats are DEBUG, so a syncing member node does not write one WARN per
/// block. A changed notice for the same proposer (another refusal, another coinbase) is a new
/// pair and is a WARN again. Process-local log state only, never consensus.
struct PayeeNoticeLog {
    seen: parking_lot::Mutex<std::collections::HashSet<([u8; 32], PayeeNotice)>>,
}

impl PayeeNoticeLog {
    fn new() -> Self {
        Self {
            seen: parking_lot::Mutex::new(std::collections::HashSet::new()),
        }
    }

    /// True if this is the first time this process sees `(proposer, notice)` (log at WARN).
    fn first(&self, proposer: &[u8; 32], notice: PayeeNotice) -> bool {
        let mut seen = self.seen.lock();
        if seen.contains(&(*proposer, notice)) {
            return false;
        }
        if seen.len() < PAYEE_NOTICE_CAP {
            seen.insert((*proposer, notice));
        }
        true
    }
}

static PAYEE_NOTICES: once_cell::sync::Lazy<PayeeNoticeLog> =
    once_cell::sync::Lazy::new(PayeeNoticeLog::new);

/// Log why `proposer`'s TOK1B share at `height` was not paid: WARN the first time `log` sees
/// this (proposer, notice), DEBUG after that.
fn log_payee_notice(log: &PayeeNoticeLog, height: u64, proposer: &[u8; 32], notice: PayeeNotice) {
    let msg = match notice {
        PayeeNotice::CoinbaseNotOwner { coinbase, owner } => format!(
            "TOK1B settlement @ {height}: proposer {} names coinbase {}, not its operator owner \
             {}; its share stays in the emission pool",
            hex::encode(proposer),
            hex::encode(coinbase),
            hex::encode(owner.0)
        ),
        PayeeNotice::NoPayee(why) => format!(
            "TOK1B settlement @ {height}: proposer {} has no payee ({why}); its share stays in \
             the emission pool",
            hex::encode(proposer)
        ),
        PayeeNotice::Unresolved => format!(
            "TOK1B settlement @ {height}: no payee resolved for proposer {}; its share stays in \
             the emission pool",
            hex::encode(proposer)
        ),
    };
    if log.first(proposer, notice) {
        warn!("{msg} (repeats for this proposer are logged at DEBUG)");
    } else {
        debug!("{msg}");
    }
}

impl Executor {
    /// Execute `members` (Mergeset(C) in consensus order) for the accepting
    /// block whose header is `header`, on the current world state, and settle.
    /// Leaves the post(C) state in the executor; the CALLER owns rollback
    /// (snapshot/restore or a production round). Receipts carry
    /// `header.block_hash` (the zero hash while the producer is sealing).
    ///
    /// Determinism: every input is consensus data (headers and bodies of the
    /// mergeset, C's header fields other than its own roots, the shared reward
    /// policy and world state).
    ///
    /// `block_hashes` answers BLOCKHASH (spec 06 §3.7): height → hash of C's
    /// selected-chain ancestor, for the 256 heights below height(C).
    pub async fn execute_mergeset(
        &self,
        header: &BlockHeader,
        members: &[AcceptedBlock<'_>],
        emission: EmissionFn<'_>,
        block_hashes: std::collections::HashMap<u64, [u8; 32]>,
    ) -> Result<MergesetExecution, ExecutionError> {
        let _defer = DeferGuard::engage(&self.defer_persist);
        // The EVM context for every tx C accepts (spec 06 §3.7): NUMBER and
        // TIMESTAMP from C, COINBASE = C.coinbase, PREVRANDAO = C's VRF output,
        // BLOCKHASH(n) = C's selected-chain ancestor at n, GASLIMIT =
        // ACCEPT_GAS_LIMIT.
        let ctx_block = Block {
            header: header.clone(),
            ..citrate_consensus::types::BlockBuilder::new().build_unhashed()
        };
        self.set_block_context(crate::revm_adapter::BlockContext {
            coinbase: header.coinbase,
            prevrandao: *header.vrf_reveal.output.as_bytes(),
            block_hashes,
            // GASLIMIT (spec 06 §3.7): the budget C executes under.
            gas_limit: Some(ACCEPT_GAS_LIMIT),
        });
        let pba = self.pba_hardening();
        let base_fee = header.base_fee_per_gas;
        // D1: who the TOK1B settlement may pay, read from post(SP(C)) before any of the
        // mergeset's transactions runs, so none of them can change it.
        let payees = self.tok1b_payees(header, members)?;

        let mut occurrences: Vec<Occurrence> = Vec::new();
        let mut executed: Vec<Transaction> = Vec::new();
        let mut receipts: Vec<TransactionReceipt> = Vec::new();
        let mut cumulative: u64 = 0;
        let mut log_index: u64 = 0;
        for member in members {
            let block = member.block;
            for (i, tx) in block.transactions.iter().enumerate() {
                let skip = self.class_b_precheck(tx, pba, header.height, base_fee, cumulative);
                let outcome = match skip {
                    Some(reason) => OccurrenceOutcome::Skipped(reason),
                    None => match self.execute_transaction(&ctx_block, tx).await {
                        Ok(mut receipt) => {
                            cumulative = cumulative.saturating_add(receipt.gas_used);
                            receipt.acceptance = Some(ReceiptAcceptance {
                                including_block_hash: block.header.block_hash,
                                including_block_height: block.header.height,
                                inclusion_color: member.color,
                                transaction_index: executed.len() as u64,
                                cumulative_gas_used: cumulative,
                                first_log_index: log_index,
                            });
                            log_index = log_index.saturating_add(receipt.logs.len() as u64);
                            let status = receipt.status;
                            receipts.push(receipt);
                            executed.push(tx.clone());
                            OccurrenceOutcome::Executed { status }
                        }
                        Err(ExecutionError::InvalidNonce { .. }) => {
                            OccurrenceOutcome::Skipped(SkipReason::Nonce)
                        }
                        Err(ExecutionError::InsufficientBalance { .. }) => {
                            OccurrenceOutcome::Skipped(SkipReason::Balance)
                        }
                        // Pre-dispatch rejections (an undecodable type, a
                        // nonce at u64::MAX): deterministic and state-free,
                        // the journal was discarded.
                        Err(ExecutionError::InvalidInput | ExecutionError::Overflow(_)) => {
                            OccurrenceOutcome::Skipped(SkipReason::Invalid)
                        }
                        // Anything else is not a property of the transaction
                        // (a node-local fault): fail the acceptance rather
                        // than record a skip another node would not.
                        Err(e) => return Err(e),
                    },
                };
                occurrences.push(Occurrence {
                    tx_hash: tx.hash,
                    including_block: block.header.block_hash,
                    including_height: block.header.height,
                    color: member.color,
                    index_in_block: i as u64,
                    outcome,
                });
            }
        }

        // TOK1B launch requirement: record ValidatorRegistryV2's genesis hash in blocks
        // 1..=256 (a no-op off TOK1B and after the first success). It writes only the
        // registry's genesis-hash slots, never what the D1 payees were resolved from (and those
        // were resolved before any of this block's execution anyway).
        self.record_genesis_hash(header);

        self.settle_accepting_block(
            header,
            members,
            &executed,
            &receipts,
            emission,
            payees.as_ref(),
        )
        .await?;

        let accepted = accepted_root(&occurrences);
        let receipt_commitment = receipt_root(&receipts);
        let state_root = self.calculate_state_root();
        Ok(MergesetExecution {
            occurrences,
            executed,
            receipts,
            gas_used: cumulative,
            accepted_root: accepted,
            receipt_root: receipt_commitment,
            state_root,
        })
    }

    /// TOK1B launch requirement (lead decision 2026-12-08, REVIEWER-3 on chain#626/#548):
    /// at the end of every block at heights 1..=`GENESIS_HASH_RECORD_LAST_HEIGHT` (256), after
    /// its transactions and before settlement, call `recordGenesisHash()` on the
    /// ValidatorRegistryV2 this genesis lists (`tok1b_hardening::TOK1B_GENESIS_HASH_RECORDERS`),
    /// from [`GENESIS_RECORD_CALLER`], value 0, gas price 0, under
    /// [`crate::block_rewards::SYSTEM_CALL_GAS_LIMIT`], with the block's own NUMBER and
    /// TIMESTAMP and the BLOCKHASH context already set for the block (which answers height 0
    /// up to height 256). The registry records once (`genesisHash = blockhash(0)`,
    /// `genesisHashSetAt = block.timestamp`) and refuses every later call; a refusal reverts
    /// with no state change. Every node runs the same call on the same state, so the outcome
    /// is deterministic. Off TOK1B (no recorder) nothing happens. A panic in the call is
    /// contained (the call is dropped), as for the reward system call.
    ///
    /// Returns whether the call succeeded (it recorded the hash in this block).
    pub(crate) fn record_genesis_hash(&self, header: &BlockHeader) -> bool {
        let Some(registry) = self.genesis_hash_recorder else {
            return false;
        };
        let height = header.height;
        if height == 0
            || height > citrate_consensus::tok1b_hardening::GENESIS_HASH_RECORD_LAST_HEIGHT
        {
            return false;
        }
        // A listed address without code is a wrong table entry: never call it (a call would
        // touch accounts and report success with nothing recorded).
        let code = self.resident_account(&Address(registry)).code_hash;
        if code == Hash::default() || code == empty_code_hash() {
            warn!(
                "TOK1B: genesis-hash recorder 0x{} has no code; not called",
                hex::encode(registry)
            );
            return false;
        }
        let value_semantics = crate::executor::value_semantics_at(height);
        let block_ctx = self.get_block_context();
        let call = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::revm_adapter::execute_contract_call_with_context(
                self.state_db.clone(),
                Address(GENESIS_RECORD_CALLER),
                Address(registry),
                RECORD_GENESIS_HASH_SELECTOR.to_vec(),
                U256::zero(),
                crate::block_rewards::SYSTEM_CALL_GAS_LIMIT,
                U256::zero(),
                self.chain_id,
                height,
                header.timestamp,
                block_ctx,
                None,
                None,
                self.state_store.clone(),
                value_semantics,
            )
        }));
        match call {
            Ok(Ok(_)) => {
                tracing::info!("TOK1B: recorded the genesis hash at height {height}");
                true
            }
            Ok(Err(_)) => false,
            Err(_) => {
                warn!("TOK1B: recordGenesisHash system call panicked at height {height}; dropped");
                false
            }
        }
    }

    /// The class-B (and leftover stateless) checks made before a tx runs
    /// (spec 06 §3.4). Nonce and balance (B1, B2) are decided by
    /// `execute_transaction` itself, against the same journal-first state.
    fn class_b_precheck(
        &self,
        tx: &Transaction,
        pba: citrate_consensus::hardening::PbaHardening,
        height: u64,
        base_fee: u64,
        cumulative: u64,
    ) -> Option<SkipReason> {
        // Signature, canonical id and chain id: admission checked the body of
        // every stored block; a block that reached the DAG another way must
        // not have its txs run as someone else.
        if pba.active_at(height)
            && citrate_consensus::tx_auth::verify_for_block(tx, self.chain_id).is_err()
        {
            return Some(SkipReason::Invalid);
        }
        // The base-fee rule; waived on a TOK1B genesis, where every
        // transaction is fee-exempt (tok1b_eoa E-4).
        if !citrate_consensus::acceptance::pays_base_fee(
            tx,
            base_fee,
            citrate_consensus::tok1b_eoa::process_policy(),
        ) {
            return Some(SkipReason::Invalid);
        }
        // B3: the remaining ACCEPT budget.
        if tx.gas_limit > ACCEPT_GAS_LIMIT.saturating_sub(cumulative) {
            return Some(SkipReason::Gas);
        }
        // B4: EIP-3607, the sender must not have code.
        let sender = crate::address_utils::normalize_address(&tx.from);
        let code = self.resident_account(&sender).code_hash;
        if code != Hash::default() && code != empty_code_hash() {
            return Some(SkipReason::Code);
        }
        None
    }

    /// Spec 06 §3.8: settlement of the accepting block C, after its last
    /// executed transaction.
    ///
    /// 1. Base fees burn (they were never credited to anyone).
    /// 2. Emission R(height(C)) is attributed per [`EMISSION_ATTRIBUTION`]
    ///    among the blue blocks of Mergeset(C) that have a proposer (genesis
    ///    has none: its share is not minted); the treasury part is credited.
    /// 3. With the §R' policy active: each blue recipient X vests the
    ///    priority fees of the executed txs X included plus its subsidy
    ///    share; red blocks' priority fees go per [`RED_FEE_RECIPIENT`].
    ///    A recipient whose coinbase is not the registered staker of its
    ///    proposer in the governing snapshot earns nothing (its emission
    ///    share and vest burn): one merged block cannot disqualify C, and no
    ///    proposer can redirect a reward.
    async fn settle_accepting_block(
        &self,
        header: &BlockHeader,
        members: &[AcceptedBlock<'_>],
        executed: &[Transaction],
        receipts: &[TransactionReceipt],
        emission: EmissionFn<'_>,
        payees: Option<&Tok1bPayees>,
    ) -> Result<(), ExecutionError> {
        use crate::block_rewards as br;
        let height = header.height;
        self.state_db.set_root_height(height);

        // TOK1B genesis (an emission rule is installed): the pool-debit settlement. Every
        // other genesis (r1005..r1007) continues below, unchanged.
        if let Some(rule) = crate::tok1b_settlement::tok1b_emission_rule() {
            let policy = self.governing_reward_policy(height)?;
            return self
                .settle_tok1b(
                    header,
                    members,
                    executed,
                    receipts,
                    rule.as_ref(),
                    policy,
                    payees,
                )
                .await;
        }
        // Crosswalk X17: a TOK1B genesis holds the whole cap in block 0, so the legacy
        // settlement below (which mints) must never run on it. The node refuses to start
        // there without an emission profile; this keeps the executor fail-closed as well.
        if citrate_consensus::tok1b_hardening::active() {
            return Err(ExecutionError::RewardSettlement(format!(
                "TOK1B genesis without an emission rule at height {height}: refusing the \
                 legacy minting settlement (X17)"
            )));
        }

        let em = emission(height, executed, receipts)?;

        // The §R' policy governing height(C) (the same gating as
        // `settle_block_rewards`).
        let policy = self.governing_reward_policy(height)?;
        if policy.is_some() && header.base_fee_per_gas != br::CANONICAL_BASE_FEE_PER_GAS {
            return Err(ExecutionError::RewardSettlement(format!(
                "base_fee_per_gas {} != canonical {}",
                header.base_fee_per_gas,
                br::CANONICAL_BASE_FEE_PER_GAS
            )));
        }

        // Blue recipients, in mergeset order (SP first).
        let blues: Vec<&Block> = members
            .iter()
            .filter(|m| m.color.is_blue() && m.block.header.height > 0)
            .map(|m| m.block)
            .collect();
        let emission_shares = match EMISSION_ATTRIBUTION {
            EmissionAttribution::SplitAmongBlues => split_equally(em.validator, blues.len()),
            EmissionAttribution::FullPerBlue => vec![em.validator; blues.len()],
        };
        let subsidy_total = policy.as_ref().map(|p| p.block_subsidy).unwrap_or_default();
        let subsidy_shares = match EMISSION_ATTRIBUTION {
            EmissionAttribution::SplitAmongBlues => split_equally(subsidy_total, blues.len()),
            EmissionAttribution::FullPerBlue => vec![subsidy_total; blues.len()],
        };
        let mut recipients: Vec<Recipient> = blues
            .iter()
            .zip(emission_shares.iter().zip(subsidy_shares.iter()))
            .map(|(b, (e, s))| Recipient {
                proposer: *b.header.proposer_pubkey.as_bytes(),
                coinbase: b.header.coinbase,
                fee_blocks: vec![b.header.block_hash],
                emission: *e,
                subsidy: *s,
            })
            .collect();
        let reds: Vec<&Block> = members
            .iter()
            .filter(|m| m.color == InclusionColor::Red)
            .map(|m| m.block)
            .collect();
        if !reds.is_empty() {
            match RED_FEE_RECIPIENT {
                RedFeeRecipient::AcceptingBlock => recipients.push(Recipient {
                    proposer: *header.proposer_pubkey.as_bytes(),
                    coinbase: header.coinbase,
                    fee_blocks: reds.iter().map(|b| b.header.block_hash).collect(),
                    emission: U256::zero(),
                    subsidy: U256::zero(),
                }),
                RedFeeRecipient::IncludingBlock => {
                    for b in &reds {
                        recipients.push(Recipient {
                            proposer: *b.header.proposer_pubkey.as_bytes(),
                            coinbase: b.header.coinbase,
                            fee_blocks: vec![b.header.block_hash],
                            emission: U256::zero(),
                            subsidy: U256::zero(),
                        });
                    }
                }
            }
        }

        // Treasury part of R(h).
        if em.treasury_amount > U256::zero() {
            let bal = self.resident_account(&em.treasury).balance;
            let credited = bal.checked_add(em.treasury_amount).ok_or_else(|| {
                ExecutionError::RewardSettlement("treasury reward overflows balance".into())
            })?;
            self.set_balance(&em.treasury, credited);
        }

        for r in &recipients {
            let eligible = match &policy {
                None => true,
                Some(p) => p.staker_of.get(&r.proposer) == Some(&r.coinbase),
            };
            if !eligible {
                warn!(
                    "mergeset settlement @ {height}: proposer {} with coinbase {} is not its \
                     registered staker; its share burns",
                    hex::encode(r.proposer),
                    hex::encode(r.coinbase)
                );
                continue;
            }
            // TOK1B E-6: a coinbase without code earns nothing (the share burns).
            if r.emission > U256::zero() && !self.tok1b_may_hold(&Address(r.coinbase), None) {
                warn!(
                    "mergeset settlement @ {height}: coinbase {} holds no code on TOK1B; \
                     its emission share burns (E-6)",
                    hex::encode(r.coinbase)
                );
            } else if r.emission > U256::zero() {
                let addr = Address(r.coinbase);
                let bal = self.resident_account(&addr).balance;
                let credited = bal.checked_add(r.emission).ok_or_else(|| {
                    ExecutionError::RewardSettlement("emission share overflows balance".into())
                })?;
                self.set_balance(&addr, credited);
            }
            let Some(p) = &policy else { continue };
            let mut fee_txs: Vec<Transaction> = Vec::new();
            let mut fee_receipts: Vec<TransactionReceipt> = Vec::new();
            for (tx, rc) in executed.iter().zip(receipts.iter()) {
                let including = rc.acceptance.as_ref().map(|a| a.including_block_hash);
                if including.is_some_and(|h| r.fee_blocks.contains(&h)) {
                    fee_txs.push(tx.clone());
                    fee_receipts.push(rc.clone());
                }
            }
            let pool = br::compute_priority_pool(&fee_txs, &fee_receipts, header.base_fee_per_gas)?;
            let share = br::total_vested(pool, p.priority_fee_share_bps, r.subsidy);
            if share.is_zero() {
                continue;
            }
            self.credit_validator_reward(p.reward_minter, p.registry, &r.proposer, share, height)
                .await?;
        }
        Ok(())
    }

    /// The §R' policy governing `height` (the same gating as `settle_block_rewards`):
    /// `None` below its activation; an error at or above the activation when the policy
    /// was never materialized.
    fn governing_reward_policy(
        &self,
        height: u64,
    ) -> Result<Option<crate::block_rewards::EpochRewardPolicy>, ExecutionError> {
        match self.reward_policy.read().clone() {
            Some(p) if height >= p.activation_height => Ok(Some(p)),
            Some(_) => Ok(None),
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
                Ok(None)
            }
        }
    }

    /// D1 (owner decision 2026-12-10): with a TOK1B emission rule installed, resolve the payee
    /// of every distinct proposer key of `members` and of C itself in the rule's
    /// ValidatorRegistryV2 (`tok1b_settlement::resolve_operator_owner`, the operator token live
    /// at C's timestamp) and require the owner to have code, all on the CURRENT state, which
    /// the caller guarantees is post(SP(C)): no transaction of the mergeset has run.
    /// `None` without a rule (every other genesis). A read fault of the store is an error
    /// (node-local), never a refusal.
    fn tok1b_payees(
        &self,
        header: &BlockHeader,
        members: &[AcceptedBlock<'_>],
    ) -> Result<Option<Tok1bPayees>, ExecutionError> {
        let Some(rule) = crate::tok1b_settlement::tok1b_emission_rule() else {
            return Ok(None);
        };
        let registry = rule.validator_registry();
        let mut out = Tok1bPayees::new();
        let keys = members
            .iter()
            .map(|m| *m.block.header.proposer_pubkey.as_bytes())
            .chain(std::iter::once(*header.proposer_pubkey.as_bytes()));
        for key in keys {
            if out.contains_key(&key) {
                continue;
            }
            let payee = crate::tok1b_settlement::resolve_operator_owner(
                &registry,
                &key,
                header.timestamp,
                |a, k| self.tok1b_read_word(a, k),
            )?
            // R6.9 at the parent state (lead decision 2026-12-10): an owner that gets code only
            // inside this block is not paid in it.
            .and_then(|owner| {
                if account_has_code(&self.resident_account(&owner).code_hash) {
                    Ok(owner)
                } else {
                    Err(crate::tok1b_settlement::PayeeRefusal::OwnerWithoutCode)
                }
            });
            out.insert(key, payee);
        }
        Ok(Some(out))
    }

    /// One storage word of `acct` for the D1 payee resolver: the working set, else the store
    /// (cached into the working set without marking it dirty). A slot never written is the zero
    /// word; a shorter stored value is right-aligned (EVM SLOAD); a longer one is `Ok(None)`.
    fn tok1b_read_word(
        &self,
        acct: &Address,
        key: &[u8; 32],
    ) -> Result<Option<[u8; 32]>, ExecutionError> {
        let raw = match self.state_db.get_storage(acct, key) {
            Some(v) => Some(v),
            None => match &self.state_store {
                Some(store) => {
                    let v = store.get_storage(acct, key).map_err(|e| {
                        ExecutionError::RewardSettlement(format!(
                            "TOK1B payee: registry word unreadable: {e}"
                        ))
                    })?;
                    if let Some(v) = &v {
                        self.state_db.cache_storage(*acct, key.to_vec(), v.clone());
                    }
                    v
                }
                None => None,
            },
        };
        let Some(b) = raw else {
            return Ok(Some([0u8; 32]));
        };
        let Some(pad) = 32usize.checked_sub(b.len()) else {
            return Ok(None);
        };
        let mut w = [0u8; 32];
        if let Some(dst) = w.get_mut(pad..) {
            dst.copy_from_slice(&b);
        }
        Ok(Some(w))
    }

    /// Read one TOK1B emission slot of the pool holder: the working set, else the store
    /// (cached into the working set without marking it dirty). `Ok(None)` = never written.
    fn tok1b_read_slot(&self, pool: &Address, n: u64) -> Result<Option<u128>, ExecutionError> {
        self.tok1b_read_key(pool, &crate::tok1b_settlement::slot_key(n))
            .map_err(|e| ExecutionError::RewardSettlement(format!("TOK1B emission slot {n}: {e}")))
    }

    /// Read a TOK1B emission word of the pool holder under an arbitrary `key` (working set,
    /// else the store, cached). `Ok(None)` = never written.
    fn tok1b_read_key(&self, pool: &Address, key: &[u8]) -> Result<Option<u128>, ExecutionError> {
        use crate::tok1b_settlement as ts;
        let raw = match self.state_db.get_storage(pool, key) {
            Some(v) => Some(v),
            None => match &self.state_store {
                Some(store) => {
                    let v = store.get_storage(pool, key).map_err(|e| {
                        ExecutionError::RewardSettlement(format!(
                            "TOK1B emission word unreadable: {e}"
                        ))
                    })?;
                    if let Some(v) = &v {
                        self.state_db.cache_storage(*pool, key.to_vec(), v.clone());
                    }
                    v
                }
                None => None,
            },
        };
        match raw {
            None => Ok(None),
            Some(b) => ts::unword(&b).map(Some).ok_or_else(|| {
                ExecutionError::RewardSettlement("TOK1B emission word malformed".into())
            }),
        }
    }

    fn tok1b_write_slot(&self, pool: &Address, n: u64, v: u128) {
        use crate::tok1b_settlement as ts;
        self.state_db
            .set_storage(*pool, ts::slot_key(n), ts::word(v));
    }

    /// TOK1B settlement of the accepting block C (see `crate::tok1b_settlement`): the
    /// emission is released from the pool holder by the installed rule, the consensus share
    /// is paid to the eligible blue recipients under the payout rule, the participation
    /// share and every unpaid share stay in the pool, and the E1-2 supply checks reject the
    /// block on any violation. Priority fees vest as in the legacy §R' path (they were paid
    /// by the block's senders); `block_subsidy` is not paid (there is one emission).
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    async fn settle_tok1b(
        &self,
        header: &BlockHeader,
        members: &[AcceptedBlock<'_>],
        executed: &[Transaction],
        receipts: &[TransactionReceipt],
        rule: &dyn crate::tok1b_settlement::Tok1bEmissionRule,
        policy: Option<crate::block_rewards::EpochRewardPolicy>,
        payees: Option<&Tok1bPayees>,
    ) -> Result<(), ExecutionError> {
        use crate::block_rewards as br;
        use crate::tok1b_settlement::{self as ts, slot, PayoutRoute};
        let height = header.height;
        let fail = |m: String| {
            ExecutionError::RewardSettlement(format!("TOK1B settlement @ {height}: {m}"))
        };
        let to_u128 = |v: U256, what: &str| -> Result<u128, ExecutionError> {
            if v > U256::from(u128::MAX) {
                return Err(fail(format!("{what} exceeds u128")));
            }
            Ok(v.as_u128())
        };
        if policy.is_some() && header.base_fee_per_gas != br::CANONICAL_BASE_FEE_PER_GAS {
            return Err(fail(format!(
                "base_fee_per_gas {} != canonical {}",
                header.base_fee_per_gas,
                br::CANONICAL_BASE_FEE_PER_GAS
            )));
        }

        // The pool holder is a protocol account without code: nothing but this settlement
        // moves value out of it.
        let pool = rule.pool_holder();
        let pool_acct = self.resident_account(&pool);
        if account_has_code(&pool_acct.code_hash) {
            return Err(fail("the emission pool holder has code".into()));
        }
        let pool_before = to_u128(pool_acct.balance, "pool balance")?;

        // Emission state.
        let w = rule.window();
        if w.checked_rem(2) != Some(1) {
            return Err(fail(format!("clock window {w} (need odd, >= 1)")));
        }
        let w_u64 = u64::try_from(w).map_err(|_| fail("clock window".into()))?;
        let beta = rule.beta_start();
        let prev_clock = match self.tok1b_read_slot(&pool, slot::CLOCK)? {
            Some(c) => u64::try_from(c).map_err(|_| fail("clock exceeds u64".into()))?,
            None => beta,
        };
        let participation = self
            .tok1b_read_slot(&pool, slot::PARTICIPATION_RESERVED)?
            .unwrap_or(0);
        let forfeited = self.tok1b_read_slot(&pool, slot::FORFEITED)?.unwrap_or(0);
        let retained = participation
            .checked_add(forfeited)
            .ok_or_else(|| fail("retained totals overflow".into()))?;
        let paid_out = self.tok1b_read_slot(&pool, slot::PAID_OUT)?.unwrap_or(0);
        let tracked = self
            .tok1b_read_slot(&pool, slot::TRACKED_SUPPLY)?
            .unwrap_or(rule.supply_cap());
        let head = self.tok1b_read_slot(&pool, slot::RING_HEAD)?.unwrap_or(0);
        let head = u64::try_from(head)
            .ok()
            .filter(|h| *h < w_u64)
            .ok_or_else(|| fail("ring head out of range".into()))?;
        let mut ring: Vec<u64> = Vec::with_capacity(w);
        for i in 0..w_u64 {
            let n = slot::RING_BASE.saturating_add(i);
            let v = match self.tok1b_read_slot(&pool, n)? {
                Some(v) => u64::try_from(v).map_err(|_| fail("ring entry exceeds u64".into()))?,
                None => beta,
            };
            ring.push(v);
        }
        // This block's timestamp replaces the oldest entry; the window is oldest first.
        let head_i = usize::try_from(head).map_err(|_| fail("ring head".into()))?;
        if let Some(e) = ring.get_mut(head_i) {
            *e = header.timestamp;
        }
        let next_head = head.saturating_add(1).checked_rem(w_u64).unwrap_or(0);
        let next_i = usize::try_from(next_head).map_err(|_| fail("ring head".into()))?;
        let mut window: Vec<u64> = ring.get(next_i..).unwrap_or_default().to_vec();
        window.extend_from_slice(ring.get(..next_i).unwrap_or_default());

        // The release.
        if retained > pool_before {
            return Err(fail("retained total exceeds the pool balance".into()));
        }
        // Limited by the pool minus what is retained (the participation reserve and the
        // forfeited shares are never released twice), and by what is left of the EMISSION_POOL
        // allocation after everything released so far, so a value sent into the pool can never
        // raise the release past the allocation (cumulative released <= allocation; paid out
        // <= released).
        let released_total = paid_out
            .checked_add(retained)
            .ok_or_else(|| fail("released total overflows".into()))?;
        let available = pool_before
            .saturating_sub(retained)
            .min(rule.pool_allocation().saturating_sub(released_total));
        let rel = rule
            .step(prev_clock, &window, available)
            .map_err(|e| fail(format!("emission rule: {e}")))?;
        if rel.new_clock < prev_clock
            || rel.consensus > rel.released
            || rel.beta > rel.released
            || rel.released > available
        {
            return Err(fail(format!(
                "emission rule returned an invalid release {rel:?} (clock {prev_clock}, \
                 available {available})"
            )));
        }

        // Recipients: the blue blocks with a proposer share the consensus part.
        let blues: Vec<&Block> = members
            .iter()
            .filter(|m| m.color.is_blue() && m.block.header.height > 0)
            .map(|m| m.block)
            .collect();
        // The TOK1B release is one amount per accepting block, split among its blue blocks;
        // it does not follow the legacy `EMISSION_ATTRIBUTION` constant and is never
        // multiplied.
        let shares = split_equally(U256::from(rel.consensus), blues.len());
        let mut recipients: Vec<Recipient> = blues
            .iter()
            .zip(shares.iter())
            .map(|(b, e)| Recipient {
                proposer: *b.header.proposer_pubkey.as_bytes(),
                coinbase: b.header.coinbase,
                fee_blocks: vec![b.header.block_hash],
                emission: *e,
                subsidy: U256::zero(),
            })
            .collect();
        let reds: Vec<&Block> = members
            .iter()
            .filter(|m| m.color == InclusionColor::Red)
            .map(|m| m.block)
            .collect();
        if !reds.is_empty() {
            match RED_FEE_RECIPIENT {
                RedFeeRecipient::AcceptingBlock => recipients.push(Recipient {
                    proposer: *header.proposer_pubkey.as_bytes(),
                    coinbase: header.coinbase,
                    fee_blocks: reds.iter().map(|b| b.header.block_hash).collect(),
                    emission: U256::zero(),
                    subsidy: U256::zero(),
                }),
                RedFeeRecipient::IncludingBlock => {
                    for b in &reds {
                        recipients.push(Recipient {
                            proposer: *b.header.proposer_pubkey.as_bytes(),
                            coinbase: b.header.coinbase,
                            fee_blocks: vec![b.header.block_hash],
                            emission: U256::zero(),
                            subsidy: U256::zero(),
                        });
                    }
                }
            }
        }

        let value_semantics = crate::executor::value_semantics_at(height);
        let mut paid: u128 = 0;
        let mut inflow: u128 = 0;
        let mut minted: u128 = 0;
        for r in &recipients {
            // D1 (owner decision 2026-12-10): the payee, and the identity the beta cap counts,
            // is the owner of the proposer key's ValidatorRegistryV2 operator token, resolved at
            // the parent state; the coinbase must name that account (no proposer can redirect
            // its share). Anything else is not paid and the share stays in the pool (forfeited).
            // The legacy V1 staker map is not consulted on the TOK1B genesis.
            let owner = match payees.and_then(|m| m.get(&r.proposer)) {
                Some(Ok(o)) if o.0 == r.coinbase => *o,
                Some(Ok(o)) => {
                    log_payee_notice(
                        &PAYEE_NOTICES,
                        height,
                        &r.proposer,
                        PayeeNotice::CoinbaseNotOwner {
                            coinbase: r.coinbase,
                            owner: *o,
                        },
                    );
                    continue;
                }
                Some(Err(why)) => {
                    log_payee_notice(
                        &PAYEE_NOTICES,
                        height,
                        &r.proposer,
                        PayeeNotice::NoPayee(*why),
                    );
                    continue;
                }
                None => {
                    log_payee_notice(&PAYEE_NOTICES, height, &r.proposer, PayeeNotice::Unresolved);
                    continue;
                }
            };
            let share = to_u128(r.emission, "share")?;
            if share > 0 {
                let to = owner;
                // Paid only to an account with code, through its code (the payout rule).
                // Retained (forfeited, never debited): a reserved address; the pool holder
                // itself (paying it would only move the share inside the pool); and an
                // account WITHOUT code, which may not hold SALT on the TOK1B genesis (owner
                // R6.9: its reward is never minted and the pool keeps it). The payee's code was
                // already required at the parent state (`tok1b_payees`); this post-state check
                // only keeps the route fail-closed on its own (code is never removed from an
                // existing account, so the two cannot disagree for a payee).
                let route = if ts::is_reserved_address(&to)
                    || to == pool
                    || !account_has_code(&self.resident_account(&to).code_hash)
                {
                    PayoutRoute::Retain
                } else {
                    PayoutRoute::EvmCall
                };
                match route {
                    PayoutRoute::Retain => {}
                    PayoutRoute::EvmCall => {
                        // INV-E9 (owner round 8): the beta part of this share, pro rata to
                        // the block's beta in its release, counts toward the payee's
                        // per-identity cap; what is above the cap is not paid and stays in
                        // the pool (forfeited, never redistributed).
                        let beta_share = if rel.released == 0 {
                            0
                        } else {
                            to_u128(
                                U256::from(share)
                                    .saturating_mul(U256::from(rel.beta))
                                    .checked_div(U256::from(rel.released))
                                    .unwrap_or_default(),
                                "beta share",
                            )?
                        };
                        let key = ts::beta_received_key(&to);
                        let got_beta = self.tok1b_read_key(&pool, &key)?.unwrap_or(0);
                        let beta_pay =
                            beta_share.min(rule.beta_identity_cap().saturating_sub(got_beta));
                        let pay = share
                            .checked_sub(beta_share)
                            .and_then(|v| v.checked_add(beta_pay))
                            .ok_or_else(|| fail("capped share arithmetic".into()))?;
                        if pay > 0 {
                            if let Some(received) = self.tok1b_pay_code_account(
                                &pool,
                                &to,
                                pay,
                                header,
                                value_semantics,
                            )? {
                                paid = paid.saturating_add(pay);
                                inflow = inflow.saturating_add(received);
                                if beta_pay > 0 {
                                    let total = got_beta
                                        .checked_add(beta_pay)
                                        .ok_or_else(|| fail("beta total overflows".into()))?;
                                    self.state_db.set_storage(pool, key, ts::word(total));
                                }
                            }
                        }
                    }
                }
            }
            // Priority fees of the blocks this recipient includes vest as in §R' (no
            // subsidy: the TOK1B emission is the only emission).
            let Some(p) = &policy else { continue };
            let mut fee_txs: Vec<Transaction> = Vec::new();
            let mut fee_receipts: Vec<TransactionReceipt> = Vec::new();
            for (tx, rc) in executed.iter().zip(receipts.iter()) {
                let including = rc.acceptance.as_ref().map(|a| a.including_block_hash);
                if including.is_some_and(|h| r.fee_blocks.contains(&h)) {
                    fee_txs.push(tx.clone());
                    fee_receipts.push(rc.clone());
                }
            }
            let fee_pool =
                br::compute_priority_pool(&fee_txs, &fee_receipts, header.base_fee_per_gas)?;
            let vest = br::total_vested(fee_pool, p.priority_fee_share_bps, U256::zero());
            if vest.is_zero() {
                continue;
            }
            // The vest is an EVM call: whatever its code sends into the pool is inflow, and
            // nothing it runs may take value out of the pool.
            let pool_pre = self.resident_account(&pool).balance;
            let credited = self
                .credit_validator_reward(p.reward_minter, p.registry, &r.proposer, vest, height)
                .await?;
            let pool_post = self.resident_account(&pool).balance;
            let back = pool_post
                .checked_sub(pool_pre)
                .ok_or_else(|| fail("a vesting call debited the emission pool".into()))?;
            inflow = inflow.saturating_add(to_u128(back, "pool inflow")?);
            if credited {
                minted = minted.saturating_add(to_u128(vest, "vest")?);
            }
        }

        // E1-2: conservation and the supply cap.
        let pool_after = to_u128(self.resident_account(&pool).balance, "pool balance")?;
        let expected = pool_before
            .checked_add(inflow)
            .and_then(|v| v.checked_sub(paid))
            .ok_or_else(|| fail("pool accounting underflow".into()))?;
        if pool_after != expected {
            return Err(fail(format!(
                "pool debit mismatch: before {pool_before}, paid {paid}, inflow {inflow}, \
                 after {pool_after}"
            )));
        }
        let paid_out_after = paid_out
            .checked_add(paid)
            .ok_or_else(|| fail("paid-out total overflows".into()))?;
        if paid_out_after > rule.pool_allocation() {
            return Err(fail(format!(
                "cumulative pool outflow {paid_out_after} exceeds the EMISSION_POOL \
                 allocation {}",
                rule.pool_allocation()
            )));
        }
        // Priority fees left their senders and were credited to no one; the vest mints at
        // most that. Base fees burn as well (not counted: the bound stays an upper bound).
        let burned = match &policy {
            Some(_) => to_u128(
                br::compute_priority_pool(executed, receipts, header.base_fee_per_gas)?,
                "priority pool",
            )?,
            None => 0,
        };
        let tracked_after = tracked
            .checked_add(minted)
            .map(|v| v.saturating_sub(burned))
            .ok_or_else(|| fail("tracked supply overflows".into()))?;
        if tracked_after > rule.supply_cap() {
            return Err(fail(format!(
                "total supply bound {tracked_after} would exceed the cap {}",
                rule.supply_cap()
            )));
        }
        // The participation share (Q16) is reserved; the consensus shares not paid
        // (ineligible coinbase, refused, reserved address) are forfeited. Both stay in the pool.
        let participation_share = rel
            .released
            .checked_sub(rel.consensus)
            .ok_or_else(|| fail("consensus above the release".into()))?;
        let forfeit = rel
            .consensus
            .checked_sub(paid)
            .ok_or_else(|| fail("paid more than the consensus share".into()))?;
        let participation_after = participation
            .checked_add(participation_share)
            .ok_or_else(|| fail("participation reserve overflows".into()))?;
        let forfeited_after = forfeited
            .checked_add(forfeit)
            .ok_or_else(|| fail("forfeited total overflows".into()))?;

        self.tok1b_write_slot(&pool, slot::CLOCK, u128::from(rel.new_clock));
        self.tok1b_write_slot(&pool, slot::PARTICIPATION_RESERVED, participation_after);
        self.tok1b_write_slot(&pool, slot::FORFEITED, forfeited_after);
        self.tok1b_write_slot(&pool, slot::PAID_OUT, paid_out_after);
        self.tok1b_write_slot(&pool, slot::TRACKED_SUPPLY, tracked_after);
        self.tok1b_write_slot(&pool, slot::RING_HEAD, u128::from(next_head));
        self.tok1b_write_slot(
            &pool,
            slot::RING_BASE.saturating_add(head),
            u128::from(header.timestamp),
        );
        Ok(())
    }

    /// Pay `share` to the code account `to` by an EVM call from the pool holder (value,
    /// empty calldata, gasless system call), so the contract's `receive()` / `fallback()`
    /// accounting runs. Returns `Some(inflow)` when the call succeeded (inflow: what the
    /// call sent back into the pool, e.g. a contract forwarding value to it), `None` when it
    /// reverted or panicked (nothing moved; the share stays in the pool). Below the REVM
    /// value-semantics activation the call's balance changes would be dropped, so the share
    /// is not paid there either.
    fn tok1b_pay_code_account(
        &self,
        pool: &Address,
        to: &Address,
        share: u128,
        header: &BlockHeader,
        value_semantics: crate::revm_adapter::ValueSemantics,
    ) -> Result<Option<u128>, ExecutionError> {
        let height = header.height;
        if value_semantics != crate::revm_adapter::ValueSemantics::RevmAuthoritative {
            warn!(
                "TOK1B settlement @ {height}: REVM value semantics inactive; the share for \
                 code account {} stays in the emission pool",
                hex::encode(to.0)
            );
            return Ok(None);
        }
        let before = self.resident_account(pool).balance;
        let block_ctx = self.get_block_context();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::revm_adapter::execute_contract_call_with_context(
                self.state_db.clone(),
                *pool,
                *to,
                Vec::new(),
                U256::from(share),
                crate::block_rewards::SYSTEM_CALL_GAS_LIMIT,
                U256::zero(),
                self.chain_id,
                height,
                header.timestamp,
                block_ctx,
                None,
                None,
                self.state_store.clone(),
                value_semantics,
            )
        }));
        match result {
            Ok(Ok(_)) => {
                let after = self.resident_account(pool).balance;
                // after = before - share + inflow; a larger debit is impossible for a
                // codeless account and rejects the block.
                let back = after
                    .checked_add(U256::from(share))
                    .and_then(|v| v.checked_sub(before))
                    .ok_or_else(|| {
                        ExecutionError::RewardSettlement(format!(
                            "TOK1B settlement @ {height}: the payout call debited the pool \
                             by more than the share"
                        ))
                    })?;
                if back > U256::from(u128::MAX) {
                    return Err(ExecutionError::RewardSettlement(format!(
                        "TOK1B settlement @ {height}: pool inflow exceeds u128"
                    )));
                }
                Ok(Some(back.as_u128()))
            }
            Ok(Err(e)) => {
                warn!(
                    "TOK1B settlement @ {height}: payout call to code account {} reverted \
                     ({e}); the share stays in the emission pool",
                    hex::encode(to.0)
                );
                Ok(None)
            }
            Err(_) => {
                warn!(
                    "TOK1B settlement @ {height}: payout call to code account {} panicked; \
                     the share stays in the emission pool",
                    hex::encode(to.0)
                );
                Ok(None)
            }
        }
    }

    /// Apply chain block `block`: execute its mergeset `members` on the
    /// current state (post(SP(block))), check the four commitments (spec 06
    /// §3.10), and with `persist` commit state, receipts and the applied tip
    /// atomically. On any error world state is restored and nothing is
    /// written. Returns the verified state root and the execution.
    ///
    /// `verify` false is the trusted local replay (`apply_block_trusted`):
    /// the full-trie state root is not recomputed, the other commitments are.
    #[allow(clippy::too_many_arguments)]
    pub async fn apply_accepting_block(
        &self,
        block: &Block,
        members: &[AcceptedBlock<'_>],
        emission: EmissionFn<'_>,
        block_hashes: std::collections::HashMap<u64, [u8; 32]>,
        persist: bool,
        verify: bool,
    ) -> Result<(Hash, MergesetExecution), ExecutionError> {
        let _defer_guard = DeferGuard::engage(&self.defer_persist);
        // The chain block's own list is class-A clean (it is executed later,
        // when its chain child accepts it): tx root binds the body, the list
        // fits INCLUDE_GAS_LIMIT and repeats nothing.
        self.verify_block_body_structure(block)?;
        if let Err(e) = citrate_consensus::acceptance::class_a_violation(
            &block.transactions,
            block.header.base_fee_per_gas,
            block.header.height,
        ) {
            return Err(ExecutionError::InvalidBlockBody(e));
        }
        if let Err(e) = citrate_consensus::acceptance::block_wire_violation(block) {
            return Err(ExecutionError::InvalidBlockBody(e));
        }
        let model_job_generation = self.state_db.model_job_generation();
        let snapshot = self.state_db.snapshot();
        let prev_ctx = self.get_block_context();
        let fail = |e: ExecutionError, snapshot| {
            self.state_db.restore(snapshot);
            self.set_block_context(prev_ctx.clone());
            Err(e)
        };
        let mut exec = match self
            .execute_mergeset(&block.header, members, emission, block_hashes)
            .await
        {
            Ok(x) => x,
            Err(e) => return fail(e, snapshot),
        };
        exec.stamp(block.header.block_hash, block.header.height);

        let full = |h: &Hash| format!("0x{}", hex::encode(h.as_bytes()));
        let mismatch = if exec.accepted_root != block.accepted_root {
            Some((
                "accepted_root",
                full(&block.accepted_root),
                full(&exec.accepted_root),
            ))
        } else if exec.receipt_root != block.receipt_root {
            Some((
                "receipt_root",
                full(&block.receipt_root),
                full(&exec.receipt_root),
            ))
        } else if exec.gas_used != block.header.gas_used {
            Some((
                "gas_used",
                block.header.gas_used.to_string(),
                exec.gas_used.to_string(),
            ))
        } else if block.header.gas_limit != ACCEPT_GAS_LIMIT {
            Some((
                "gas_limit",
                block.header.gas_limit.to_string(),
                ACCEPT_GAS_LIMIT.to_string(),
            ))
        } else {
            None
        };
        if let Some((field, expected, got)) = mismatch {
            return fail(
                ExecutionError::AcceptanceCommitmentMismatch {
                    field,
                    expected,
                    got,
                },
                snapshot,
            );
        }
        let root = if verify {
            if exec.state_root != block.state_root {
                let got = exec.state_root;
                return fail(
                    ExecutionError::StateRootMismatch {
                        expected: block.state_root,
                        got,
                    },
                    snapshot,
                );
            }
            exec.state_root
        } else {
            block.state_root
        };
        if !persist {
            return Ok((root, exec));
        }
        let index = ReceiptIndexBatch::for_accepting_block(block, &exec);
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
            return fail(
                ExecutionError::Reverted(format!("persist after apply_accepting_block: {e}")),
                snapshot,
            );
        }
        Ok((root, exec))
    }
}

/// Whether an account with `code_hash` has code (neither unset nor the empty-code hash).
fn account_has_code(code_hash: &Hash) -> bool {
    *code_hash != Hash::default() && *code_hash != empty_code_hash()
}

/// `recordGenesisHash()` (ValidatorRegistryV2): `cast sig` == 0x31e0c6e5.
pub(crate) const RECORD_GENESIS_HASH_SELECTOR: [u8; 4] = [0x31, 0xe0, 0xc6, 0xe5];

/// The caller of the TOK1B genesis-hash system call (EIP-4788 style system address). The
/// registry's `recordGenesisHash` is permissionless, so the caller carries no authority.
pub(crate) const GENESIS_RECORD_CALLER: [u8; 20] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xfe,
];

/// keccak256 of the empty byte string: the code hash some paths store for an
/// account deployed with empty code. Such an account has no code (EIP-3607).
pub(super) fn empty_code_hash() -> Hash {
    use sha3::{Digest, Keccak256};
    Hash::new(Keccak256::digest([]).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in registry: if slot 0 is zero, store BLOCKHASH(0) in slot 0 and TIMESTAMP in
    /// slot 1; otherwise revert (recordGenesisHash's once-only rule).
    ///   0x00 PUSH1 0 SLOAD ISZERO PUSH1 0x0b JUMPI PUSH1 0 DUP1 REVERT
    ///   0x0b JUMPDEST PUSH1 0 BLOCKHASH PUSH1 0 SSTORE TIMESTAMP PUSH1 1 SSTORE STOP
    const RECORDER_CODE: [u8; 23] = [
        0x60, 0x00, 0x54, 0x15, 0x60, 0x0b, 0x57, 0x60, 0x00, 0x80, 0xfd, 0x5b, 0x60, 0x00, 0x40,
        0x60, 0x00, 0x55, 0x42, 0x60, 0x01, 0x55, 0x00,
    ];
    const REG: [u8; 20] = [0x5e; 20];
    const G0: [u8; 32] = [0xA7; 32];

    fn slot(n: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[31] = n;
        k
    }

    fn word(e: &Executor, n: u8) -> U256 {
        e.state_db
            .get_storage(&Address(REG), &slot(n))
            .map(|v| U256::from_big_endian(&v))
            .unwrap_or_default()
    }

    fn executor(recorder: Option<[u8; 20]>) -> Executor {
        let e = Executor::new(std::sync::Arc::new(crate::StateDB::new()))
            .with_genesis_hash_recorder(recorder);
        e.set_code(&Address(REG), RECORDER_CODE.to_vec());
        let mut hashes = std::collections::HashMap::new();
        hashes.insert(0u64, G0);
        e.set_block_context(crate::revm_adapter::BlockContext {
            block_hashes: hashes,
            ..Default::default()
        });
        e
    }

    fn header(height: u64, ts: u64) -> BlockHeader {
        citrate_consensus::types::BlockBuilder::new()
            .height(height)
            .timestamp(ts)
            .build_unhashed()
            .header
    }

    #[test]
    fn selector_is_record_genesis_hash() {
        use sha3::{Digest, Keccak256};
        let h = Keccak256::digest(b"recordGenesisHash()");
        assert_eq!(h.get(..4), Some(&RECORD_GENESIS_HASH_SELECTOR[..]));
    }

    /// TOK1B: block 1 records blockhash(0) and its own timestamp; later blocks call again and
    /// the registry refuses (no state change); the record is the first block's.
    #[test]
    fn tok1b_records_the_genesis_hash_in_the_first_block() {
        let e = executor(Some(REG));
        assert!(e.record_genesis_hash(&header(1, 1_796_083_201)));
        assert_eq!(word(&e, 0), U256::from_big_endian(&G0));
        assert_eq!(word(&e, 1), U256::from(1_796_083_201u64));
        let root = e.calculate_state_root();
        assert!(
            !e.record_genesis_hash(&header(2, 1_796_083_202)),
            "refused once recorded"
        );
        assert_eq!(
            word(&e, 1),
            U256::from(1_796_083_201u64),
            "first record kept"
        );
        assert_eq!(
            e.calculate_state_root(),
            root,
            "a refused call changes no state"
        );
    }

    /// A listed address without code (a wrong table entry) is never called: nothing is
    /// touched and nothing is reported as recorded.
    #[test]
    fn an_address_without_code_is_not_called() {
        let e = executor(Some([0x77; 20]));
        let root = e.calculate_state_root();
        assert!(!e.record_genesis_hash(&header(1, 10)));
        assert_eq!(e.calculate_state_root(), root);
    }

    /// Only heights 1..=256 (BLOCKHASH(0) is readable there); never at genesis or later.
    #[test]
    fn the_record_window_is_heights_one_to_256() {
        let e = executor(Some(REG));
        assert!(!e.record_genesis_hash(&header(0, 10)));
        assert!(!e.record_genesis_hash(&header(257, 10)));
        assert_eq!(word(&e, 0), U256::zero());
        assert!(e.record_genesis_hash(&header(256, 11)));
        assert_eq!(word(&e, 0), U256::from_big_endian(&G0));
    }

    /// Off TOK1B (no recorder) nothing is called, whatever the height.
    #[test]
    fn no_recorder_no_call() {
        let e = executor(None);
        let root = e.calculate_state_root();
        for h in [1u64, 2, 256] {
            assert!(!e.record_genesis_hash(&header(h, 10)));
        }
        assert_eq!(word(&e, 0), U256::zero());
        assert_eq!(e.calculate_state_root(), root, "state untouched");
    }

    /// Wiring tripwire: execute_mergeset makes the call after the transactions and before
    /// settlement.
    #[test]
    fn execute_mergeset_makes_the_record_call_before_settlement() {
        let src = include_str!("mergeset.rs");
        let at = src.find("pub async fn execute_mergeset(").expect("fn");
        let body = src.get(at..).expect("body");
        let rec = body
            .find("self.record_genesis_hash(header);")
            .expect("record call");
        let settle = body.find("self.settle_accepting_block(").expect("settle");
        let loop_end = body.find("occurrences.push(Occurrence {").expect("tx loop");
        assert!(loop_end < rec && rec < settle);
    }

    #[test]
    fn split_gives_the_remainder_to_the_first_share_and_sums_to_total() {
        let s = split_equally(U256::from(10u64), 3);
        assert_eq!(
            s,
            vec![U256::from(4u64), U256::from(3u64), U256::from(3u64)]
        );
        assert!(split_equally(U256::from(10u64), 0).is_empty());
        let total = split_equally(U256::from(1_000_003u64), 7)
            .into_iter()
            .fold(U256::zero(), |a, b| a + b);
        assert_eq!(total, U256::from(1_000_003u64));
    }

    /// Records the level and message of every event dispatched to it.
    struct Capture(std::sync::Arc<parking_lot::Mutex<Vec<(tracing::Level, String)>>>);

    struct MessageOf<'a>(&'a mut String);

    impl tracing::field::Visit for MessageOf<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                *self.0 = format!("{value:?}");
            }
        }
    }

    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut msg = String::new();
            event.record(&mut MessageOf(&mut msg));
            self.0.lock().push((*event.metadata().level(), msg));
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    fn captured(f: impl FnOnce()) -> Vec<(tracing::Level, String)> {
        let events = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        tracing::subscriber::with_default(Capture(events.clone()), f);
        let mut out = Vec::new();
        std::mem::swap(&mut out, &mut *events.lock());
        out
    }

    fn count(ev: &[(tracing::Level, String)], level: tracing::Level, needle: &str) -> usize {
        ev.iter()
            .filter(|(l, m)| *l == level && m.contains(needle))
            .count()
    }

    #[test]
    fn a_no_payee_warn_is_emitted_once_per_proposer() {
        use crate::tok1b_settlement::PayeeRefusal;
        let log = PayeeNoticeLog::new();
        let (a, b) = ([0xAA; 32], [0xBB; 32]);
        let (ha, hb) = (hex::encode(a), hex::encode(b));
        let unbound = PayeeNotice::NoPayee(PayeeRefusal::NotOperatorKey);
        let ev = captured(|| {
            for h in 1..=50u64 {
                log_payee_notice(&log, h, &a, unbound);
                log_payee_notice(&log, h, &b, unbound);
            }
        });
        assert_eq!(count(&ev, tracing::Level::WARN, &ha), 1, "{ev:?}");
        assert_eq!(count(&ev, tracing::Level::WARN, &hb), 1, "{ev:?}");
        assert_eq!(count(&ev, tracing::Level::DEBUG, &ha), 49);
        assert_eq!(count(&ev, tracing::Level::DEBUG, &hb), 49);
        let first = ev
            .iter()
            .find(|(l, m)| *l == tracing::Level::WARN && m.contains(&ha))
            .map(|(_, m)| m.clone())
            .unwrap_or_default();
        assert!(first.contains(&format!(
            "TOK1B settlement @ 1: proposer {ha} has no payee (the proposer key is not bound \
             to an operator token)"
        )));

        // A changed notice for the same proposer is a WARN again, once.
        let ev = captured(|| {
            for h in 51..=60u64 {
                log_payee_notice(
                    &log,
                    h,
                    &a,
                    PayeeNotice::NoPayee(PayeeRefusal::TokenNotLive),
                );
                log_payee_notice(&log, h, &a, PayeeNotice::Unresolved);
                log_payee_notice(
                    &log,
                    h,
                    &a,
                    PayeeNotice::CoinbaseNotOwner {
                        coinbase: [1; 20],
                        owner: Address([2; 20]),
                    },
                );
                log_payee_notice(&log, h, &a, unbound);
            }
        });
        assert_eq!(count(&ev, tracing::Level::WARN, "is not live"), 1);
        assert_eq!(count(&ev, tracing::Level::WARN, "no payee resolved"), 1);
        assert_eq!(count(&ev, tracing::Level::WARN, "names coinbase"), 1);
        assert_eq!(count(&ev, tracing::Level::WARN, "not bound"), 0);
        // 40 notices: the three new ones WARN once each, everything else is DEBUG.
        assert_eq!(count(&ev, tracing::Level::DEBUG, &ha), 37);
    }

    #[test]
    fn past_the_cap_a_new_proposer_is_still_warned() {
        let log = PayeeNoticeLog::new();
        for i in 0..PAYEE_NOTICE_CAP {
            let mut p = [0u8; 32];
            p[..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert!(log.first(&p, PayeeNotice::Unresolved));
        }
        assert_eq!(log.seen.lock().len(), PAYEE_NOTICE_CAP);
        let late = [0xFF; 32];
        assert!(log.first(&late, PayeeNotice::Unresolved));
        assert!(log.first(&late, PayeeNotice::Unresolved));
        assert_eq!(log.seen.lock().len(), PAYEE_NOTICE_CAP);
        assert!(!log.first(&[0u8; 32], PayeeNotice::Unresolved));
    }

    #[test]
    fn settlement_logs_payee_notices_only_through_the_once_per_proposer_log() {
        let src = include_str!("mergeset.rs");
        let at = src.find("async fn settle_tok1b(").expect("fn");
        let body = &src[at..];
        let end = body.find("fn tok1b_pay_code_account(").expect("next fn");
        let body = &body[..end];
        assert_eq!(body.matches("log_payee_notice(").count(), 3);
        assert!(!body.contains("has no payee"));
        assert!(!body.contains("no payee resolved"));
        assert!(!body.contains("names coinbase"));
    }
}
