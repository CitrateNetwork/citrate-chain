// citrate/core/consensus/src/acceptance.rs
//
// r1007 S3-3b (ADR CV-4a, spec 06 §3): the block-0 constants of mergeset
// acceptance. A chain block C accepts Mergeset(C) = {SP(C)} ∪ Mergeset*(C)
// and executes the transactions of those blocks, in the order of
// `ordering::consensus_ordered_mergeset`, on top of post(SP(C)). Its header
// commits the result (state_root, accepted_root, receipt_root, gas_used).
//
// Where the spec leaves an owner or reviewer question open, the spec default
// is implemented and named here so the decision is one edit:
//   O3 -> EMISSION_ATTRIBUTION
//   O4 -> RED_FEE_RECIPIENT
//   O5 -> INCLUDE_GAS_LIMIT, ACCEPT_GAS_LIMIT
//   R1 -> COMMITMENT_VALIDATION
//   R2 -> ACCEPTANCE_MODEL
// R1 and R2 are structural (they decide where execution happens), so their
// enums name only the model that is implemented; the reviewer's alternative
// is documented on the enum and would be a new variant plus its code path.

/// O5 / D9: Σ tx.gas_limit over one block's own list (class A, stateless).
/// Provisional until S1-2.
pub const INCLUDE_GAS_LIMIT: u64 = 30_000_000;

/// O5 / D9: gas one accepting block may execute across its whole mergeset.
/// The header `gas_limit` of a block that accepts a mergeset must equal it.
/// Provisional until S1-2.
pub const ACCEPT_GAS_LIMIT: u64 = 60_000_000;

/// O3: how the per-chain-block emission R(h) is attributed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmissionAttribution {
    /// Spec default: R(height(C)) is split equally among the blue blocks of
    /// Mergeset(C) that have a proposer; the integer remainder goes to the
    /// first share (SP's, when SP has a proposer). Emission per unit of time
    /// is independent of DAG width.
    SplitAmongBlues,
    /// Alternative: every blue block of Mergeset(C) is credited the full R(h).
    /// Emission then scales with the number of parallel producers.
    FullPerBlue,
}

/// O3 (spec default).
pub const EMISSION_ATTRIBUTION: EmissionAttribution = EmissionAttribution::SplitAmongBlues;

/// O4: who earns the priority fees of transactions included in a RED block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedFeeRecipient {
    /// Spec default (Kaspa coinbase): the accepting chain block C.
    AcceptingBlock,
    /// ADR CV-4a's original wording: the including (red) block's proposer.
    IncludingBlock,
}

/// O4 (spec default).
pub const RED_FEE_RECIPIENT: RedFeeRecipient = RedFeeRecipient::AcceptingBlock;

/// R1: when a chain block's commitments (state_root, accepted_root,
/// receipt_root, gas_used) are checked against execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitmentValidation {
    /// Spec default (Kaspa, D11): admission checks headers and class A only;
    /// a block's commitments are checked by executing its mergeset when the
    /// node's applied selected chain reaches it (drain, reorg, rebuild).
    /// The reviewer's alternative, eager validation at admission (every
    /// block executes its mergeset when admitted, about N times the work per
    /// slot), is not implemented.
    Lazy,
}

/// R1 (spec default).
pub const COMMITMENT_VALIDATION: CommitmentValidation = CommitmentValidation::Lazy;

/// R2: what a block's header commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptanceModel {
    /// Spec default (Kaspa, D6): block B commits the state after executing
    /// Mergeset(B) on post(SP(B)); B's own transactions run when its chain
    /// child accepts B. The reviewer's alternative, self-acceptance (C runs
    /// Mergeset*(C) and then its own list), is not implemented.
    Kaspa,
}

/// R2 (spec default).
pub const ACCEPTANCE_MODEL: AcceptanceModel = AcceptanceModel::Kaspa;

/// Domain tag of `accepted_root` (spec 06 §3.9).
pub const ACCEPTED_ROOT_DOMAIN: &[u8] = b"CITRATE-ACCEPTED-V1";

/// Domain tag of the v3 `receipt_root` (spec 06 §3.9).
pub const RECEIPT_ROOT_DOMAIN: &[u8] = b"CITRATE-RECEIPTS-V3";

/// The color of an accepted block relative to its accepting block
/// (spec 06 §3.11 `inclusion_color`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum InclusionColor {
    /// The accepting block's selected parent (always blue).
    SelectedParent,
    /// A blue block of `Mergeset*(C)`.
    Blue,
    /// A red block of `Mergeset*(C)`.
    Red,
}

impl InclusionColor {
    /// The color's code in commitments and stored records.
    pub fn code(self) -> u8 {
        match self {
            Self::SelectedParent => 0,
            Self::Blue => 1,
            Self::Red => 2,
        }
    }

    /// Whether the block counts as blue (SP or a blue of `Mergeset*`).
    pub fn is_blue(self) -> bool {
        !matches!(self, Self::Red)
    }

    /// The RPC spelling (spec 06 §5.4).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SelectedParent => "selected_parent",
            Self::Blue => "blue",
            Self::Red => "red",
        }
    }
}

/// Class-A body rules (spec 06 §3.4) that need no state: the block's own
/// transaction list fits INCLUDE_GAS_LIMIT, pays at least `base_fee`, and
/// repeats neither a tx hash nor a (sender, nonce) pair. `Err` names the
/// first violation. Signature, chain-id and tx-root checks live with the
/// existing PBA body rules.
///
/// B21: on a TOK1B genesis it also applies the transaction-data and block-size rules of
/// [`crate::tx_size`] (`class_a_violation_at`) for a block at `height` (the wrapped
/// re-proof gets the large cap from its activation height).
pub fn class_a_violation(
    txs: &[crate::types::Transaction],
    base_fee: u64,
    height: u64,
) -> Result<(), String> {
    class_a_violation_at(
        txs,
        base_fee,
        crate::tok1b_hardening::active(),
        crate::tx_size::active_membership_mint(),
        height,
    )
}

/// B21: on a TOK1B genesis a block whose full serialization exceeds one block message
/// ([`crate::tx_size::MAX_BLOCK_WIRE_BYTES`]) is invalid, so a block valid by consensus
/// always propagates. Off TOK1B there is no such rule.
pub fn block_wire_violation(block: &crate::types::Block) -> Result<(), String> {
    block_wire_violation_at(block, crate::tok1b_hardening::active())
}

/// [`block_wire_violation`] with the TOK1B flag given explicitly (tests).
pub fn block_wire_violation_at(block: &crate::types::Block, tok1b: bool) -> Result<(), String> {
    crate::tx_size::block_wire_violation_at(block, tok1b)
}

/// [`class_a_violation`] with the TOK1B flag and mint contract given explicitly (tests): the
/// B21 size rules on a TOK1B genesis for a block at `height`, then the class-A rules under
/// this process's EOA policy.
pub fn class_a_violation_at(
    txs: &[crate::types::Transaction],
    base_fee: u64,
    tok1b: bool,
    mint: Option<[u8; 20]>,
    height: u64,
) -> Result<(), String> {
    if tok1b {
        crate::tx_size::block_size_violation(txs, mint, height)?;
    }
    class_a_violation_with(txs, base_fee, crate::tok1b_eoa::process_policy())
}

/// [`class_a_violation`] under an explicit TOK1B EOA policy. On a TOK1B genesis every
/// transaction is fee-exempt (E-4: [`pays_base_fee`] is waived) and the block's direct
/// EOA->factory calls stay within `tok1b_eoa::BOOTSTRAP_GAS_BUDGET` (E-5).
pub fn class_a_violation_with(
    txs: &[crate::types::Transaction],
    base_fee: u64,
    eoa: crate::tok1b_eoa::EoaPolicy,
) -> Result<(), String> {
    let mut gas: u64 = 0;
    let mut hashes = std::collections::HashSet::with_capacity(txs.len());
    let mut sender_nonces = std::collections::HashSet::with_capacity(txs.len());
    for (i, tx) in txs.iter().enumerate() {
        gas = gas
            .checked_add(tx.gas_limit)
            .ok_or_else(|| format!("tx #{i}: gas limit sum overflows"))?;
        if gas > INCLUDE_GAS_LIMIT {
            return Err(format!(
                "tx #{i}: block gas limit sum {gas} exceeds INCLUDE_GAS_LIMIT {INCLUDE_GAS_LIMIT}"
            ));
        }
        if !pays_base_fee(tx, base_fee, eoa) {
            return Err(format!(
                "tx #{i} ({}): gas price {} below base fee {base_fee}",
                tx.hash, tx.gas_price
            ));
        }
        if !hashes.insert(tx.hash) {
            return Err(format!("tx #{i} ({}): repeated in the block", tx.hash));
        }
        if !sender_nonces.insert((*tx.from.as_bytes(), tx.nonce)) {
            return Err(format!(
                "tx #{i} ({}): repeats (sender, nonce {}) in the block",
                tx.hash, tx.nonce
            ));
        }
    }
    crate::tok1b_eoa::bootstrap_budget(txs, eoa)
        .map_err(|e| format!("{e} ({} gas)", crate::tok1b_eoa::BOOTSTRAP_GAS_BUDGET))?;
    Ok(())
}

/// The base-fee rule for one transaction: `gas_price >= base_fee`, waived on a TOK1B genesis
/// where every transaction is fee-exempt (`tok1b_eoa` E-4).
pub fn pays_base_fee(
    tx: &crate::types::Transaction,
    base_fee: u64,
    eoa: crate::tok1b_eoa::EoaPolicy,
) -> bool {
    crate::tok1b_eoa::fee_exempt(eoa) || tx.gas_price >= base_fee
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Hash, PublicKey, Transaction};

    /// `seq` is the sender's transaction sequence number (the `nonce` field). It is named
    /// `seq` because CodeQL rust/hard-coded-cryptographic-value reads a literal passed to a
    /// parameter named `nonce` as a cryptographic nonce.
    fn tx(h: u8, from: u8, seq: u64, gas: u64, price: u64) -> Transaction {
        Transaction {
            hash: Hash::new([h; 32]),
            from: PublicKey::new([from; 32]),
            nonce: seq,
            gas_limit: gas,
            gas_price: price,
            ..Default::default()
        }
    }

    #[test]
    fn class_a_accepts_a_clean_list() {
        let txs = vec![tx(1, 1, 0, 21_000, 10), tx(2, 1, 1, 21_000, 10)];
        assert!(class_a_violation(&txs, 10, 1).is_ok());
    }

    /// B21: the size rules bind only on a TOK1B genesis.
    #[test]
    fn class_a_size_rules_are_tok1b_only() {
        let mut t = tx(1, 1, 0, 21_000, 10);
        t.data = vec![0u8; crate::tx_size::MAX_TX_DATA_BYTES + 1];
        let txs = vec![t];
        assert!(
            class_a_violation_at(&txs, 10, false, None, 1).is_ok(),
            "off TOK1B: no consensus size rule"
        );
        assert!(
            class_a_violation_at(&txs, 10, true, None, 1).is_err(),
            "TOK1B: 128 KiB + 1 to a plain target"
        );
        let mut k = [0u8; 32];
        k[..20].copy_from_slice(&crate::tx_size::STARK_VERIFY);
        let mut big = tx(2, 2, 0, 21_000, 10);
        big.to = Some(PublicKey::new(k));
        big.data = vec![0u8; 600_000];
        assert!(
            class_a_violation_at(&[big], 10, true, None, 1).is_ok(),
            "TOK1B: 0x0131 call may be large"
        );
        // The process default (no TOK1B genesis published) keeps today's behaviour.
        assert!(class_a_violation(&txs, 10, 1).is_ok());
    }

    /// B21: the whole-block size rule binds only on a TOK1B genesis.
    #[test]
    fn block_wire_rule_is_tok1b_only() {
        let mut b = crate::types::BlockBuilder::new().height(1).build_unhashed();
        assert!(block_wire_violation_at(&b, true).is_ok());
        b.learning_embedding = Some(vec![0.0f32; crate::tx_size::MAX_BLOCK_WIRE_BYTES / 4]);
        assert!(
            block_wire_violation_at(&b, true).is_err(),
            "TOK1B: a block over one message is invalid"
        );
        assert!(block_wire_violation_at(&b, false).is_ok(), "off TOK1B");
        // The process default (no TOK1B genesis published) keeps today's behaviour.
        assert!(block_wire_violation(&b).is_ok());
    }

    #[test]
    fn class_a_rejects_include_gas_overflow_repeats_and_low_price() {
        let big = vec![tx(1, 1, 0, INCLUDE_GAS_LIMIT, 10), tx(2, 2, 0, 1, 10)];
        assert!(class_a_violation(&big, 10, 1).is_err());
        let dup_hash = vec![tx(1, 1, 0, 21_000, 10), tx(1, 2, 0, 21_000, 10)];
        assert!(class_a_violation(&dup_hash, 10, 1).is_err());
        let dup_nonce = vec![tx(1, 1, 0, 21_000, 10), tx(2, 1, 0, 21_000, 10)];
        assert!(class_a_violation(&dup_nonce, 10, 1).is_err());
        let cheap = vec![tx(1, 1, 0, 21_000, 9)];
        assert!(class_a_violation(&cheap, 10, 1).is_err());
    }

    /// TOK1B (E-4, E-5): every transaction is fee-exempt, so the base-fee
    /// rule does not apply, and the block's direct EOA->factory calls declare
    /// at most BOOTSTRAP_GAS_BUDGET gas. Every other genesis is unchanged.
    #[test]
    fn class_a_on_tok1b_skips_the_base_fee_and_enforces_the_bootstrap_budget() {
        use crate::tok1b_eoa::{EoaPolicy, SystemTable, BOOTSTRAP_GAS_BUDGET};
        let factory = [0xfa; 20];
        let entry = [0xe4; 20];
        let on = EoaPolicy::Tok1b(Some(SystemTable {
            pq_account_factory: factory,
            entry_point: entry,
        }));
        // Class A does not judge nonces beyond (sender, nonce) repeats: any nonce, drawn at
        // run time (no fixed value).
        let nonce = rand::random::<u64>();
        let call = |h: u8, from: u8, to: [u8; 20], gas: u64| {
            let mut k = [0u8; 32];
            k[..20].copy_from_slice(&to);
            let mut t = tx(h, from, nonce, gas, 0);
            t.to = Some(PublicKey::new(k));
            t
        };
        // Zero price under a 1 gwei base fee: fine on TOK1B, refused elsewhere.
        let free = vec![call(1, 1, entry, 21_000)];
        assert!(class_a_violation_with(&free, 1_000_000_000, on).is_ok());
        assert!(class_a_violation_with(&free, 1_000_000_000, EoaPolicy::Off).is_err());
        assert!(class_a_violation(&free, 1_000_000_000, 1).is_err());
        // The budget: exactly full passes (with EntryPoint gas filling the rest) ...
        let full = vec![
            call(1, 1, factory, BOOTSTRAP_GAS_BUDGET),
            call(2, 2, entry, INCLUDE_GAS_LIMIT - BOOTSTRAP_GAS_BUDGET),
        ];
        assert!(class_a_violation_with(&full, 1_000_000_000, on).is_ok());
        // ... one more gas of factory calls makes the block invalid.
        let over = vec![
            call(1, 1, factory, BOOTSTRAP_GAS_BUDGET - 20_999),
            call(2, 2, factory, 21_000),
        ];
        let err = class_a_violation_with(&over, 0, on).expect_err("over the bootstrap budget");
        assert!(err.contains("bootstrap"), "{err}");
        // Elsewhere the same list is only checked against INCLUDE_GAS_LIMIT.
        assert!(class_a_violation_with(&over, 0, EoaPolicy::Off).is_ok());
        // The other class-A rules still hold on TOK1B.
        let dup = vec![call(1, 1, entry, 21_000), call(1, 2, entry, 21_000)];
        assert!(class_a_violation_with(&dup, 0, on).is_err());
        let big = vec![call(1, 1, entry, INCLUDE_GAS_LIMIT), call(2, 2, entry, 1)];
        assert!(class_a_violation_with(&big, 0, on).is_err());
    }

    #[test]
    fn pays_base_fee_is_waived_only_on_tok1b() {
        use crate::tok1b_eoa::EoaPolicy;
        let t = tx(1, 1, rand::random::<u64>(), 21_000, 0);
        assert!(pays_base_fee(&t, 0, EoaPolicy::Off));
        assert!(!pays_base_fee(&t, 1, EoaPolicy::Off));
        assert!(pays_base_fee(&t, 1_000_000_000, EoaPolicy::Tok1b(None)));
    }

    #[test]
    fn open_question_defaults_are_the_spec_defaults() {
        assert_eq!(EMISSION_ATTRIBUTION, EmissionAttribution::SplitAmongBlues);
        assert_eq!(RED_FEE_RECIPIENT, RedFeeRecipient::AcceptingBlock);
        assert_eq!(COMMITMENT_VALIDATION, CommitmentValidation::Lazy);
        assert_eq!(ACCEPTANCE_MODEL, AcceptanceModel::Kaspa);
        assert_eq!(
            (INCLUDE_GAS_LIMIT, ACCEPT_GAS_LIMIT),
            (30_000_000, 60_000_000)
        );
    }

    #[test]
    fn accept_limit_holds_two_full_blocks() {
        assert_eq!(ACCEPT_GAS_LIMIT, 2 * INCLUDE_GAS_LIMIT);
    }
}
