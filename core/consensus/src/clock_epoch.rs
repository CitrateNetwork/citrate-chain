//! TOK1B clock-time vote epochs (chain#548 option B, design chain#612; owner decision
//! 2026-12-07 round 2: slashing evidence ages by CLOCK TIME).
//!
//! WHAT IT IS: on a TOK1B genesis ([`crate::tok1b_hardening`]) the `epoch` field of a
//! checkpoint vote (`VoteBinding.epoch`, offset 61 of the 173-byte vote message) is
//! `floor(T / VOTE_EPOCH_SECONDS)`, where `T` is the header timestamp of the block whose
//! validator snapshot governs the vote's height:
//!
//!   * a registry snapshot S(E) governs the height: `T` is the timestamp of block S(E),
//!     the block after which the node installed that snapshot's set (`registry_sync`);
//!   * the genesis validator set governs it (heights at or below S(1), or no registry):
//!     `T` is the genesis block's timestamp (the slot origin, `DagStore::slot_origin`).
//!
//! ValidatorRegistryV2 (`_requireFresh`, chain#548) reads that field as the unix hour and
//! accepts evidence until `(epoch + 1) * 3600 + COMMITTEE_EVIDENCE_WINDOW_SECONDS`.
//!
//! Off TOK1B (r1005, r1006, r1007, every devnet) nothing changes: the field stays the
//! snapshot height S(E) (0 for the genesis set), so those chains replay bit-identically.
//!
//! WHY THIS TIME AND NOT ANOTHER
//!
//! * Consensus-enforced, never a local clock. `T` is a header field every node reads from
//!   the same block. No `SystemTime` is read on this path, so two nodes with different
//!   clocks derive the same label for the same vote.
//! * One label per height. Every candidate block at one height has the same governing
//!   snapshot, so sibling blocks share one label (and one committee); the timestamp of the
//!   certified block itself would differ between siblings.
//! * The label is NOT a committee seed. The committee draw stays seeded by the snapshot
//!   height (`committee_epoch_seed(genesis, S(E))`), exactly as before, so two snapshots
//!   in one clock hour share a label but never a committee. Nothing is keyed by the label;
//!   it is only bound into the vote message. (chain#612 point 3 proposed seeding by the
//!   label and asserting a snapshot spacing of at least one hour; keeping the height seed
//!   makes that assertion unnecessary and leaves committee selection untouched.)
//!
//! HOW FAR A PRODUCER CAN MOVE THE LABEL (the block S(E) is produced by one proposer)
//!
//! Validation constrains `T` from both sides:
//!   * G9 (`ghostdag.rs`): the slot strictly increases along every parent edge, so
//!     `T >= max(parent timestamps) + SLOT_DURATION_SECS`;
//!   * PBA-L1b-003: `T <= selected parent's timestamp + MAX_BLOCK_TIMESTAMP_ADVANCE_SECS`;
//!   * G9 ingress (`slots::within_slot_drift`): an honest node admits the block only once
//!     its slot is at most `MAX_FUTURE_SLOT_DRIFT_SECS` past its own clock.
//!
//! So a lone producer can stamp S(E) no earlier than one slot after its parents and no
//! later than `MAX_FUTURE_SLOT_DRIFT_SECS` (15 s) into the future of the honest nodes
//! that admit it: it can move the label by at most one hour bucket, and only to an hour
//! between its parents' time and real time + 15 s. A label in the future of real time
//! (which would stretch the evidence window) is bounded by those 15 s. Backdating (which
//! shortens the window) is bounded by the parents' timestamps; only a chain of colluding
//! producers can hold the chain clock behind real time, and the contract measures the
//! window on the same chain clock (`block.timestamp`), so the window is never shorter in
//! chain time than `COMMITTEE_EVIDENCE_WINDOW_SECONDS - (T_vote - T)`, where
//! `T_vote - T` is the chain time between the snapshot block and the voted block.
//!
//! EVIDENCE WINDOW VS UNBONDING (the node-side guard is
//! `node/src/registry_sync.rs::clock_epoch_invariants`): evidence for a vote whose label is
//! hour `L` expires at `(L + 1) * 3600 + W <= T + 3600 + W`. A token that carries weight in
//! a snapshot taken before its exit finalizes has `T < T_exit`, so its evidence expires
//! before `T_exit + 3600 + W`, and its self-stake unlocks at `T_exit + U`. The rule
//! `U >= W + VOTE_EPOCH_SECONDS` (required strictly, `>`, in code) keeps every such equivocation slashable until
//! its evidence expires (21 d >= 14 d + 1 h on the TOK1B schedule). TLA+:
//! `specs/tla/tok1b/ClockEpochEvidence.tla`.

/// The clock-epoch length bound into TOK1B votes, seconds. MUST equal the generated
/// `COMMITTEE_EPOCH_SECONDS` (`economics/salt-economics.toml [committee] epoch_seconds`),
/// which ValidatorRegistryV2 compiles in; the node pins the two together
/// (`registry_sync::clock_epoch_invariants`).
pub const VOTE_EPOCH_SECONDS: u64 = 3_600;

const _: () = assert!(VOTE_EPOCH_SECONDS > 0);
// One clock epoch spans whole slots, so a slot never straddles two labels.
const _: () = assert!(VOTE_EPOCH_SECONDS.is_multiple_of(crate::slots::SLOT_DURATION_SECS));
// A label can never be pushed a whole epoch into the future by the ingress drift.
const _: () = assert!(crate::slots::MAX_FUTURE_SLOT_DRIFT_SECS < VOTE_EPOCH_SECONDS);

/// The clock epoch of a block stamped `governing_block_timestamp`: the unix hour
/// `floor(T / VOTE_EPOCH_SECONDS)`. A pure function of a header field.
pub fn vote_epoch_label(governing_block_timestamp: u64) -> u64 {
    governing_block_timestamp / VOTE_EPOCH_SECONDS
}

/// The latest chain time at which ValidatorRegistryV2 still accepts evidence for a vote
/// labelled `label` (the contract's `_requireFresh` without the late genesis-hash
/// recovery clamp): `(label + 1) * VOTE_EPOCH_SECONDS + evidence_window_seconds`.
/// Saturating; used by the invariant checks, never by consensus.
pub fn evidence_accepted_until(label: u64, evidence_window_seconds: u64) -> u64 {
    label
        .saturating_add(1)
        .saturating_mul(VOTE_EPOCH_SECONDS)
        .saturating_add(evidence_window_seconds)
}
