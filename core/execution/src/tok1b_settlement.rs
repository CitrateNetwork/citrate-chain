// citrate/core/execution/src/tok1b_settlement.rs
//
// TOK1B ECON-S1 E1-1 part 2 and E1-2: the TOK1B emission settlement of an accepting block.
//
// WHAT IT REPLACES (TOK1B genesis only)
//   The legacy settlement (`executor/mergeset.rs`, `settle_accepting_block`) CREDITS the
//   per-height emission to each blue recipient's coinbase and to the `0x11..11` treasury
//   placeholder (a mint), and, with the VALIDATOR-S1 policy, vests a flat `block_subsidy`
//   through `creditReward` (another mint). On a genesis with a TOK1B emission profile
//   (`citrate_consensus::tok1b_profile`) the node installs a [`Tok1bEmissionRule`] here
//   and settlement takes the TOK1B branch instead:
//
//   * the block's emission is the ONE time-based rule (`citrate_economics::tok1b_emission`,
//     specs/tla/tok1b/EmissionClock.tla), released from the EMISSION_POOL holder;
//   * only the consensus share (INV-E6) leaves the pool; the participation share stays in
//     it (owner 2026-11-30 05:20Z, Q16), recorded as the participation reserve, so its
//     release can follow its own rule once its duties exist;
//   * nothing is minted: every grain a recipient receives is debited from the pool holder
//     in the same settlement (INV-S1), there is no treasury skim and no `block_subsidy`;
//   * PAYOUT RULE: a reward is paid ONLY to an account with code, through an EVM call from
//     the pool holder (value, empty calldata), so the contract's own `receive()` /
//     `fallback()` accounting runs. An account without code may not hold SALT on the TOK1B
//     genesis (owner R6.9): its share is never debited and stays in the pool. The same holds
//     if the call reverts, or the recipient is a reserved precompile address or the pool
//     holder itself; the share is recorded as forfeited, apart from the participation
//     reserve. A reward is never stranded in a contract that cannot account for it, and
//     never written to a codeless balance;
//   * INV-E9 (owner round 8): the beta part of each paid share (pro rata to the block's beta
//     in its release) counts toward the payee's per-identity cap, BETA_PER_IDENTITY_CAP_BPS
//     of the beta pool; the cumulative beta per payee is kept in the pool holder under
//     [`beta_received_key`]. What is above the cap is not paid and stays in the pool
//     (forfeited, never redistributed). Base emission after T0 is not capped;
//   * E1-2 runtime supply check: the settlement keeps a tracked upper bound of total supply
//     (it starts at the supply cap, block 0 being at the cap) and REJECTS the block if that
//     bound would exceed the cap, or if the pool debit differs from what recipients
//     received. The release is limited so cumulative pool outflow never exceeds the
//     EMISSION_POOL allocation (a value sent into the pool cannot raise it); a settlement
//     that would exceed it anyway is rejected.
//
// No rule installed (every genesis without a TOK1B emission profile, including r1005, r1006
// and r1007): the legacy settlement runs unchanged.
//
// STATE (storage of the pool holder, a codeless protocol account; under the state root)
//   slot 0  emission clock (seconds)
//   slot 1  participation reserve (Q16: the participation share, released and kept)
//   slot 5  forfeited total (consensus shares not paid: ineligible, refused, reserved)
//   slot 2  paid-out total (left the pool to recipients)
//   slot 3  tracked supply upper bound (grains)
//   slot 4  ring head (index of the oldest timestamp)
//   slot 16 + i  ring entry i, i < window: the last `window` accepting-block timestamps
// Slot keys are 32-byte big-endian slot numbers; values are 32-byte big-endian integers.
// Before the first TOK1B settlement the slots are empty: the clock and every ring entry
// start at the beta start (EmissionClock.tla `Init`), the tracked supply at the cap.
//
// Data source of the rule: the node's compiled TOK1B emission profile, resolved once at
// start-up against the loaded genesis and published with [`set_tok1b_emission_rule`].

use std::sync::Arc;

use crate::types::Address;
use parking_lot::RwLock;

/// What one block's emission releases from the pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tok1bRelease {
    /// The emission clock after this block (never below the previous clock).
    pub new_clock: u64,
    /// Released by the schedule this block (Owed(new) - Owed(prev), limited by the pool).
    pub released: u128,
    /// The consensus share of `released` (INV-E6), the only part paid out; the rest is
    /// retained in the pool.
    pub consensus: u128,
    /// The part of `released` that is the beta release (INV-E7); the rest is the base
    /// schedule. Never above `released`. The per-identity beta cap (INV-E9) counts it.
    pub beta: u128,
}

/// The TOK1B emission rule as the executor sees it. Implemented by
/// `citrate_economics::tok1b_emission::Tok1bRule` (this crate stays free of economics).
pub trait Tok1bEmissionRule: Send + Sync + std::fmt::Debug {
    /// The EMISSION_POOL holder: debited, never minted.
    fn pool_holder(&self) -> Address;
    /// The beta start (block-0 timestamp): the initial clock and ring entries.
    fn beta_start(&self) -> u64;
    /// The clock median window (odd, >= 1).
    fn window(&self) -> usize;
    /// Total supply cap in grains (E1-2).
    fn supply_cap(&self) -> u128;
    /// The EMISSION_POOL allocation in grains: cumulative outflow never exceeds it.
    fn pool_allocation(&self) -> u128;
    /// INV-E9: the most beta (grains) one identity may receive in total,
    /// BETA_PER_IDENTITY_CAP_BPS of the beta pool.
    fn beta_identity_cap(&self) -> u128;
    /// One block's release: the clock moves from `prev_clock` over the `window` timestamps
    /// (oldest first, this block's last), limited by `pool_available` (the pool balance
    /// minus the participation reserve and the forfeited total, at most what is left of the
    /// allocation after everything released so far).
    /// `consensus <= released <= pool_available` must hold.
    fn step(
        &self,
        prev_clock: u64,
        window: &[u64],
        pool_available: u128,
    ) -> Result<Tok1bRelease, String>;
}

static RULE: RwLock<Option<Arc<dyn Tok1bEmissionRule>>> = parking_lot::const_rwlock(None);

/// Publish the TOK1B emission rule for this process (node start-up, before any execution
/// component runs; tests). `None` = the legacy settlement.
pub fn set_tok1b_emission_rule(rule: Option<Arc<dyn Tok1bEmissionRule>>) {
    *RULE.write() = rule;
}

/// The published TOK1B emission rule, if any.
pub fn tok1b_emission_rule() -> Option<Arc<dyn Tok1bEmissionRule>> {
    RULE.read().clone()
}

/// Storage slot numbers of the emission state on the pool holder.
pub mod slot {
    pub const CLOCK: u64 = 0;
    pub const PARTICIPATION_RESERVED: u64 = 1;
    pub const PAID_OUT: u64 = 2;
    pub const TRACKED_SUPPLY: u64 = 3;
    pub const RING_HEAD: u64 = 4;
    pub const FORFEITED: u64 = 5;
    pub const RING_BASE: u64 = 16;
}

/// The 32-byte key of slot `n`.
pub fn slot_key(n: u64) -> Vec<u8> {
    let mut k = vec![0u8; 32];
    if let Some(tail) = k.get_mut(24..32) {
        tail.copy_from_slice(&n.to_be_bytes());
    }
    k
}

/// The storage key, in the pool holder, of the cumulative beta paid to identity `a` (INV-E9;
/// owner round 8). The identity the settlement knows is the payee: the coinbase, which with a
/// reward policy active must be the proposer's registered staker. keccak256 of a domain tag
/// and the address, so it never meets the small numbered slots above.
pub fn beta_received_key(a: &Address) -> Vec<u8> {
    use sha3::{Digest, Keccak256};
    let mut h = Keccak256::new();
    h.update(b"citrate/tok1b/emission/beta-received/v1");
    h.update(a.0);
    h.finalize().to_vec()
}

/// Encode a value as a 32-byte big-endian word.
pub fn word(v: u128) -> Vec<u8> {
    let mut w = vec![0u8; 32];
    if let Some(tail) = w.get_mut(16..32) {
        tail.copy_from_slice(&v.to_be_bytes());
    }
    w
}

/// Decode a 32-byte big-endian word; `None` if it does not fit u128 or is malformed.
pub fn unword(b: &[u8]) -> Option<u128> {
    if b.len() != 32 {
        return None;
    }
    let (hi, lo) = b.split_at(16);
    if hi.iter().any(|x| *x != 0) {
        return None;
    }
    let mut a = [0u8; 16];
    a.copy_from_slice(lo);
    Some(u128::from_be_bytes(a))
}

/// Where a recipient's share goes under the payout rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayoutRoute {
    /// Code: an EVM call from the pool holder, so the contract accounts for the value.
    EvmCall,
    /// Never paid; forfeited (stays in the pool): a reserved precompile address (the low
    /// 2^16 range), the pool holder itself, or an account without code (owner R6.9: an
    /// address that may not hold SALT on the TOK1B genesis).
    Retain,
}

/// Whether `a` is in the reserved low range (first 18 bytes zero): Ethereum precompiles
/// 0x01.. and the Citrate precompiles 0x1000..
pub fn is_reserved_address(a: &Address) -> bool {
    a.0.iter().take(18).all(|b| *b == 0)
}
