//! Transaction-data and block-size limits (B21; owner decision 2026-12-07: "raise to 1 MB
//! ONLY for transactions targeting 0x0131 / the membership mint contract; everything else
//! stays 128 KB").
//!
//! On a TOK1B genesis ([`crate::tok1b_hardening::active`]) these are consensus rules
//! (`acceptance::class_a_violation`): a block holding a transaction over its data cap, or
//! whose transactions serialize to more than [`MAX_BLOCK_TX_BYTES`], is invalid. The
//! mempool, transaction gossip and the producer apply the same caps as policy on every
//! genesis, through [`data_cap`], so a node never admits or builds what a TOK1B block
//! would reject. Off TOK1B nothing about consensus changes.
//!
//! Propagation: a block must travel in the 1 MiB message a 1.4 peer reassembles from Noise
//! fragments (`citrate_network::fragment`); without fragmentation (pre-1.4) no message over
//! 65,519 bytes can be sent at all, which is why the large cap needs protocol 1.4. On a
//! TOK1B genesis the whole serialized block (header, roots, transactions, sidecars and
//! signatures) is therefore bounded by [`MAX_BLOCK_WIRE_BYTES`]
//! ([`block_wire_violation_at`]), and the producer never seals a block over it, so a
//! block that is valid by consensus always fits one block message.
//!
//! Genesis cut: [`TOK1B_MEMBERSHIP_MINT`] is set from the final book and checked against
//! block 0 with [`check_compiled_membership_mint`] (an item on the genesis-cut checklist,
//! `scripts/genesis/CEREMONY_RUNBOOK.md` §6.1).
//!
//! Re-proof (owner decision 2026-12-20, "consensus fix in rc.3"): a member token lapses 30
//! days after its proof unless the member re-proves with `MemberSBTv2.reprove`, whose STARK
//! proof is as large as the mint's. From the genesis-keyed height
//! `GenesisActivations::membership_reprove_large_input` (TOK1B:
//! [`crate::hardening::TOK1B_MEMBERSHIP_REPROVE_HEIGHT`]) a PQAccount-wrapped reprove on the
//! same mint contract gets the large cap, under exactly the wrapped-mint rules
//! ([`is_wrapped_membership_proof`]). Below that height it is over the cap, as before, so
//! nodes built before and after the rule agree on every earlier block. The block rule reads
//! the block's own height ([`block_size_violation`]); the mempool and transaction gossip
//! ([`data_cap`]) admit a wrapped reprove only once the next block (the applied tip + 1, from
//! the reader the node registers with [`set_policy_tip_reader`]) is at or above the height,
//! and refuse it when no tip can be read (fail closed).

use crate::types::{Block, Signature, Transaction};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

/// Data cap of every transaction (unchanged from before B21).
pub const MAX_TX_DATA_BYTES: usize = 128 * 1024;

/// Data cap of a transaction to a large-input target (0x0131 or the membership mint) on a
/// TOK1B genesis: 960 KiB. A STARK membership proof is about 568 KB; the cap leaves room
/// for the call's ABI encoding and keeps one such transaction plus header inside a 1 MiB
/// block message.
pub const MAX_LARGE_TX_DATA_BYTES: usize = 960 * 1024;

/// Most bytes the transactions of one block may serialize to (bincode, as on the wire).
/// Equals the producer's `MAX_BLOCK_BYTES`; with the header and sidecars the block message
/// stays under the 1 MiB reassembly and decode caps.
pub const MAX_BLOCK_TX_BYTES: usize = 1_000_000;

/// The largest message a protocol 1.4 peer reassembles: 1 MiB, equal to
/// `citrate_network::fragment::MAX_REASSEMBLED_BYTES` and the inbound decode cap. This
/// crate cannot name the network crate; `core/network/tests/block_message_cap.rs` pins
/// the two equal.
pub const BLOCK_MESSAGE_CAP: usize = 1024 * 1024;

/// Bytes a block message adds around one block: the `NewBlock` tag (4), or a one-block
/// `Blocks` batch's tag and vector length (12). 64 leaves headroom; the network test
/// checks both messages against it.
pub const BLOCK_MESSAGE_ENVELOPE_BYTES: usize = 64;

/// Most bytes one block may serialize to on a TOK1B genesis (bincode, as on the wire,
/// counted by [`block_wire_size`]): the block message cap less its envelope.
pub const MAX_BLOCK_WIRE_BYTES: usize = BLOCK_MESSAGE_CAP - BLOCK_MESSAGE_ENVELOPE_BYTES;

// The transactions' cap plus room for the header, roots and sidecars of a produced block
// fits the whole-block cap (checked at compile time).
const _: () = assert!(MAX_BLOCK_TX_BYTES + 16 * 1024 <= MAX_BLOCK_WIRE_BYTES);

/// 0x0131 STARK_VERIFY.
pub const STARK_VERIFY: [u8; 20] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x31,
];

/// The TOK1B membership mint contract (MemberSBTv2 of the TOK1B block 0). Compiled per
/// genesis like [`crate::tok1b_hardening::TOK1B_HARDENED_GENESES`] and set at the genesis
/// cut from the final ceremony book ([`crate::tok1b_cut::MEMBERSHIP_MINT`]). Never guessed.
pub const TOK1B_MEMBERSHIP_MINT: Option<[u8; 20]> = Some(crate::tok1b_cut::MEMBERSHIP_MINT);

/// The TOK1B ERC-4337 v0.7 EntryPoint (block 0). Compiled per genesis and set at the genesis
/// cut from the final ceremony book, like [`TOK1B_MEMBERSHIP_MINT`]
/// ([`crate::tok1b_cut::ENTRY_POINT`]). Never guessed.
pub const TOK1B_ENTRY_POINT: Option<[u8; 20]> = Some(crate::tok1b_cut::ENTRY_POINT);

/// The membership mint this process applies the size rule to: a registered rehearsal's own
/// (only a rehearsal process registers one, with its opt-in), else the network cut's compiled
/// [`TOK1B_MEMBERSHIP_MINT`]. The rehearsal comes first: since the cut the compiled value is
/// always set, and a rehearsal devnet's block 0 has its own mint.
pub fn active_membership_mint() -> Option<[u8; 20]> {
    crate::tok1b_hardening::rehearsal_membership_mint().or(TOK1B_MEMBERSHIP_MINT)
}

/// The EntryPoint this process applies the wrapped-mint rule to, resolved as
/// [`active_membership_mint`].
pub fn active_entry_point() -> Option<[u8; 20]> {
    crate::tok1b_hardening::rehearsal_entry_point().or(TOK1B_ENTRY_POINT)
}

/// Bounds on the parts of a wrapped mint other than the mint itself (owner round 8 item 5):
/// the account-creating initCode (factory address + `createAccount` data, about 0.7 KB),
/// the paymaster data (Tok1bVerifyingPaymaster: 5,325 bytes) and the account signature (one
/// hybrid ML-DSA-65 + secp256k1 signer, about 5.6 KB ABI-encoded). Large bytes may only be
/// the mint's own input.
pub const MAX_WRAPPED_INIT_CODE_BYTES: usize = 4 * 1024;
pub const MAX_WRAPPED_PAYMASTER_DATA_BYTES: usize = 8 * 1024;
pub const MAX_WRAPPED_SIGNATURE_BYTES: usize = 16 * 1024;

const HANDLE_OPS: [u8; 4] = [0x76, 0x5e, 0x82, 0x7f]; // handleOps(PackedUserOperation[],address)
const EXECUTE: [u8; 4] = [0xb6, 0x1d, 0x27, 0xf6]; // PQAccount.execute(address,uint256,bytes)
const MINT_V2: [u8; 4] = [0x0c, 0x8e, 0x0e, 0x23]; // MemberSBTv2.mint(address,(bytes,bytes,bytes),address)
const REPROVE_V2: [u8; 4] = [0xc2, 0xf3, 0x97, 0xd9]; // MemberSBTv2.reprove(uint256,(bytes,bytes,bytes))

const UNSET: u64 = u64::MAX;

/// The process-wide height from which a wrapped reprove gets the large cap
/// ([`crate::hardening::GenesisActivations::membership_reprove_large_input`]), published by
/// `tok1b_hardening::init_for_genesis` from the genesis-keyed table. Unset by default.
static REPROVE_ACTIVATION: AtomicU64 = AtomicU64::new(UNSET);

/// Reads the applied chain tip height for the mempool / gossip policy. `None`: unreadable.
pub type PolicyTipReader = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

static POLICY_TIP: RwLock<Option<PolicyTipReader>> = RwLock::new(None);

/// Publish the process-wide re-proof activation height. `None` = not scheduled.
///
/// DANGER: a consensus parameter. `tok1b_hardening::init_for_genesis` publishes it from the
/// compiled genesis-keyed table; nothing else in a node may set it.
pub fn set_membership_reprove_activation(height: Option<u64>) {
    REPROVE_ACTIVATION.store(height.unwrap_or(UNSET), Ordering::SeqCst);
}

/// The process-wide re-proof activation height, if one is scheduled.
pub fn membership_reprove_activation() -> Option<u64> {
    match REPROVE_ACTIVATION.load(Ordering::SeqCst) {
        UNSET => None,
        h => Some(h),
    }
}

/// Whether a block at `height` admits a wrapped reprove under `activation` (pure). Block 0
/// is never judged; the boundary is inclusive.
pub fn reprove_active_at(activation: Option<u64>, height: u64) -> bool {
    match activation {
        Some(a) => height > 0 && height >= a,
        None => false,
    }
}

/// Register the applied-tip reader the mempool / gossip policy uses for the re-proof rule
/// (the node registers the same reader as its mempool's). Without one the policy refuses a
/// large wrapped reprove (fails closed).
pub fn set_policy_tip_reader(reader: PolicyTipReader) {
    match POLICY_TIP.write() {
        Ok(mut r) => *r = Some(reader),
        Err(p) => *p.into_inner() = Some(reader),
    }
}

/// The height of the next block the policy admits for: applied tip + 1. `None` when no
/// reader is registered or the tip cannot be read.
pub fn policy_next_height() -> Option<u64> {
    let reader = match POLICY_TIP.read() {
        Ok(r) => r.clone(),
        Err(p) => p.into_inner().clone(),
    }?;
    reader()?.checked_add(1)
}

/// Whether the mempool / gossip policy admits a large wrapped reprove now: the next block is
/// at or above the activation height. Unknown tip or no schedule: no (fails closed).
pub fn reprove_admitted_by_policy() -> bool {
    match policy_next_height() {
        Some(h) => reprove_active_at(membership_reprove_activation(), h),
        None => false,
    }
}

fn abi_word(d: &[u8], at: usize) -> Option<&[u8; 32]> {
    d.get(at..at.checked_add(32)?)?.try_into().ok()
}

/// A canonical ABI integer that fits a usize (upper bytes zero).
fn abi_uint(d: &[u8], at: usize) -> Option<usize> {
    let w = abi_word(d, at)?;
    let (hi, lo) = w.split_at(24);
    if hi.iter().any(|b| *b != 0) {
        return None;
    }
    usize::try_from(u64::from_be_bytes(lo.try_into().ok()?)).ok()
}

fn abi_addr(d: &[u8], at: usize) -> Option<[u8; 20]> {
    let w = abi_word(d, at)?;
    let (hi, lo) = w.split_at(12);
    if hi.iter().any(|b| *b != 0) {
        return None;
    }
    lo.try_into().ok()
}

/// A canonical ABI `bytes` tail at `at`: its data and the offset just past its zero padding.
fn abi_bytes(d: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let len = abi_uint(d, at)?;
    let start = at.checked_add(32)?;
    let end = start.checked_add(len)?;
    let padded = start.checked_add(len.div_ceil(32).checked_mul(32)?)?;
    let pad = d.get(end..padded)?;
    if pad.iter().any(|b| *b != 0) {
        return None;
    }
    Some((d.get(start..end)?, padded))
}

/// `PQAccount.execute(mint, 0, data)` with `data` a MemberSBTv2 membership proof call,
/// canonically encoded: a V2 `mint`, or with `reprove` a `reprove` (re-proof), on the same
/// mint contract. Exactly one call, value 0, the exact contract, nothing after the encoding.
fn is_execute_membership_proof(call: &[u8], mint: [u8; 20], reprove: bool) -> bool {
    let inner = || -> Option<bool> {
        if call.get(..4)? != EXECUTE {
            return Some(false);
        }
        // head after the selector: dest (4), value (36), offset of data (68), data tail (100)
        if abi_addr(call, 4)? != mint || abi_uint(call, 36)? != 0 || abi_uint(call, 68)? != 0x60 {
            return Some(false);
        }
        let (data, end) = abi_bytes(call, 100)?;
        let selector = data.get(..4)?;
        Some(end == call.len() && (selector == MINT_V2 || (reprove && selector == REPROVE_V2)))
    };
    inner().unwrap_or(false)
}

/// Whether `data` is `EntryPoint.handleOps([op], beneficiary)` (v0.7, canonical ABI, nothing
/// after it) whose ONE op calls `execute(mint, 0, mint(...))`, with initCode, paymasterAndData
/// and signature within their bounds. Owner round 8 item 5: under the bootstrap-only EOA rule
/// this is how a member's STARK mint reaches the chain. A wrapped reprove is not a wrapped
/// mint ([`is_wrapped_membership_proof`]).
pub fn is_wrapped_mint(data: &[u8], mint: [u8; 20]) -> bool {
    is_wrapped_membership_proof(data, mint, false)
}

/// [`is_wrapped_mint`], and with `reprove` (the re-proof rule is active at the height in
/// question) also the same wrap around ONE `execute(mint, 0, reprove(...))` on the same mint
/// contract, under the same bounds.
pub fn is_wrapped_membership_proof(data: &[u8], mint: [u8; 20], reprove: bool) -> bool {
    // Fixed layout up to the op tuple: selector (4), ops offset 0x40 (4), beneficiary (36),
    // ops length 1 (68), first element offset 0x20 (100), the tuple at 132.
    const T: usize = 132;
    let inner = || -> Option<bool> {
        if data.get(..4)? != HANDLE_OPS {
            return Some(false);
        }
        abi_addr(data, 36)?; // beneficiary
        if abi_uint(data, 4)? != 0x40 || abi_uint(data, 68)? != 1 || abi_uint(data, 100)? != 0x20 {
            return Some(false);
        }
        abi_addr(data, T)?; // sender
        abi_word(data, T.checked_add(32)?)?; // nonce
                                             // initCode, callData, paymasterAndData, signature: head slots 2, 3, 7, 8, tails in order.
        let parts: [(usize, usize); 4] = [
            (2, MAX_WRAPPED_INIT_CODE_BYTES),
            (3, usize::MAX),
            (7, MAX_WRAPPED_PAYMASTER_DATA_BYTES),
            (8, MAX_WRAPPED_SIGNATURE_BYTES),
        ];
        let mut cursor: usize = 9 * 32;
        let mut call: &[u8] = &[];
        for (slot, limit) in parts {
            if abi_uint(data, T.checked_add(slot.checked_mul(32)?)?)? != cursor {
                return Some(false);
            }
            let (bytes, end) = abi_bytes(data, T.checked_add(cursor)?)?;
            if bytes.len() > limit {
                return Some(false);
            }
            if slot == 3 {
                call = bytes;
            }
            cursor = end.checked_sub(T)?;
        }
        Some(
            T.checked_add(cursor)? == data.len()
                && is_execute_membership_proof(call, mint, reprove),
        )
    };
    inner().unwrap_or(false)
}

/// The 20-byte EVM address a transaction calls, if `to` is an EVM-shaped address (the
/// 32-byte `PublicKey` holds it in bytes 0..20 with bytes 20..32 zero).
pub fn evm_to(tx: &Transaction) -> Option<[u8; 20]> {
    let to = tx.to.as_ref()?.as_bytes();
    let (addr, rest) = to.split_at(20);
    if rest.iter().any(|b| *b != 0) {
        return None;
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(addr);
    Some(out)
}

/// Whether `tx` calls a large-input target, given the genesis' mint contract, under the
/// mempool / gossip policy (a wrapped reprove counts once [`reprove_admitted_by_policy`]).
pub fn is_large_target_with(tx: &Transaction, mint: Option<[u8; 20]>) -> bool {
    let ep = active_entry_point();
    is_large_target_full(tx, mint, ep, false)
        || (is_large_target_full(tx, mint, ep, true) && reprove_admitted_by_policy())
}

/// [`is_large_target_with`] with the EntryPoint and the re-proof rule given explicitly:
/// 0x0131, the mint contract, or the EntryPoint carrying exactly one wrapped mint (with
/// `reprove`, or one wrapped reprove: [`is_wrapped_membership_proof`]).
pub fn is_large_target_full(
    tx: &Transaction,
    mint: Option<[u8; 20]>,
    entry_point: Option<[u8; 20]>,
    reprove: bool,
) -> bool {
    match evm_to(tx) {
        Some(a) if a == STARK_VERIFY || mint == Some(a) => true,
        Some(a) => match (entry_point, mint) {
            (Some(ep), Some(m)) if a == ep => is_wrapped_membership_proof(&tx.data, m, reprove),
            _ => false,
        },
        None => false,
    }
}

/// Data cap for `tx` given whether the TOK1B rules are active and the mint contract, under
/// the mempool / gossip policy (see [`data_cap`]).
pub fn data_cap_with(tx: &Transaction, tok1b: bool, mint: Option<[u8; 20]>) -> usize {
    let ep = active_entry_point();
    let cap = data_cap_full(tx, tok1b, mint, ep, false);
    // Only a transaction over the normal cap that the re-proof rule would lift is parsed again
    // and consults the tip reader; for every other one the normal cap decides the same way.
    if cap < MAX_LARGE_TX_DATA_BYTES
        && tx.data.len() > cap
        && data_cap_full(tx, tok1b, mint, ep, true) == MAX_LARGE_TX_DATA_BYTES
        && reprove_admitted_by_policy()
    {
        return MAX_LARGE_TX_DATA_BYTES;
    }
    cap
}

/// [`data_cap_with`] with the EntryPoint and the re-proof rule given explicitly.
pub fn data_cap_full(
    tx: &Transaction,
    tok1b: bool,
    mint: Option<[u8; 20]>,
    entry_point: Option<[u8; 20]>,
    reprove: bool,
) -> usize {
    if tok1b && is_large_target_full(tx, mint, entry_point, reprove) {
        MAX_LARGE_TX_DATA_BYTES
    } else {
        MAX_TX_DATA_BYTES
    }
}

/// Data cap for `tx` on this node's genesis: the mempool and transaction gossip policy. A
/// wrapped reprove gets the large cap only once the next block is at or above the re-proof
/// activation height ([`reprove_admitted_by_policy`]), so the pool never holds what the
/// block rule at that height refuses.
pub fn data_cap(tx: &Transaction) -> usize {
    data_cap_with(
        tx,
        crate::tok1b_hardening::active(),
        active_membership_mint(),
    )
}

/// Serialized (wire) size of `tx`; `usize::MAX` if it cannot be sized (never fits).
pub fn wire_size(tx: &Transaction) -> usize {
    bincode::serialized_size(tx)
        .ok()
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(usize::MAX)
}

/// Serialized (wire) size of `block`, counting the equivocation vote as present even when
/// it is absent. The vote is a signature over the block hash, not inside it, so a relay
/// can attach one to a block that had none; counting it always means that can never take
/// a valid block over [`MAX_BLOCK_WIRE_BYTES`]. Every other field is fixed by the block
/// hash on a hardened chain. `usize::MAX` if the block cannot be sized (never fits).
pub fn block_wire_size(block: &Block) -> usize {
    let size = |n: Result<u64, bincode::Error>| {
        n.ok()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(usize::MAX)
    };
    let n = size(bincode::serialized_size(block));
    if block.equivocation_vote.is_some() {
        return n;
    }
    let with = size(bincode::serialized_size(&Some(Signature::new([0u8; 64]))));
    let without = size(bincode::serialized_size(&None::<Signature>));
    n.saturating_add(with.saturating_sub(without))
}

/// The TOK1B whole-block rule: the serialized block ([`block_wire_size`]) is at most
/// [`MAX_BLOCK_WIRE_BYTES`]. Off TOK1B (`tok1b` false) there is no such rule. Block 0 is
/// exempt: every node builds it locally from the genesis profile (it may embed models)
/// and it is never needed as a block message.
pub fn block_wire_violation_at(block: &Block, tok1b: bool) -> Result<(), String> {
    if !tok1b || block.header.height == 0 {
        return Ok(());
    }
    let n = block_wire_size(block);
    if n > MAX_BLOCK_WIRE_BYTES {
        return Err(format!(
            "block {} serializes to {n} bytes; the cap is {MAX_BLOCK_WIRE_BYTES} (one block message)",
            block.header.block_hash
        ));
    }
    Ok(())
}

/// Genesis-cut check: on a TOK1B genesis the membership mint must be set and be a
/// contract in block 0. `code_len_at` returns the code length of an address in the
/// block-0 state (0 for an account without code). The genesis builder runs it over the
/// state it built (GenesisCheck); [`check_compiled_membership_mint`] runs it on the
/// compiled constant.
pub fn check_membership_mint_in_genesis(
    mint: Option<[u8; 20]>,
    code_len_at: impl Fn(&[u8; 20]) -> usize,
) -> Result<(), String> {
    let Some(mint) = mint else {
        return Err(
            "TOK1B_MEMBERSHIP_MINT is unset; set it at the genesis cut from the final book"
                .to_string(),
        );
    };
    if code_len_at(&mint) == 0 {
        return Err(format!(
            "TOK1B_MEMBERSHIP_MINT 0x{} has no code in block 0",
            hex::encode(mint)
        ));
    }
    Ok(())
}

/// [`check_membership_mint_in_genesis`] for the compiled [`TOK1B_MEMBERSHIP_MINT`].
pub fn check_compiled_membership_mint(
    code_len_at: impl Fn(&[u8; 20]) -> usize,
) -> Result<(), String> {
    check_membership_mint_in_genesis(TOK1B_MEMBERSHIP_MINT, code_len_at)
}

/// Genesis-cut check for [`TOK1B_ENTRY_POINT`], like [`check_membership_mint_in_genesis`].
pub fn check_entry_point_in_genesis(
    entry_point: Option<[u8; 20]>,
    code_len_at: impl Fn(&[u8; 20]) -> usize,
) -> Result<(), String> {
    let Some(ep) = entry_point else {
        return Err(
            "TOK1B_ENTRY_POINT is unset; set it at the genesis cut from the final book".to_string(),
        );
    };
    if code_len_at(&ep) == 0 {
        return Err(format!(
            "TOK1B_ENTRY_POINT 0x{} has no code in block 0",
            hex::encode(ep)
        ));
    }
    Ok(())
}

/// [`check_entry_point_in_genesis`] for the compiled [`TOK1B_ENTRY_POINT`].
pub fn check_compiled_entry_point(code_len_at: impl Fn(&[u8; 20]) -> usize) -> Result<(), String> {
    check_entry_point_in_genesis(TOK1B_ENTRY_POINT, code_len_at)
}

/// The TOK1B size rules over the transactions of a block at `height`: each within its data
/// cap, all together within [`MAX_BLOCK_TX_BYTES`]. A wrapped reprove gets the large cap
/// from the re-proof activation height ([`membership_reprove_activation`]). `Err` names the
/// first violation.
pub fn block_size_violation(
    txs: &[Transaction],
    mint: Option<[u8; 20]>,
    height: u64,
) -> Result<(), String> {
    block_size_violation_full(
        txs,
        mint,
        active_entry_point(),
        reprove_active_at(membership_reprove_activation(), height),
    )
}

/// [`block_size_violation`] with the EntryPoint and the re-proof rule given explicitly.
pub fn block_size_violation_full(
    txs: &[Transaction],
    mint: Option<[u8; 20]>,
    entry_point: Option<[u8; 20]>,
    reprove: bool,
) -> Result<(), String> {
    let mut bytes: usize = 0;
    for (i, tx) in txs.iter().enumerate() {
        let cap = data_cap_full(tx, true, mint, entry_point, reprove);
        if tx.data.len() > cap {
            return Err(format!(
                "tx #{i} ({}): data is {} bytes; its cap is {cap}",
                tx.hash,
                tx.data.len()
            ));
        }
        bytes = bytes.saturating_add(wire_size(tx));
        if bytes > MAX_BLOCK_TX_BYTES {
            return Err(format!(
                "tx #{i} ({}): block transactions serialize to over {MAX_BLOCK_TX_BYTES} bytes",
                tx.hash
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Hash, PublicKey};

    fn evm(addr: [u8; 20]) -> PublicKey {
        let mut k = [0u8; 32];
        k[..20].copy_from_slice(&addr);
        PublicKey::new(k)
    }

    fn tx(h: u8, to: Option<PublicKey>, data: usize) -> Transaction {
        Transaction {
            hash: Hash::new([h; 32]),
            from: PublicKey::new([h; 32]),
            to,
            data: vec![0xAB; data],
            ..Default::default()
        }
    }

    const MINT: [u8; 20] = [0x5B; 20];

    #[test]
    fn caps_by_target_and_genesis() {
        let to_verify = tx(1, Some(evm(STARK_VERIFY)), 0);
        let to_mint = tx(2, Some(evm(MINT)), 0);
        let other = tx(3, Some(evm([0x11; 20])), 0);
        let create = tx(4, None, 0);
        let mut native = [0x77u8; 32];
        native[..20].copy_from_slice(&STARK_VERIFY);
        let native_like = tx(5, Some(PublicKey::new(native)), 0);
        // TOK1B, mint known.
        assert_eq!(
            data_cap_with(&to_verify, true, Some(MINT)),
            MAX_LARGE_TX_DATA_BYTES
        );
        assert_eq!(
            data_cap_with(&to_mint, true, Some(MINT)),
            MAX_LARGE_TX_DATA_BYTES
        );
        assert_eq!(data_cap_with(&other, true, Some(MINT)), MAX_TX_DATA_BYTES);
        assert_eq!(data_cap_with(&create, true, Some(MINT)), MAX_TX_DATA_BYTES);
        assert_eq!(
            data_cap_with(&native_like, true, Some(MINT)),
            MAX_TX_DATA_BYTES,
            "non-EVM `to` with 0x0131 prefix"
        );
        // TOK1B, mint not yet fixed: only direct 0x0131 calls are large.
        assert_eq!(data_cap_with(&to_mint, true, None), MAX_TX_DATA_BYTES);
        assert_eq!(
            data_cap_with(&to_verify, true, None),
            MAX_LARGE_TX_DATA_BYTES
        );
        // Off TOK1B: everything stays 128 KiB.
        assert_eq!(
            data_cap_with(&to_verify, false, Some(MINT)),
            MAX_TX_DATA_BYTES
        );
        assert_eq!(
            data_cap_with(&to_mint, false, Some(MINT)),
            MAX_TX_DATA_BYTES
        );
    }

    #[test]
    fn block_rule_bounds_each_tx_and_the_total() {
        let mint = Some(MINT);
        let proof_tx = tx(1, Some(evm(MINT)), 568 * 1024);
        assert!(block_size_violation(std::slice::from_ref(&proof_tx), mint, 1).is_ok());
        // Exactly at the large cap is fine; one byte over is not.
        assert!(block_size_violation(
            &[tx(2, Some(evm(STARK_VERIFY)), MAX_LARGE_TX_DATA_BYTES)],
            mint,
            1
        )
        .is_ok());
        assert!(block_size_violation(
            &[tx(3, Some(evm(STARK_VERIFY)), MAX_LARGE_TX_DATA_BYTES + 1)],
            mint,
            1
        )
        .is_err());
        // A non-target transaction keeps 128 KiB.
        assert!(
            block_size_violation(&[tx(4, Some(evm([0x11; 20])), MAX_TX_DATA_BYTES)], mint, 1)
                .is_ok()
        );
        assert!(block_size_violation(
            &[tx(5, Some(evm([0x11; 20])), MAX_TX_DATA_BYTES + 1)],
            mint,
            1
        )
        .is_err());
        // Two proof-sized transactions exceed the block bytes.
        let two = vec![proof_tx.clone(), tx(6, Some(evm(MINT)), 568 * 1024)];
        let e = block_size_violation(&two, mint, 1).unwrap_err();
        assert!(e.contains("serialize"), "{e}");
        // One large plus small ones up to the cap is fine; the wire size counts headers.
        let mut many = vec![tx(7, Some(evm(STARK_VERIFY)), 900_000)];
        let room = MAX_BLOCK_TX_BYTES - wire_size(&many[0]);
        let small = tx(8, Some(evm([0x22; 20])), 1_000);
        let fit = room / wire_size(&small);
        for i in 0..fit {
            let mut t = small.clone();
            t.hash = Hash::new([(i % 250) as u8 + 1; 32]);
            many.push(t);
        }
        assert!(block_size_violation(&many, mint, 1).is_ok());
        many.push(small);
        assert!(block_size_violation(&many, mint, 1).is_err());
    }

    #[test]
    fn wire_size_is_the_bincode_size() {
        let t = tx(9, Some(evm(MINT)), 1234);
        assert_eq!(wire_size(&t), bincode::serialize(&t).unwrap().len());
        assert!(wire_size(&t) > 1234);
    }

    // ---- Whole-block wire size (REVIEWER-3 on #627) ----

    /// A block whose transactions sit at the block tx-bytes cap.
    fn full_block() -> crate::types::Block {
        let mut txs = vec![tx(1, Some(evm(STARK_VERIFY)), 900_000)];
        let small = tx(2, Some(evm([0x22; 20])), 1_000);
        let mut used: usize = wire_size(&txs[0]);
        let mut i: u32 = 0;
        while used + wire_size(&small) <= MAX_BLOCK_TX_BYTES {
            let mut t = small.clone();
            let mut h = [0u8; 32];
            h[..4].copy_from_slice(&i.to_le_bytes());
            h[31] = 0xEE;
            t.hash = Hash::new(h);
            used += wire_size(&t);
            txs.push(t);
            i += 1;
        }
        assert!(block_size_violation(&txs, None, 1).is_ok());
        crate::types::BlockBuilder::new()
            .height(1)
            .transactions(txs)
            .build_unhashed()
    }

    #[test]
    fn a_block_at_the_tx_cap_with_canonical_fields_fits_the_message() {
        let b = full_block();
        assert!(block_wire_size(&b) <= MAX_BLOCK_WIRE_BYTES);
        assert!(block_wire_violation_at(&b, true).is_ok());
    }

    #[test]
    fn non_tx_fields_that_push_a_block_over_the_cap_are_rejected() {
        let mut b = full_block();
        // Valid transactions, but the sidecars take the block past one message.
        let room = MAX_BLOCK_WIRE_BYTES - block_wire_size(&b);
        let floats = room / 4 + 1;
        b.learning_embedding = Some(vec![0.5f32; floats]);
        assert!(block_size_violation(&b.transactions, None, 1).is_ok());
        assert!(block_wire_size(&b) > MAX_BLOCK_WIRE_BYTES);
        let e = block_wire_violation_at(&b, true).unwrap_err();
        assert!(e.contains("serializes"), "{e}");
        // Off TOK1B nothing about consensus changes.
        assert!(block_wire_violation_at(&b, false).is_ok());
        // Block 0 is built locally from the profile and never sent: exempt.
        let mut g = b.clone();
        g.header.height = 0;
        assert!(block_wire_violation_at(&g, true).is_ok());
        // The same for header bytes (merge parents) and the other sidecar.
        let mut b = full_block();
        b.header.merge_parent_hashes = vec![Hash::new([7; 32]); room / 32 + 1];
        assert!(block_wire_violation_at(&b, true).is_err());
        let mut b = full_block();
        b.learning_confidence = Some(vec![0.25f32; room / 4 + 1]);
        assert!(block_wire_violation_at(&b, true).is_err());
    }

    #[test]
    fn the_equivocation_vote_is_counted_even_when_absent() {
        // The vote is a signature over the hash, so a relay can attach one; the rule
        // counts it as present so that cannot take a valid block over the cap.
        let mut b = full_block();
        b.equivocation_vote = None;
        let without = block_wire_size(&b);
        b.equivocation_vote = Some(crate::types::Signature::new([9; 64]));
        assert_eq!(block_wire_size(&b), without);
        assert_eq!(
            without,
            usize::try_from(bincode::serialized_size(&b).unwrap()).unwrap()
        );
    }

    #[test]
    fn the_block_cap_leaves_room_for_the_message_envelope() {
        assert_eq!(BLOCK_MESSAGE_CAP, 1024 * 1024);
        const { assert!(MAX_BLOCK_WIRE_BYTES + BLOCK_MESSAGE_ENVELOPE_BYTES <= BLOCK_MESSAGE_CAP) };
        // Transactions at their cap plus a producer's header and roots fit.
        const { assert!(MAX_BLOCK_TX_BYTES + 16 * 1024 <= MAX_BLOCK_WIRE_BYTES) };
    }

    // ---- Membership mint in block 0 (genesis-cut check) ----

    fn genesis_code(
        entries: &[([u8; 20], &[u8])],
    ) -> std::collections::BTreeMap<[u8; 20], Vec<u8>> {
        entries.iter().map(|(a, c)| (*a, c.to_vec())).collect()
    }

    #[test]
    fn the_mint_must_have_code_in_block_0() {
        let state = genesis_code(&[(MINT, &[0x60, 0x80, 0x60, 0x40]), ([0x33; 20], &[0x00])]);
        let code_at = |a: &[u8; 20]| state.get(a).map(|c| c.len()).unwrap_or(0);
        assert!(check_membership_mint_in_genesis(Some(MINT), code_at).is_ok());
        // No code at the compiled address: the cut is wrong.
        let e = check_membership_mint_in_genesis(Some([0x44; 20]), code_at).unwrap_err();
        assert!(e.contains("no code"), "{e}");
        // An empty account (code length 0) is not a contract.
        let empty = genesis_code(&[(MINT, &[])]);
        assert!(
            check_membership_mint_in_genesis(Some(MINT), |a: &[u8; 20]| empty
                .get(a)
                .map(|c| c.len())
                .unwrap_or(0))
            .is_err()
        );
        // Unset: a TOK1B genesis cannot be cut.
        let e = check_membership_mint_in_genesis(None, code_at).unwrap_err();
        assert!(e.contains("unset"), "{e}");
    }

    #[test]
    fn the_compiled_mint_is_checked_against_a_genesis() {
        // Until the cut sets TOK1B_MEMBERSHIP_MINT, every TOK1B genesis fails the check.
        let state = genesis_code(&[(MINT, &[0x60])]);
        assert!(check_compiled_membership_mint(|a: &[u8; 20]| state
            .get(a)
            .map(|c| c.len())
            .unwrap_or(0))
        .is_err());
    }

    #[test]
    fn mint_constant_is_the_network_cut_value() {
        // Set at the TOK1B genesis cut from the final book (never guessed).
        assert_eq!(
            TOK1B_MEMBERSHIP_MINT,
            Some(crate::tok1b_cut::MEMBERSHIP_MINT)
        );
    }
}

/// Owner round 8 item 5 (STARK minting in the soak) + the bootstrap-only EOA rule (round 3
/// item 1): a member mints from its hybrid PQAccount, so the mint reaches the chain inside an
/// ERC-4337 `EntryPoint.handleOps` transaction, not as a call to the mint contract. These
/// tests pin when such a transaction gets the large-input cap.
#[cfg(test)]
mod wrapped_mint_tests {
    use super::*;
    use crate::types::{Hash, PublicKey};

    const EP: [u8; 20] = [0xE7; 20];
    const MINT: [u8; 20] = [0x5B; 20];

    fn evm(addr: [u8; 20]) -> PublicKey {
        let mut k = [0u8; 32];
        k[..20].copy_from_slice(&addr);
        PublicKey::new(k)
    }

    fn w(n: usize) -> [u8; 32] {
        let mut x = [0u8; 32];
        x[24..].copy_from_slice(&(n as u64).to_be_bytes());
        x
    }

    fn addr_word(a: [u8; 20]) -> [u8; 32] {
        let mut x = [0u8; 32];
        x[12..].copy_from_slice(&a);
        x
    }

    fn tail(b: &[u8]) -> Vec<u8> {
        let mut out = w(b.len()).to_vec();
        out.extend_from_slice(b);
        out.resize(32 + b.len().div_ceil(32) * 32, 0);
        out
    }

    /// `PQAccount.execute(dest, value, data)`.
    fn execute(dest: [u8; 20], value: usize, data: &[u8]) -> Vec<u8> {
        let mut out = vec![0xb6, 0x1d, 0x27, 0xf6];
        out.extend_from_slice(&addr_word(dest));
        out.extend_from_slice(&w(value));
        out.extend_from_slice(&w(0x60));
        out.extend_from_slice(&tail(data));
        out
    }

    /// `MemberSBTv2.mint(...)` calldata stand-in: the selector and `n` proof-sized bytes.
    fn mint_data(n: usize) -> Vec<u8> {
        let mut d = vec![0x0c, 0x8e, 0x0e, 0x23];
        d.resize(4 + n, 0xAB);
        d
    }

    /// One packed op tuple (canonical ABI).
    fn op(init: &[u8], call: &[u8], pm: &[u8], sig: &[u8]) -> Vec<u8> {
        let tails = [tail(init), tail(call), tail(pm), tail(sig)];
        let mut off = 9 * 32;
        let mut offs = vec![];
        for t in &tails {
            offs.push(off);
            off += t.len();
        }
        let mut out = vec![];
        out.extend_from_slice(&addr_word([0xAC; 20])); // sender
        out.extend_from_slice(&w(1)); // nonce
        out.extend_from_slice(&w(offs[0]));
        out.extend_from_slice(&w(offs[1]));
        out.extend_from_slice(&[0x11; 32]); // accountGasLimits
        out.extend_from_slice(&w(90_000)); // preVerificationGas
        out.extend_from_slice(&[0x22; 32]); // gasFees
        out.extend_from_slice(&w(offs[2]));
        out.extend_from_slice(&w(offs[3]));
        for t in &tails {
            out.extend_from_slice(t);
        }
        out
    }

    /// `EntryPoint.handleOps(ops, beneficiary)` (v0.7, selector 0x765e827f).
    fn handle_ops(ops: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0x76, 0x5e, 0x82, 0x7f];
        out.extend_from_slice(&w(0x40));
        out.extend_from_slice(&addr_word([0xBE; 20]));
        out.extend_from_slice(&w(ops.len()));
        let mut off = 32 * ops.len();
        for o in ops {
            out.extend_from_slice(&w(off));
            off += o.len();
        }
        for o in ops {
            out.extend_from_slice(o);
        }
        out
    }

    fn mint_op(proof: usize) -> Vec<u8> {
        op(
            &[],
            &execute(MINT, 0, &mint_data(proof)),
            &[0x9A; 5325],
            &[0x51; 5400],
        )
    }

    fn tx_to(to: [u8; 20], data: Vec<u8>) -> Transaction {
        Transaction {
            hash: Hash::new([1; 32]),
            from: PublicKey::new([2; 32]),
            to: Some(evm(to)),
            data,
            ..Default::default()
        }
    }

    #[test]
    fn a_handle_ops_mint_from_a_pq_account_gets_the_large_cap() {
        let t = tx_to(EP, handle_ops(&[mint_op(622_038)]));
        assert!(t.data.len() > MAX_TX_DATA_BYTES && t.data.len() < MAX_LARGE_TX_DATA_BYTES);
        assert!(is_wrapped_mint(&t.data, MINT));
        assert_eq!(
            data_cap_full(&t, true, Some(MINT), Some(EP), false),
            MAX_LARGE_TX_DATA_BYTES
        );
        assert!(
            block_size_violation_full(std::slice::from_ref(&t), Some(MINT), Some(EP), false)
                .is_ok()
        );
        // The first op of a new member also deploys its account (small initCode).
        let first = op(
            &[0xFA; 20 + 600],
            &execute(MINT, 0, &mint_data(622_038)),
            &[0x9A; 5325],
            &[0x51; 5400],
        );
        assert!(is_wrapped_mint(&handle_ops(&[first]), MINT));
    }

    #[test]
    fn anything_else_through_the_entry_point_keeps_the_normal_cap() {
        let cap =
            |data: Vec<u8>| data_cap_full(&tx_to(EP, data), true, Some(MINT), Some(EP), false);
        // another target, value, another selector inside, a non-execute account call
        assert_eq!(
            cap(handle_ops(&[op(
                &[],
                &execute([0x33; 20], 0, &mint_data(1000)),
                &[1; 10],
                &[2; 10]
            )])),
            MAX_TX_DATA_BYTES
        );
        assert_eq!(
            cap(handle_ops(&[op(
                &[],
                &execute(MINT, 1, &mint_data(1000)),
                &[1; 10],
                &[2; 10]
            )])),
            MAX_TX_DATA_BYTES
        );
        let mut other_sel = mint_data(1000);
        other_sel[0] = 0xcf;
        assert_eq!(
            cap(handle_ops(&[op(
                &[],
                &execute(MINT, 0, &other_sel),
                &[1; 10],
                &[2; 10]
            )])),
            MAX_TX_DATA_BYTES
        );
        let mut not_execute = execute(MINT, 0, &mint_data(1000));
        not_execute[0] = 0x00;
        assert_eq!(
            cap(handle_ops(&[op(&[], &not_execute, &[1; 10], &[2; 10])])),
            MAX_TX_DATA_BYTES
        );
        // two ops, zero ops
        assert_eq!(
            cap(handle_ops(&[mint_op(1000), mint_op(1000)])),
            MAX_TX_DATA_BYTES
        );
        assert_eq!(cap(handle_ops(&[])), MAX_TX_DATA_BYTES);
        // large bytes outside the mint: initCode, paymasterAndData or signature over their bounds
        assert_eq!(
            cap(handle_ops(&[op(
                &[0xFA; 300_000],
                &execute(MINT, 0, &mint_data(10)),
                &[1; 10],
                &[2; 10]
            )])),
            MAX_TX_DATA_BYTES
        );
        assert_eq!(
            cap(handle_ops(&[op(
                &[],
                &execute(MINT, 0, &mint_data(10)),
                &[1; 300_000],
                &[2; 10]
            )])),
            MAX_TX_DATA_BYTES
        );
        assert_eq!(
            cap(handle_ops(&[op(
                &[],
                &execute(MINT, 0, &mint_data(10)),
                &[1; 10],
                &[2; 300_000]
            )])),
            MAX_TX_DATA_BYTES
        );
        // trailing bytes after the canonical encoding, or a non-canonical offset
        let mut junk = handle_ops(&[mint_op(1000)]);
        junk.extend_from_slice(&[0u8; 400_000]);
        assert_eq!(cap(junk), MAX_TX_DATA_BYTES);
        let mut skew = handle_ops(&[mint_op(1000)]);
        skew[4 + 31] = 0x60;
        assert_eq!(cap(skew), MAX_TX_DATA_BYTES);
        let mut inner_junk = execute(MINT, 0, &mint_data(1000));
        inner_junk.extend_from_slice(&[0u8; 64]);
        assert_eq!(
            cap(handle_ops(&[op(&[], &inner_junk, &[1; 10], &[2; 10])])),
            MAX_TX_DATA_BYTES
        );
        // truncated
        let full = handle_ops(&[mint_op(1000)]);
        for n in [0, 3, 4, 40, 100, full.len() - 1] {
            assert_eq!(
                cap(full[..n].to_vec()),
                MAX_TX_DATA_BYTES,
                "truncated at {n}"
            );
        }
    }

    #[test]
    fn the_wrap_counts_only_at_the_compiled_entry_point_on_tok1b() {
        let data = handle_ops(&[mint_op(622_038)]);
        // another address, no entry point / mint compiled yet, or off TOK1B
        assert_eq!(
            data_cap_full(
                &tx_to([0x44; 20], data.clone()),
                true,
                Some(MINT),
                Some(EP),
                false
            ),
            MAX_TX_DATA_BYTES
        );
        assert_eq!(
            data_cap_full(&tx_to(EP, data.clone()), true, Some(MINT), None, false),
            MAX_TX_DATA_BYTES
        );
        assert_eq!(
            data_cap_full(&tx_to(EP, data.clone()), true, None, Some(EP), false),
            MAX_TX_DATA_BYTES
        );
        assert_eq!(
            data_cap_full(&tx_to(EP, data.clone()), false, Some(MINT), Some(EP), false),
            MAX_TX_DATA_BYTES
        );
        // the existing direct targets are unchanged
        assert_eq!(
            data_cap_full(
                &tx_to(STARK_VERIFY, data.clone()),
                true,
                Some(MINT),
                Some(EP),
                false
            ),
            MAX_LARGE_TX_DATA_BYTES
        );
        assert_eq!(
            data_cap_full(&tx_to(MINT, data), true, Some(MINT), Some(EP), false),
            MAX_LARGE_TX_DATA_BYTES
        );
    }

    /// Shared vectors (citrate-bundler gate#19 loads the same file): name, calldata, verdict.
    fn shared_vectors() -> Vec<(&'static str, Vec<u8>, bool)> {
        let pm = [0x9A; 64];
        let sig = [0x51; 64];
        let small = |init: &[u8], call: Vec<u8>, pm: &[u8], sig: &[u8]| {
            handle_ops(&[op(init, &call, pm, sig)])
        };
        let mut trailing = small(&[], execute(MINT, 0, &mint_data(1000)), &pm, &sig);
        trailing.extend_from_slice(&[0u8; 64]);
        let mut skew = small(&[], execute(MINT, 0, &mint_data(1000)), &pm, &sig);
        skew[4 + 31] = 0x60;
        // A 63-byte signature leaves one padding byte at the very end of the encoding.
        let mut dirty_pad = small(&[], execute(MINT, 0, &mint_data(1000)), &pm, &[0x51; 63]);
        let last = dirty_pad.len() - 1;
        dirty_pad[last] = 1; // a non-zero padding byte after the signature
        let mut inner_junk = execute(MINT, 0, &mint_data(1000));
        inner_junk.extend_from_slice(&[0u8; 32]);
        vec![
            (
                "canonical-mint",
                small(&[], execute(MINT, 0, &mint_data(1000)), &pm, &sig),
                true,
            ),
            (
                "deploy-and-mint",
                small(&[0xFA; 620], execute(MINT, 0, &mint_data(1000)), &pm, &sig),
                true,
            ),
            (
                "init-code-at-bound",
                small(
                    &[0xFA; MAX_WRAPPED_INIT_CODE_BYTES],
                    execute(MINT, 0, &mint_data(10)),
                    &pm,
                    &sig,
                ),
                true,
            ),
            (
                "init-code-over-bound",
                small(
                    &[0xFA; MAX_WRAPPED_INIT_CODE_BYTES + 1],
                    execute(MINT, 0, &mint_data(10)),
                    &pm,
                    &sig,
                ),
                false,
            ),
            (
                "paymaster-data-over-bound",
                small(
                    &[],
                    execute(MINT, 0, &mint_data(10)),
                    &[1; MAX_WRAPPED_PAYMASTER_DATA_BYTES + 1],
                    &sig,
                ),
                false,
            ),
            (
                "signature-over-bound",
                small(
                    &[],
                    execute(MINT, 0, &mint_data(10)),
                    &pm,
                    &[2; MAX_WRAPPED_SIGNATURE_BYTES + 1],
                ),
                false,
            ),
            (
                "other-target",
                small(&[], execute([0x33; 20], 0, &mint_data(1000)), &pm, &sig),
                false,
            ),
            (
                "value",
                small(&[], execute(MINT, 1, &mint_data(1000)), &pm, &sig),
                false,
            ),
            (
                "other-selector",
                small(
                    &[],
                    execute(MINT, 0, &[0xcf, 0x0c, 0x16, 0xa7, 0, 0]),
                    &pm,
                    &sig,
                ),
                false,
            ),
            (
                "two-ops",
                handle_ops(&[
                    op(&[], &execute(MINT, 0, &mint_data(10)), &pm, &sig),
                    op(&[], &execute(MINT, 0, &mint_data(10)), &pm, &sig),
                ]),
                false,
            ),
            ("trailing-bytes", trailing, false),
            ("skewed-offset", skew, false),
            (
                "canonical-short-signature",
                small(&[], execute(MINT, 0, &mint_data(1000)), &pm, &[0x51; 63]),
                true,
            ),
            ("dirty-padding", dirty_pad, false),
            (
                "execute-trailing-bytes",
                small(&[], inner_junk, &pm, &sig),
                false,
            ),
        ]
    }

    const VECTORS: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/wrapped_mint_v1.json"
    );

    fn vectors_json() -> String {
        let cases: Vec<serde_json::Value> = shared_vectors()
            .into_iter()
            .map(|(n, d, v)| serde_json::json!({"name": n, "data": format!("0x{}", hex::encode(d)), "wrapped": v}))
            .collect();
        serde_json::to_string_pretty(&serde_json::json!({
            "_comment": "B21 / owner round 8 item 5: EntryPoint.handleOps calldata and whether it is a PQAccount-wrapped membership mint (tx_size::is_wrapped_mint). Shared with citrate-bundler's gate.",
            "mint": format!("0x{}", hex::encode(MINT)),
            "maxInitCode": MAX_WRAPPED_INIT_CODE_BYTES,
            "maxPaymasterData": MAX_WRAPPED_PAYMASTER_DATA_BYTES,
            "maxSignature": MAX_WRAPPED_SIGNATURE_BYTES,
            "maxTxData": MAX_TX_DATA_BYTES,
            "maxLargeTxData": MAX_LARGE_TX_DATA_BYTES,
            "cases": cases,
        }))
        .unwrap_or_default()
            + "\n"
    }

    #[test]
    fn shared_vectors_hold_and_match_the_committed_file() {
        for (name, data, want) in shared_vectors() {
            assert_eq!(is_wrapped_mint(&data, MINT), want, "{name}");
        }
        let committed = std::fs::read_to_string(VECTORS).expect("tests/vectors/wrapped_mint_v1.json (write it with --ignored write_wrapped_mint_vectors)");
        assert_eq!(
            committed,
            vectors_json(),
            "the committed vectors drifted from the code"
        );
    }

    #[test]
    #[ignore = "writes tests/vectors/wrapped_mint_v1.json"]
    fn write_wrapped_mint_vectors() {
        std::fs::write(VECTORS, vectors_json()).expect("write vectors");
    }

    // ---- Re-proof (owner decision 2026-12-20, "consensus fix in rc.3") ----

    /// `MemberSBTv2.reprove(tokenId, proof)` calldata stand-in: the selector and `n` bytes.
    fn reprove_data(n: usize) -> Vec<u8> {
        let mut d = vec![0xc2, 0xf3, 0x97, 0xd9];
        d.resize(4 + n, 0xAB);
        d
    }

    fn reprove_op(proof: usize) -> Vec<u8> {
        op(
            &[],
            &execute(MINT, 0, &reprove_data(proof)),
            &[0x9A; 5325],
            &[0x51; 5400],
        )
    }

    #[test]
    fn a_wrapped_reprove_gets_the_large_cap_only_with_the_rule() {
        let t = tx_to(EP, handle_ops(&[reprove_op(622_038)]));
        assert!(t.data.len() > MAX_TX_DATA_BYTES && t.data.len() < MAX_LARGE_TX_DATA_BYTES);
        // Never a wrapped MINT: the shared mint vectors and every earlier caller are unchanged.
        assert!(!is_wrapped_mint(&t.data, MINT));
        assert!(!is_wrapped_membership_proof(&t.data, MINT, false));
        assert!(is_wrapped_membership_proof(&t.data, MINT, true));
        // Before the activation height: over the cap (class A), as in every earlier release.
        assert_eq!(
            data_cap_full(&t, true, Some(MINT), Some(EP), false),
            MAX_TX_DATA_BYTES
        );
        assert!(
            block_size_violation_full(std::slice::from_ref(&t), Some(MINT), Some(EP), false)
                .is_err()
        );
        // From it: the large cap, exactly like a wrapped mint.
        assert_eq!(
            data_cap_full(&t, true, Some(MINT), Some(EP), true),
            MAX_LARGE_TX_DATA_BYTES
        );
        assert!(
            block_size_violation_full(std::slice::from_ref(&t), Some(MINT), Some(EP), true).is_ok()
        );
        // The rule leaves a wrapped mint large on both sides of the height.
        let m = tx_to(EP, handle_ops(&[mint_op(622_038)]));
        for reprove in [false, true] {
            assert_eq!(
                data_cap_full(&m, true, Some(MINT), Some(EP), reprove),
                MAX_LARGE_TX_DATA_BYTES
            );
        }
        // Off TOK1B, at another address, or with no mint / EntryPoint compiled: 128 KiB.
        assert_eq!(
            data_cap_full(&t, false, Some(MINT), Some(EP), true),
            MAX_TX_DATA_BYTES
        );
        assert_eq!(
            data_cap_full(
                &tx_to([0x44; 20], t.data.clone()),
                true,
                Some(MINT),
                Some(EP),
                true
            ),
            MAX_TX_DATA_BYTES
        );
        assert_eq!(
            data_cap_full(&t, true, None, Some(EP), true),
            MAX_TX_DATA_BYTES
        );
        assert_eq!(
            data_cap_full(&t, true, Some(MINT), None, true),
            MAX_TX_DATA_BYTES
        );
    }

    #[test]
    fn a_wrapped_reprove_is_held_to_the_wrapped_mint_strictness() {
        // With the rule active, every look-alike keeps the normal cap.
        let cap = |data: Vec<u8>| data_cap_full(&tx_to(EP, data), true, Some(MINT), Some(EP), true);
        let pm = [0x9A; 64];
        let sig = [0x51; 64];
        // another contract, value, another selector on the mint contract, a non-execute call
        assert_eq!(
            cap(handle_ops(&[op(
                &[],
                &execute([0x33; 20], 0, &reprove_data(1000)),
                &pm,
                &sig
            )])),
            MAX_TX_DATA_BYTES
        );
        assert_eq!(
            cap(handle_ops(&[op(
                &[],
                &execute(MINT, 1, &reprove_data(1000)),
                &pm,
                &sig
            )])),
            MAX_TX_DATA_BYTES
        );
        let mut other_sel = reprove_data(1000);
        other_sel[3] ^= 0x01;
        assert_eq!(
            cap(handle_ops(&[op(
                &[],
                &execute(MINT, 0, &other_sel),
                &pm,
                &sig
            )])),
            MAX_TX_DATA_BYTES
        );
        let mut not_execute = execute(MINT, 0, &reprove_data(1000));
        not_execute[0] = 0x00;
        assert_eq!(
            cap(handle_ops(&[op(&[], &not_execute, &pm, &sig)])),
            MAX_TX_DATA_BYTES
        );
        // extra calls: two ops (reprove + reprove, mint + reprove)
        assert_eq!(
            cap(handle_ops(&[reprove_op(1000), reprove_op(1000)])),
            MAX_TX_DATA_BYTES
        );
        assert_eq!(
            cap(handle_ops(&[mint_op(1000), reprove_op(1000)])),
            MAX_TX_DATA_BYTES
        );
        // large bytes outside the proof call
        assert_eq!(
            cap(handle_ops(&[op(
                &[0xFA; MAX_WRAPPED_INIT_CODE_BYTES + 1],
                &execute(MINT, 0, &reprove_data(10)),
                &pm,
                &sig
            )])),
            MAX_TX_DATA_BYTES
        );
        assert_eq!(
            cap(handle_ops(&[op(
                &[],
                &execute(MINT, 0, &reprove_data(10)),
                &[1; MAX_WRAPPED_PAYMASTER_DATA_BYTES + 1],
                &sig
            )])),
            MAX_TX_DATA_BYTES
        );
        assert_eq!(
            cap(handle_ops(&[op(
                &[],
                &execute(MINT, 0, &reprove_data(10)),
                &pm,
                &[2; MAX_WRAPPED_SIGNATURE_BYTES + 1]
            )])),
            MAX_TX_DATA_BYTES
        );
        // does not decode cleanly: trailing bytes (outer and inner), skewed offset, truncated,
        // a selector cut short
        let mut junk = handle_ops(&[reprove_op(1000)]);
        junk.extend_from_slice(&[0u8; 400_000]);
        assert_eq!(cap(junk), MAX_TX_DATA_BYTES);
        let mut inner_junk = execute(MINT, 0, &reprove_data(1000));
        inner_junk.extend_from_slice(&[0u8; 64]);
        assert_eq!(
            cap(handle_ops(&[op(&[], &inner_junk, &pm, &sig)])),
            MAX_TX_DATA_BYTES
        );
        let mut skew = handle_ops(&[reprove_op(1000)]);
        skew[4 + 31] = 0x60;
        assert_eq!(cap(skew), MAX_TX_DATA_BYTES);
        let full = handle_ops(&[reprove_op(1000)]);
        for n in [0, 4, 100, full.len() - 1] {
            assert_eq!(
                cap(full[..n].to_vec()),
                MAX_TX_DATA_BYTES,
                "truncated at {n}"
            );
        }
        assert_eq!(
            cap(handle_ops(&[op(
                &[],
                &execute(MINT, 0, &[0xc2, 0xf3, 0x97]),
                &pm,
                &sig
            )])),
            MAX_TX_DATA_BYTES
        );
        // and the canonical one passes
        assert_eq!(
            cap(handle_ops(&[reprove_op(1000)])),
            MAX_LARGE_TX_DATA_BYTES
        );
    }

    #[test]
    fn the_reprove_rule_starts_at_its_height_inclusive_and_never_judges_block_0() {
        assert!(!reprove_active_at(None, 1));
        assert!(!reprove_active_at(None, u64::MAX));
        assert!(!reprove_active_at(Some(1000), 999));
        assert!(reprove_active_at(Some(1000), 1000));
        assert!(reprove_active_at(Some(1000), 1001));
        assert!(!reprove_active_at(Some(0), 0), "block 0 is never judged");
        assert!(reprove_active_at(Some(0), 1));
        let h = crate::hardening::TOK1B_MEMBERSHIP_REPROVE_HEIGHT;
        assert!(!reprove_active_at(Some(h), h - 1));
        assert!(reprove_active_at(Some(h), h));
    }

    /// Shared re-proof vectors for citrate-bundler's gate: each case's verdict before the
    /// activation height (`wrapped`, the mint rule alone) and from it (`wrappedWithReprove`).
    fn reprove_vectors() -> Vec<(&'static str, Vec<u8>, bool, bool)> {
        let pm = [0x9A; 64];
        let sig = [0x51; 64];
        let one = |call: Vec<u8>| handle_ops(&[op(&[], &call, &pm, &sig)]);
        let mut trailing = one(execute(MINT, 0, &reprove_data(1000)));
        trailing.extend_from_slice(&[0u8; 64]);
        let mut inner_junk = execute(MINT, 0, &reprove_data(1000));
        inner_junk.extend_from_slice(&[0u8; 32]);
        let mut other_sel = reprove_data(1000);
        other_sel[3] ^= 0x01;
        vec![
            (
                "canonical-mint",
                one(execute(MINT, 0, &mint_data(1000))),
                true,
                true,
            ),
            (
                "canonical-reprove",
                one(execute(MINT, 0, &reprove_data(1000))),
                false,
                true,
            ),
            (
                "deploy-and-reprove",
                handle_ops(&[op(
                    &[0xFA; 620],
                    &execute(MINT, 0, &reprove_data(1000)),
                    &pm,
                    &sig,
                )]),
                false,
                true,
            ),
            (
                "reprove-other-target",
                one(execute([0x33; 20], 0, &reprove_data(1000))),
                false,
                false,
            ),
            (
                "reprove-value",
                one(execute(MINT, 1, &reprove_data(1000))),
                false,
                false,
            ),
            (
                "reprove-near-selector",
                one(execute(MINT, 0, &other_sel)),
                false,
                false,
            ),
            (
                "reprove-two-ops",
                handle_ops(&[
                    op(&[], &execute(MINT, 0, &reprove_data(10)), &pm, &sig),
                    op(&[], &execute(MINT, 0, &reprove_data(10)), &pm, &sig),
                ]),
                false,
                false,
            ),
            (
                "mint-and-reprove",
                handle_ops(&[
                    op(&[], &execute(MINT, 0, &mint_data(10)), &pm, &sig),
                    op(&[], &execute(MINT, 0, &reprove_data(10)), &pm, &sig),
                ]),
                false,
                false,
            ),
            ("reprove-trailing-bytes", trailing, false, false),
            (
                "reprove-execute-trailing-bytes",
                one(inner_junk),
                false,
                false,
            ),
            (
                "reprove-signature-over-bound",
                handle_ops(&[op(
                    &[],
                    &execute(MINT, 0, &reprove_data(10)),
                    &pm,
                    &[2; MAX_WRAPPED_SIGNATURE_BYTES + 1],
                )]),
                false,
                false,
            ),
        ]
    }

    const REPROVE_VECTORS: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/wrapped_membership_proof_v1.json"
    );

    fn reprove_vectors_json() -> String {
        let cases: Vec<serde_json::Value> = reprove_vectors()
            .into_iter()
            .map(|(n, d, before, after)| serde_json::json!({"name": n, "data": format!("0x{}", hex::encode(d)), "wrapped": before, "wrappedWithReprove": after}))
            .collect();
        serde_json::to_string_pretty(&serde_json::json!({
            "_comment": "Owner decision 2026-12-20 (consensus fix in rc.3): EntryPoint.handleOps calldata and whether it gets the large cap before the re-proof activation height (wrapped: tx_size::is_wrapped_mint) and from it (wrappedWithReprove: tx_size::is_wrapped_membership_proof with the rule). Shared with citrate-bundler's gate.",
            "mint": format!("0x{}", hex::encode(MINT)),
            "reproveSelector": "0xc2f397d9",
            "tok1bActivationHeight": crate::hardening::TOK1B_MEMBERSHIP_REPROVE_HEIGHT,
            "cases": cases,
        }))
        .unwrap_or_default()
            + "\n"
    }

    #[test]
    fn reprove_vectors_hold_and_match_the_committed_file() {
        for (name, data, before, after) in reprove_vectors() {
            assert_eq!(is_wrapped_mint(&data, MINT), before, "{name}: before");
            assert_eq!(
                is_wrapped_membership_proof(&data, MINT, false),
                before,
                "{name}: before"
            );
            assert_eq!(
                is_wrapped_membership_proof(&data, MINT, true),
                after,
                "{name}: from the height"
            );
        }
        let committed = std::fs::read_to_string(REPROVE_VECTORS).expect(
            "tests/vectors/wrapped_membership_proof_v1.json (write it with --ignored write_reprove_vectors)",
        );
        assert_eq!(
            committed,
            reprove_vectors_json(),
            "the committed re-proof vectors drifted from the code"
        );
    }

    #[test]
    #[ignore = "writes tests/vectors/wrapped_membership_proof_v1.json"]
    fn write_reprove_vectors() {
        std::fs::write(REPROVE_VECTORS, reprove_vectors_json()).expect("write vectors");
    }

    #[test]
    fn entry_point_constant_is_the_network_cut_value() {
        assert_eq!(TOK1B_ENTRY_POINT, Some(crate::tok1b_cut::ENTRY_POINT));
        let e = check_entry_point_in_genesis(None, |_| 1).unwrap_err();
        assert!(e.contains("unset"), "{e}");
        assert!(check_entry_point_in_genesis(Some(EP), |_| 0)
            .unwrap_err()
            .contains("no code"));
        assert!(check_entry_point_in_genesis(Some(EP), |_| 100).is_ok());
    }
}
