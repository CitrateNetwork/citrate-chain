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
//! Propagation: a block of [`MAX_BLOCK_TX_BYTES`] of transactions plus its header fits
//! the 1 MiB message a 1.4 peer reassembles from Noise fragments
//! (`citrate_network::fragment`); without fragmentation (pre-1.4) no message over
//! 65,519 bytes can be sent at all, which is why the large cap needs protocol 1.4.

use crate::types::Transaction;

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

/// 0x0131 STARK_VERIFY.
pub const STARK_VERIFY: [u8; 20] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x31,
];

/// The TOK1B membership mint contract (MemberSBTv2 of the TOK1B block 0). Compiled per
/// genesis like [`crate::tok1b_hardening::TOK1B_HARDENED_GENESES`] and set at the genesis
/// cut from the final ceremony book; `None` until then (only direct 0x0131 calls may be
/// large in the meantime). Never guessed.
pub const TOK1B_MEMBERSHIP_MINT: Option<[u8; 20]> = None;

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

/// Whether `tx` calls a large-input target, given the genesis' mint contract.
pub fn is_large_target_with(tx: &Transaction, mint: Option<[u8; 20]>) -> bool {
    match evm_to(tx) {
        Some(a) => a == STARK_VERIFY || mint == Some(a),
        None => false,
    }
}

/// Data cap for `tx` given whether the TOK1B rules are active and the mint contract.
pub fn data_cap_with(tx: &Transaction, tok1b: bool, mint: Option<[u8; 20]>) -> usize {
    if tok1b && is_large_target_with(tx, mint) {
        MAX_LARGE_TX_DATA_BYTES
    } else {
        MAX_TX_DATA_BYTES
    }
}

/// Data cap for `tx` on this node's genesis.
pub fn data_cap(tx: &Transaction) -> usize {
    data_cap_with(tx, crate::tok1b_hardening::active(), TOK1B_MEMBERSHIP_MINT)
}

/// Serialized (wire) size of `tx`; `usize::MAX` if it cannot be sized (never fits).
pub fn wire_size(tx: &Transaction) -> usize {
    bincode::serialized_size(tx)
        .ok()
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(usize::MAX)
}

/// The TOK1B size rules over a block's transactions: each within its data cap, all
/// together within [`MAX_BLOCK_TX_BYTES`]. `Err` names the first violation.
pub fn block_size_violation(txs: &[Transaction], mint: Option<[u8; 20]>) -> Result<(), String> {
    let mut bytes: usize = 0;
    for (i, tx) in txs.iter().enumerate() {
        let cap = data_cap_with(tx, true, mint);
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
        assert!(block_size_violation(std::slice::from_ref(&proof_tx), mint).is_ok());
        // Exactly at the large cap is fine; one byte over is not.
        assert!(block_size_violation(
            &[tx(2, Some(evm(STARK_VERIFY)), MAX_LARGE_TX_DATA_BYTES)],
            mint
        )
        .is_ok());
        assert!(block_size_violation(
            &[tx(3, Some(evm(STARK_VERIFY)), MAX_LARGE_TX_DATA_BYTES + 1)],
            mint
        )
        .is_err());
        // A non-target transaction keeps 128 KiB.
        assert!(
            block_size_violation(&[tx(4, Some(evm([0x11; 20])), MAX_TX_DATA_BYTES)], mint).is_ok()
        );
        assert!(
            block_size_violation(&[tx(5, Some(evm([0x11; 20])), MAX_TX_DATA_BYTES + 1)], mint)
                .is_err()
        );
        // Two proof-sized transactions exceed the block bytes.
        let two = vec![proof_tx.clone(), tx(6, Some(evm(MINT)), 568 * 1024)];
        let e = block_size_violation(&two, mint).unwrap_err();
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
        assert!(block_size_violation(&many, mint).is_ok());
        many.push(small);
        assert!(block_size_violation(&many, mint).is_err());
    }

    #[test]
    fn wire_size_is_the_bincode_size() {
        let t = tx(9, Some(evm(MINT)), 1234);
        assert_eq!(wire_size(&t), bincode::serialize(&t).unwrap().len());
        assert!(wire_size(&t) > 1234);
    }

    #[test]
    fn mint_constant_is_unset_until_the_cut() {
        // Set at the TOK1B genesis cut from the final book (never guessed).
        assert_eq!(TOK1B_MEMBERSHIP_MINT, None);
    }
}
