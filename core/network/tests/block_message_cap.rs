// citrate/core/network/tests/block_message_cap.rs
//
// B21 (REVIEWER-3 on #627): a block the TOK1B consensus rule accepts must always
// travel in one reassembled message. The rule lives in `citrate_consensus::tx_size`
// (which cannot depend on this crate), so this test pins its cap to the transport's
// reassembly cap and checks the two messages that carry a block (gossip `NewBlock`
// and a one-block serve batch `Blocks`) at the largest valid block.

use citrate_consensus::tx_size::{
    block_wire_size, BLOCK_MESSAGE_CAP, BLOCK_MESSAGE_ENVELOPE_BYTES, MAX_BLOCK_WIRE_BYTES,
};
use citrate_consensus::types::{Block, BlockBuilder, Signature};
use citrate_network::fragment::MAX_REASSEMBLED_BYTES;
use citrate_network::NetworkMessage;

/// A block within 3 bytes of `MAX_BLOCK_WIRE_BYTES`, vote attached.
fn largest_valid_block() -> Block {
    let mut b = BlockBuilder::new().build_unhashed();
    b.equivocation_vote = Some(Signature::new([3; 64]));
    b.learning_embedding = Some(Vec::new());
    let base = block_wire_size(&b);
    let room = MAX_BLOCK_WIRE_BYTES - base;
    b.learning_embedding = Some(vec![1.0f32; room / 4]);
    // f32 steps leave at most 3 bytes unused.
    let short = MAX_BLOCK_WIRE_BYTES - block_wire_size(&b);
    assert!(short < 4, "embedding leaves {short} bytes");
    assert!(block_wire_size(&b) <= MAX_BLOCK_WIRE_BYTES);
    b
}

#[test]
fn consensus_block_cap_matches_the_reassembly_cap() {
    assert_eq!(BLOCK_MESSAGE_CAP, MAX_REASSEMBLED_BYTES);
    const { assert!(MAX_BLOCK_WIRE_BYTES + BLOCK_MESSAGE_ENVELOPE_BYTES <= MAX_REASSEMBLED_BYTES) };
}

#[test]
fn the_largest_valid_block_fits_every_block_message() {
    let b = largest_valid_block();
    let gossip = NetworkMessage::NewBlock { block: b.clone() };
    let serve = NetworkMessage::Blocks {
        blocks: vec![b.clone()],
    };
    for (name, m) in [("NewBlock", gossip), ("Blocks", serve)] {
        let ser = bincode::serialize(&m).expect("serialize");
        assert!(
            ser.len() <= MAX_REASSEMBLED_BYTES,
            "{name}: {} bytes over the reassembly cap",
            ser.len()
        );
        assert!(
            ser.len() - block_wire_size(&b) <= BLOCK_MESSAGE_ENVELOPE_BYTES,
            "{name}: envelope larger than budgeted"
        );
        // And the reader's decode cap accepts it.
        NetworkMessage::decode_inbound(&ser).expect("decodes under the inbound cap");
    }
}
