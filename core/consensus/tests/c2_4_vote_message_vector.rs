//! TOK1B C2-4: cross-layer vector for the v2 checkpoint vote message.
//!
//! `contracts/src/consensus/EquivocationEvidence.sol` parses exactly the bytes
//! `canonical_vote_message` produces. Both sides pin the same 173-byte literal
//! (`contracts/test/tok1b/EquivocationEvidence.t.sol`, VECTOR), so a change to
//! the layout on either side fails one of the two tests.
use citrate_consensus::checkpoint::{canonical_vote_message, VoteBinding};
use citrate_consensus::types::Hash;

const VECTOR: &str = "434954524154452d434845434b504f494e542d56320c9d000000000000\
1111111111111111111111111111111111111111111111111111111111111111\
07000000000000006400000000000000\
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\
cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

#[test]
fn vote_message_matches_the_contract_vector() {
    let binding = VoteBinding {
        epoch: 7,
        state_root: Hash::new([0xbb; 32]),
        accepted_root: Hash::new([0xcc; 32]),
    };
    let msg = canonical_vote_message(40204, &Hash::new([0x11; 32]), 100, &Hash::new([0xaa; 32]), &binding);
    assert_eq!(msg.len(), 173, "v2 vote message is 173 bytes");
    assert_eq!(hex::encode(&msg), VECTOR, "layout drifted from EquivocationEvidence.sol");
}
