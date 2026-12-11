// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {MemberSBTv2FallbackTest} from "./MemberSBTv2Fallback.t.sol";

/// @title MemberSBTv2NodeLayoutTest: the MemberSBTv2 storage the node's D1 payee resolver reads
/// @notice Owner decision 2026-12-10 (D1): the node pays a proposer's share to the owner of the
///         operator token its key is bound to, and only while that token is live, reading
///         MemberSBTv2 storage directly at the parent state (core/execution/src/
///         tok1b_settlement.rs, module v2_layout): `_owners[tokenId]` (ERC721 5.x),
///         `_status[tokenId]` and the latest `_untilHistory[tokenId]` checkpoint (attestedUntil).
///         This tripwire reads a real token through those exact slot numbers on the compiled
///         layout and compares each value with the contract's own views, so a layout change in
///         MemberSBTv2 (or its ERC721 base) fails here before it can mis-pay on a node.
///         core/execution/tests/tok1b_node_layout_tie.rs requires the constants below to equal
///         the Rust ones (REVIEWER-C2 on chain#650).
contract MemberSBTv2NodeLayoutTest is MemberSBTv2FallbackTest {
    // tok1b_settlement::v2_layout (keep equal; tok1b_node_layout_tie.rs checks it).
    uint256 internal constant SBT_OWNERS_SLOT = 2;
    uint256 internal constant SBT_STATUS_SLOT = 9;
    uint256 internal constant SBT_STATUS_ACTIVE = 1;
    uint256 internal constant SBT_UNTIL_SLOT = 17;
    uint256 internal constant CHECKPOINT_VALUE_OFFSET = 6;

    function _word(address c, bytes32 slot) internal view returns (bytes32) {
        return vm.load(c, slot);
    }

    function _map(uint256 key, uint256 slot) internal pure returns (bytes32) {
        return keccak256(abi.encode(key, slot));
    }

    /// The node's read of `attestedUntil`: the latest checkpoint of `_untilHistory[tokenId]`
    /// (a dynamic array of one-word Checkpoint208 {uint48 key; uint208 value}).
    function _nodeUntil(uint256 tokenId) internal view returns (uint48 key, uint208 value, uint256 len) {
        bytes32 base = _map(tokenId, SBT_UNTIL_SLOT);
        len = uint256(_word(address(att), base));
        if (len == 0) return (0, 0, 0);
        bytes32 w = _word(address(att), bytes32(uint256(keccak256(abi.encode(base))) + len - 1));
        key = uint48(uint256(w));
        value = uint208(uint256(w) >> (8 * CHECKPOINT_VALUE_OFFSET));
    }

    function _assertNodeReadsMatchTheViews(uint256 tokenId, string memory when) internal view {
        assertEq(
            address(uint160(uint256(_word(address(att), _map(tokenId, SBT_OWNERS_SLOT))))),
            att.ownerOf(tokenId),
            string.concat(when, ": _owners slot == ownerOf")
        );
        assertEq(
            uint8(uint256(_word(address(att), _map(tokenId, SBT_STATUS_SLOT)))),
            att.statusOf(tokenId),
            string.concat(when, ": _status slot == statusOf")
        );
        (uint48 key, uint208 value, uint256 len) = _nodeUntil(tokenId);
        assertGt(len, 0, string.concat(when, ": an attestation checkpoint exists"));
        assertEq(uint256(value), uint256(att.attestedUntil(tokenId)), string.concat(when, ": latest checkpoint == attestedUntil"));
        assertEq(uint256(key), block.timestamp, string.concat(when, ": checkpoint key is the push time"));
    }

    function test_theNodeReadsAMintedTokenLikeTheViews() public {
        vm.prank(kycA);
        uint256 id = att.mintByAttestor(alice, TAG_ALICE);
        assertEq(att.statusOf(id), SBT_STATUS_ACTIVE, "a fresh token is ACTIVE");
        _assertNodeReadsMatchTheViews(id, "minted");
        // A second token, so the mapping slots are not only right for token 1.
        vm.prank(kycA);
        uint256 id2 = att.mintByAttestor(bob, TAG_BOB);
        _assertNodeReadsMatchTheViews(id2, "second token");
        _assertNodeReadsMatchTheViews(id, "first token after the second mint");
    }

    function test_theNodeReadsTheLatestCheckpointAfterAReattestation() public {
        vm.prank(kycA);
        uint256 id = att.mintByAttestor(alice, TAG_ALICE);
        vm.warp(T0 + WINDOW - 1 days);
        vm.prank(kycA);
        att.reattest(id);
        (,, uint256 len) = _nodeUntil(id);
        assertEq(len, 2, "two checkpoints");
        _assertNodeReadsMatchTheViews(id, "re-attested");
    }

    function test_anUnmintedTokenReadsEmpty() public view {
        assertEq(_word(address(att), _map(42, SBT_OWNERS_SLOT)), bytes32(0), "no owner");
        assertEq(_word(address(att), _map(42, SBT_STATUS_SLOT)), bytes32(0), "no status");
        (,, uint256 len) = _nodeUntil(42);
        assertEq(len, 0, "no checkpoint");
    }
}
