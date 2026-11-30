// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import "forge-std/Test.sol";
import "../../src/consensus/EquivocationEvidence.sol";

/// @dev External wrapper so the library sees calldata, as it does inside the registry.
contract EvidenceHarness {
    function parse(bytes calldata v) external pure returns (EquivocationEvidence.Vote memory) {
        return EquivocationEvidence.parse(v);
    }

    function verify(
        bytes32 key,
        bytes calldata a,
        bytes calldata sa,
        bytes calldata b,
        bytes calldata sb,
        uint256 chainId,
        bytes32 genesis
    ) external view returns (uint64, bytes32) {
        return EquivocationEvidence.verify(key, a, sa, b, sb, chainId, genesis);
    }
}

/// @notice TOK1B C2-4. Spec: specs/tla/tok1b/EquivocationSlashing.tla (`Valid`). The 0x0120
///         precompile is mocked per exact input (key || sig || message), so only the votes a
///         test "signs" verify; unmocked inputs fall through to an empty account and fail.
contract EquivocationEvidenceTest is Test {
    EvidenceHarness h;

    uint64 constant CHAIN = 40204;
    bytes32 constant GENESIS = bytes32(uint256(0x6e6e));
    bytes32 constant KEY = bytes32(uint256(0xed01));
    bytes32 constant OTHER_KEY = bytes32(uint256(0xed02));

    /// Pinned in core/consensus/tests/c2_4_vote_message_vector.rs (canonical_vote_message).
    bytes constant VECTOR =
        hex"434954524154452d434845434b504f494e542d56320c9d000000000000"
        hex"1111111111111111111111111111111111111111111111111111111111111111"
        hex"07000000000000006400000000000000"
        hex"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        hex"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        hex"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    function setUp() public {
        h = new EvidenceHarness();
    }

    function _le64(uint64 x) internal pure returns (bytes memory out) {
        out = new bytes(8);
        for (uint256 i = 0; i < 8; ++i) {
            out[i] = bytes1(uint8(x >> (8 * i)));
        }
    }

    function _voteFull(
        uint64 chainId,
        bytes32 genesis,
        uint64 epoch,
        uint64 height,
        bytes32 blockHash,
        bytes32 sr,
        bytes32 ar
    ) internal pure returns (bytes memory) {
        return abi.encodePacked(
            "CITRATE-CHECKPOINT-V2", _le64(chainId), genesis, _le64(epoch), _le64(height), blockHash, sr, ar
        );
    }

    function _vote(uint64 chainId, bytes32 genesis, uint64 epoch, uint64 height, bytes32 blockHash, bytes32 sr)
        internal
        pure
        returns (bytes memory)
    {
        return _voteFull(chainId, genesis, epoch, height, blockHash, sr, bytes32(0));
    }

    function _sig(uint8 tag) internal pure returns (bytes memory s) {
        s = new bytes(64);
        s[0] = bytes1(tag);
    }

    /// "Sign": make 0x0120 accept exactly (key, sig, message).
    function _sign(bytes32 key, bytes memory sig, bytes memory message) internal {
        vm.mockCall(address(0x0120), abi.encodePacked(key, sig, message), abi.encode(uint256(1)));
    }

    function _pair(uint64 height) internal returns (bytes memory a, bytes memory b) {
        a = _vote(CHAIN, GENESIS, 3, height, bytes32(uint256(0xa1)), bytes32(uint256(5)));
        b = _vote(CHAIN, GENESIS, 3, height, bytes32(uint256(0xb2)), bytes32(uint256(5)));
        _sign(KEY, _sig(1), a);
        _sign(KEY, _sig(2), b);
    }

    function test_vector_matches_node_layout() public view {
        EquivocationEvidence.Vote memory v = h.parse(VECTOR);
        assertEq(v.chainId, 40204);
        assertEq(v.genesis, bytes32(0x1111111111111111111111111111111111111111111111111111111111111111));
        assertEq(v.epoch, 7);
        assertEq(v.height, 100);
        assertEq(v.blockHash, bytes32(0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa));
        assertEq(v.stateRoot, bytes32(0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb));
        assertEq(v.acceptedRoot, bytes32(0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc));
        // The test encoder produces the node's bytes too, so every other test signs real layouts.
        assertEq(_voteFull(40204, v.genesis, 7, 100, v.blockHash, v.stateRoot, v.acceptedRoot), VECTOR);
    }

    function test_valid_evidence_and_order_independent_id() public {
        (bytes memory a, bytes memory b) = _pair(100);
        (uint64 height, bytes32 id) = h.verify(KEY, a, _sig(1), b, _sig(2), CHAIN, GENESIS);
        (uint64 height2, bytes32 id2) = h.verify(KEY, b, _sig(2), a, _sig(1), CHAIN, GENESIS);
        assertEq(height, 100);
        assertEq(height2, 100);
        assertEq(id, id2, "one id per conflict");
    }

    /// Negative _sig: signatures the key never made are not evidence (HonestNeverSlashed).
    function test_unsigned_vote_refused() public {
        (bytes memory a, bytes memory b) = _pair(100);
        vm.expectRevert(EquivocationEvidence.BadSignature.selector);
        h.verify(KEY, a, _sig(1), b, _sig(9), CHAIN, GENESIS);
        vm.expectRevert(EquivocationEvidence.BadSignature.selector);
        h.verify(OTHER_KEY, a, _sig(1), b, _sig(2), CHAIN, GENESIS);
    }

    /// Negative _samestep: two votes at different heights are not evidence.
    function test_different_heights_refused() public {
        bytes memory a = _vote(CHAIN, GENESIS, 3, 100, bytes32(uint256(0xa1)), 0);
        bytes memory b = _vote(CHAIN, GENESIS, 3, 101, bytes32(uint256(0xb2)), 0);
        _sign(KEY, _sig(1), a);
        _sign(KEY, _sig(2), b);
        vm.expectRevert(abi.encodeWithSelector(EquivocationEvidence.HeightMismatch.selector, 100, 101));
        h.verify(KEY, a, _sig(1), b, _sig(2), CHAIN, GENESIS);
    }

    /// One block, two roots (an honest re-sign across an upgrade) is not evidence.
    function test_same_block_different_roots_refused() public {
        bytes32 blk = bytes32(uint256(0xa1));
        bytes memory a = _vote(CHAIN, GENESIS, 3, 100, blk, bytes32(uint256(1)));
        bytes memory b = _vote(CHAIN, GENESIS, 3, 100, blk, bytes32(uint256(2)));
        _sign(KEY, _sig(1), a);
        _sign(KEY, _sig(2), b);
        vm.expectRevert(abi.encodeWithSelector(EquivocationEvidence.SameBlock.selector, blk));
        h.verify(KEY, a, _sig(1), b, _sig(2), CHAIN, GENESIS);
    }

    /// Votes from another chain id or another genesis (rehearsal network, X10) are refused.
    function test_cross_chain_and_cross_genesis_refused() public {
        bytes memory a = _vote(CHAIN, bytes32(uint256(0xdead)), 3, 100, bytes32(uint256(0xa1)), 0);
        bytes memory b = _vote(CHAIN, bytes32(uint256(0xdead)), 3, 100, bytes32(uint256(0xb2)), 0);
        _sign(KEY, _sig(1), a);
        _sign(KEY, _sig(2), b);
        vm.expectRevert(abi.encodeWithSelector(EquivocationEvidence.WrongGenesis.selector, bytes32(uint256(0xdead))));
        h.verify(KEY, a, _sig(1), b, _sig(2), CHAIN, GENESIS);
        (bytes memory c, bytes memory d) = _pair(100);
        vm.expectRevert(abi.encodeWithSelector(EquivocationEvidence.WrongChain.selector, CHAIN));
        h.verify(KEY, c, _sig(1), d, _sig(2), CHAIN + 1, GENESIS);
    }

    function test_malformed_votes_refused() public {
        (bytes memory a, bytes memory b) = _pair(100);
        bytes memory shortVote = new bytes(172);
        vm.expectRevert(abi.encodeWithSelector(EquivocationEvidence.BadVoteLength.selector, 172));
        h.verify(KEY, shortVote, _sig(1), b, _sig(2), CHAIN, GENESIS);
        bytes memory badDomain = bytes.concat(a);
        badDomain[20] = "1";
        vm.expectRevert(EquivocationEvidence.BadDomain.selector);
        h.verify(KEY, badDomain, _sig(1), b, _sig(2), CHAIN, GENESIS);
        vm.expectRevert(EquivocationEvidence.BadSignature.selector);
        h.verify(KEY, a, new bytes(63), b, _sig(2), CHAIN, GENESIS);
    }

    /// Any one-byte change to a signed vote breaks its signature (or its parse).
    function testFuzz_tampered_vote_refused(uint8 pos, uint8 flip) public {
        vm.assume(flip != 0);
        (bytes memory a, bytes memory b) = _pair(100);
        bytes memory t = bytes.concat(a);
        uint256 i = uint256(pos) % t.length;
        t[i] = bytes1(uint8(t[i]) ^ flip);
        vm.expectRevert();
        h.verify(KEY, t, _sig(1), b, _sig(2), CHAIN, GENESIS);
    }
}
