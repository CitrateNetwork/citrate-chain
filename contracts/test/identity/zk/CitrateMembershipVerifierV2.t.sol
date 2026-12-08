// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {CitrateMembershipVerifierV2} from "../../../src/identity/zk/CitrateMembershipVerifierV2.sol";
import {IMembershipRootSource} from "../../../src/identity/zk/IMembershipRootSource.sol";

/// Test fixture only: the 0x0131 precompile as an oracle that accepts exactly the inputs the
/// test allows (the verifier staticcalls it, so it keeps no record; the node's real verifier
/// runs at the dry run).
contract StarkOracle0131 {
    mapping(bytes32 => bool) public ok;

    function allow(bytes calldata input) external {
        ok[keccak256(input)] = true;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        return abi.encode(ok[keccak256(input)] ? uint256(1) : uint256(0));
    }
}

/// Test fixture only: an attestor registry with one tree.
contract RootSourceFixture is IMembershipRootSource {
    mapping(bytes32 => bool) public known;
    mapping(bytes32 => uint64) public superseded;
    bool public scoped = true;

    function set(bytes calldata root, bool k, uint64 s) external {
        known[keccak256(root)] = k;
        superseded[keccak256(root)] = s;
    }

    function setScoped(bool s) external {
        scoped = s;
    }

    function rootStatus(address, uint8, bytes calldata root) external view returns (bool, uint64) {
        return (known[keccak256(root)], superseded[keccak256(root)]);
    }

    function hasScope(address, uint8) external view returns (bool) {
        return scoped;
    }

    function lastRevocationAt(address, uint8) external pure returns (uint64) {
        return 0;
    }
}

contract CitrateMembershipVerifierV2Test is Test {
    address constant STARK = address(0x0131);
    address constant ATTESTOR = address(0xA11CE);
    uint8 constant SCOPE = 1;
    uint64 constant GRACE = 1 hours;

    CitrateMembershipVerifierV2 v;
    RootSourceFixture src;
    bytes root;
    bytes nul;
    bytes proof = hex"deadbeefcafe";

    function _digest(uint32 seed) internal pure returns (bytes memory d) {
        for (uint32 i = 0; i < 12; i++) {
            d = bytes.concat(d, bytes4(uint32((seed * 7919 + i * 104729) % 0x7f000001)));
        }
    }

    function setUp() public {
        vm.warp(1_900_000_000);
        StarkOracle0131 o = new StarkOracle0131();
        vm.etch(STARK, address(o).code);
        src = new RootSourceFixture();
        v = new CitrateMembershipVerifierV2(src, GRACE);
        root = _digest(1);
        nul = _digest(2);
        src.set(root, true, 0);
    }

    function _p() internal view returns (CitrateMembershipVerifierV2.MembershipProofV2 memory) {
        return CitrateMembershipVerifierV2.MembershipProofV2(root, nul, proof);
    }

    /// Independent bit-loop implementation of citrate-stark member::limbs30.
    function _limbs30(uint256 x, uint256 n) internal pure returns (uint32[] memory out) {
        out = new uint32[](n);
        for (uint256 i = 0; i < n; i++) {
            uint32 w;
            for (uint256 k = 0; k < 30; k++) {
                uint256 bit = 30 * i + k;
                uint32 b = bit < 256 ? uint32((x >> (255 - bit)) & 1) : 0;
                w = (w << 1) | b;
            }
            out[i] = w;
        }
    }

    function _expectedInput(uint256 message) internal view returns (bytes memory e) {
        e = bytes.concat(bytes4(uint32(2)), root, nul);
        uint32[] memory s = _limbs30(v.sbtScope(), 11);
        for (uint256 i = 0; i < 11; i++) e = bytes.concat(e, bytes4(s[i]));
        uint32[] memory m = _limbs30(message, 8);
        for (uint256 i = 0; i < 8; i++) e = bytes.concat(e, bytes4(m[i]));
        e = bytes.concat(e, proof);
    }

    function test_limbs_match_the_rust_member_api_vector() public view {
        // citrate-stark member::scope_from_bytes32 / message_from_bytes32 of
        // 0x0123456789abcdeffedcba9876543210 x2 (Python reference of limbs30).
        uint256 x = 0x0123456789abcdeffedcba98765432100123456789abcdeffedcba9876543210;
        uint32[11] memory want = [
            uint32(0x48d159), 0x389abcde, 0x3ffb72ea, 0x18765432, 0x40048d1, 0x16789abc,
            0x37bffb72, 0x3a987654, 0xc840000, 0, 0
        ];
        uint32[] memory s = v.scopeLimbs(x);
        uint32[] memory m = v.messageLimbs(x);
        assertEq(s.length, 11);
        assertEq(m.length, 8);
        for (uint256 i = 0; i < 11; i++) assertEq(s[i], want[i], "scope limb");
        for (uint256 i = 0; i < 8; i++) assertEq(m[i], want[i], "message limb");
    }

    function test_the_precompile_input_is_the_member_api_layout() public {
        uint256 message = v.mintMessage(address(this), address(0xB0B));
        bytes memory e = _expectedInput(message);
        assertEq(v.precompileInput(_p(), message), e);
        StarkOracle0131(STARK).allow(e);
        assertEq(v.verify(ATTESTOR, SCOPE, _p(), message), uint64(block.timestamp));
    }

    function test_a_rejected_or_absent_precompile_is_an_invalid_proof() public {
        uint256 message = 7;
        vm.expectRevert(CitrateMembershipVerifierV2.InvalidProof.selector);
        v.verify(ATTESTOR, SCOPE, _p(), message);
        // No 0x0131 at all (a non-TOK1B chain): the empty return is refused.
        vm.etch(STARK, "");
        vm.expectRevert(CitrateMembershipVerifierV2.InvalidProof.selector);
        v.verify(ATTESTOR, SCOPE, _p(), message);
    }

    function test_the_message_and_scope_are_bound() public {
        uint256 message = 7;
        StarkOracle0131(STARK).allow(_expectedInput(message));
        v.verify(ATTESTOR, SCOPE, _p(), message);
        // A message differing in its top 240 bits is a different statement: refused.
        vm.expectRevert(CitrateMembershipVerifierV2.InvalidProof.selector);
        v.verify(ATTESTOR, SCOPE, _p(), message ^ (uint256(1) << 16));
        // By the member API the low 16 bits are not limbs (240-bit binding of a keccak message).
        v.verify(ATTESTOR, SCOPE, _p(), message ^ 0xffff);
        assertEq(v.sbtScope(), uint256(keccak256(abi.encode("citrate-sbt/v1", block.chainid))));
    }

    function test_digest_lengths_are_exact() public {
        CitrateMembershipVerifierV2.MembershipProofV2 memory p = _p();
        p.root = bytes.concat(root, hex"00");
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifierV2.BadDigestLength.selector, uint256(49)));
        v.verify(ATTESTOR, SCOPE, p, 1);
        p = _p();
        p.nullifier = hex"00";
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifierV2.BadDigestLength.selector, uint256(1)));
        v.verify(ATTESTOR, SCOPE, p, 1);
    }

    function test_the_root_must_be_known_in_scope_and_fresh() public {
        uint256 message = 9;
        StarkOracle0131(STARK).allow(_expectedInput(message));
        src.setScoped(false);
        vm.expectRevert(
            abi.encodeWithSelector(CitrateMembershipVerifierV2.AttestorNotInScope.selector, ATTESTOR, SCOPE)
        );
        v.verify(ATTESTOR, SCOPE, _p(), message);
        src.setScoped(true);
        src.set(root, false, 0);
        vm.expectRevert(CitrateMembershipVerifierV2.UnknownRoot.selector);
        v.verify(ATTESTOR, SCOPE, _p(), message);
        // Replaced: accepted for GRACE seconds, as of the replacement.
        uint64 at = uint64(block.timestamp) - 10;
        src.set(root, true, at);
        assertEq(v.verify(ATTESTOR, SCOPE, _p(), message), at);
        vm.warp(at + GRACE);
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifierV2.RootExpired.selector, at));
        v.verify(ATTESTOR, SCOPE, _p(), message);
    }

    function test_constructor_guards() public {
        vm.expectRevert(CitrateMembershipVerifierV2.ZeroAddress.selector);
        new CitrateMembershipVerifierV2(IMembershipRootSource(address(0)), GRACE);
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifierV2.RootGraceTooLong.selector, uint64(1 days + 1)));
        new CitrateMembershipVerifierV2(src, 1 days + 1);
    }

    function test_selector_and_messages_are_the_posted_abi() public view {
        assertEq(CitrateMembershipVerifierV2.verify.selector, bytes4(0xa577f28b));
        assertEq(
            v.mintMessage(address(1), address(2)),
            uint256(keccak256(abi.encode(keccak256("citrate-sbt/v1/mint"), block.chainid, address(1), address(2))))
        );
        assertEq(
            v.reproofMessage(address(1), 5, 6),
            uint256(keccak256(abi.encode(keccak256("citrate-sbt/v1/reproof"), block.chainid, address(1), 5, 6)))
        );
    }

    function testFuzz_limbs_agree_with_the_bit_loop(uint256 x) public view {
        uint32[] memory a = v.scopeLimbs(x);
        uint32[] memory b = _limbs30(x, 11);
        for (uint256 i = 0; i < 11; i++) {
            assertEq(a[i], b[i]);
            assertLt(a[i], 0x7f000001); // every limb canonical (< 2^30 < p)
        }
    }
}
