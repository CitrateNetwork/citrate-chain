// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {ValidatorRegistryV2} from "../../src/consensus/ValidatorRegistryV2.sol";
import {FixtureSBT, FixturePool, FixtureAttestors, FixtureGovernor} from "./ValidatorRegistryV2.t.sol";

/// @title ValidatorRegistryV2NodeLayoutTest: the storage the node's D1 payee resolver reads
/// @notice Owner decision 2026-12-10 (D1): on the TOK1B genesis the node pays a proposer's share to
///         MemberSBTv2.ownerOf(tokenId) of the operator token its validator key is bound to here. The
///         node reads this registry's storage directly at the parent state
///         (core/execution/src/tok1b_settlement.rs, module v2_layout). This tripwire reads the
///         registry through those exact slot numbers and compares every value with the views, so a
///         layout change in ValidatorRegistryV2 fails here before it can mis-pay on a node. The
///         MemberSBTv2 `_owners` slot (2) is checked by the GENESIS combined PR's GenesisCheck.
contract ValidatorRegistryV2NodeLayoutTest is Test {
    // tok1b_settlement::v2_layout (keep equal).
    uint256 internal constant SBT_SLOT = 0;
    uint256 internal constant SEALED_SLOT = 3;
    uint256 internal constant SEALED_OFFSET = 20;
    uint256 internal constant KEYS_SLOT = 13;
    uint256 internal constant KEY_HOLDER_SLOT = 18;
    uint256 internal constant KEYSET_ED_KEY_WORD = 1;
    uint256 internal constant KEYSET_LIVE_WORD = 4;
    uint256 internal constant KEYSET_LIVE_OFFSET = 8;
    uint256 internal constant HOLDER_KIND_WORD = 0;
    uint256 internal constant HOLDER_TOKEN_WORD = 1;

    address internal constant P256_VERIFIER = 0xc2b78104907F722DABAc4C69f826a522B2754De4;

    ValidatorRegistryV2 internal reg;
    FixtureSBT internal sbt;
    address internal alice = address(0xA11CE);
    uint256 internal ka;

    function setUp() public {
        vm.warp(1_900_000_000);
        FixtureAttestors att = new FixtureAttestors();
        reg = new ValidatorRegistryV2(address(this), att);
        sbt = new FixtureSBT(address(reg));
        FixturePool stk = new FixturePool(address(reg));
        reg.bindMemberSbt(address(sbt));
        reg.bindGrantPool(address(stk));
        reg.bindGovernor(address(new FixtureGovernor(14 days, 2000)));
        vm.mockCall(address(0x0120), bytes(""), abi.encode(uint256(1)));
        vm.mockCall(P256_VERIFIER, bytes(""), abi.encode(uint256(1)));
        vm.mockCall(address(0x0123), bytes(""), abi.encode(uint256(1)));
        ka = sbt.mint(alice);
        sbt.set(ka, uint64(vm.getBlockTimestamp() + 30 days));
        stk.set(ka, 10_000 ether);
    }

    function _word(uint256 slot) internal view returns (bytes32) {
        return vm.load(address(reg), bytes32(slot));
    }

    function _byte(bytes32 w, uint256 offset) internal pure returns (uint8) {
        return uint8(uint256(w) >> (8 * offset));
    }

    function _node(string memory tag, uint8 nodeClass) internal returns (bytes32 n) {
        vm.prank(alice);
        n = reg.registerNode(keccak256(bytes(tag)), new bytes(64), ka, bytes32(0), nodeClass);
    }

    function _bind(bytes32 node, bytes32 ed, uint256 vrfX) internal {
        uint256[4] memory vrf = [vrfX, vrfX + 1, uint256(7), uint256(9)];
        bytes memory pk = abi.encodePacked(keccak256(abi.encode("mldsa-pk", ed)), new bytes(1920));
        vm.prank(alice);
        reg.bindKeys(ka, node, ed, new bytes(64), vrf, pk, new bytes(3309));
    }

    /// The node's resolution, step for step, from raw storage (tok1b_settlement::resolve_operator_owner).
    function _nodeResolve(bytes32 ed) internal view returns (bool ok, uint256 tokenId) {
        if (_byte(_word(SEALED_SLOT), SEALED_OFFSET) != 1) return (false, 0);
        if (address(uint160(uint256(_word(SBT_SLOT)))) == address(0)) return (false, 0);
        uint256 holder = uint256(keccak256(abi.encode(ed, KEY_HOLDER_SLOT)));
        if (_byte(_word(holder + HOLDER_KIND_WORD), 0) != reg.KEY_TOKEN()) return (false, 0);
        tokenId = uint256(_word(holder + HOLDER_TOKEN_WORD));
        uint256 keys = uint256(keccak256(abi.encode(tokenId, KEYS_SLOT)));
        if (_byte(_word(keys + KEYSET_LIVE_WORD), KEYSET_LIVE_OFFSET) != 1) return (false, 0);
        if (_word(keys + KEYSET_ED_KEY_WORD) != ed) return (false, 0);
        return (true, tokenId);
    }

    function test_unsealedRegistryReadsUnsealed() public view {
        assertFalse(reg.isSealed());
        assertEq(_byte(_word(SEALED_SLOT), SEALED_OFFSET), 0, "isSealed false at slot 3 offset 20");
        (bool ok,) = _nodeResolve(keccak256("any"));
        assertFalse(ok, "an unsealed registry pays no one");
    }

    function test_sealAndSbtSlotsMatchTheViews() public {
        reg.seal();
        assertTrue(reg.isSealed());
        assertEq(_byte(_word(SEALED_SLOT), SEALED_OFFSET), 1, "isSealed at slot 3 offset 20");
        assertEq(address(uint160(uint256(_word(SBT_SLOT)))), address(reg.sbt()), "sbt at slot 0");
    }

    function test_boundKeyResolvesLikeTheViews() public {
        reg.seal();
        bytes32 ed = keccak256("ed-a");
        _bind(_node("node-a", 1), ed, 100);
        ValidatorRegistryV2.KeyHolder memory h = reg.keyHolderOf(ed);
        ValidatorRegistryV2.KeySet memory ks = reg.keySetOf(h.tokenId);
        assertEq(h.kind, reg.KEY_TOKEN());
        assertTrue(ks.live);
        assertEq(ks.edKey, ed);
        uint256 keys = uint256(keccak256(abi.encode(h.tokenId, KEYS_SLOT)));
        assertEq(uint64(uint256(_word(keys + KEYSET_LIVE_WORD))), ks.bindSeq, "bindSeq packed below live");
        (bool ok, uint256 t) = _nodeResolve(ed);
        assertTrue(ok, "the node resolves a bound live operator key");
        assertEq(t, h.tokenId, "the same tokenId as keyHolderOf");
        assertEq(sbt.ownerOf(t), alice, "the payee is the token owner");
    }

    function test_unboundAndRotatedKeysDoNotResolve() public {
        reg.seal();
        bytes32 nodeA = _node("node-a", 1);
        bytes32 nodeA2 = _node("node-a2", 0);
        bytes32 ed = keccak256("ed-a");
        _bind(nodeA, ed, 100);
        vm.prank(alice);
        reg.unbindKeys(ka);
        assertFalse(reg.keySetOf(ka).live);
        (bool ok,) = _nodeResolve(ed);
        assertFalse(ok, "an unbound key set pays no one");
        bytes32 ed2 = keccak256("ed-a-2");
        _bind(nodeA2, ed2, 500);
        (ok,) = _nodeResolve(ed);
        assertFalse(ok, "the rotated-out key pays no one");
        (bool ok2, uint256 t2) = _nodeResolve(ed2);
        assertTrue(ok2, "the new key resolves");
        assertEq(t2, ka);
    }

    function test_unknownKeyDoesNotResolve() public {
        reg.seal();
        (bool ok,) = _nodeResolve(keccak256("never-bound"));
        assertFalse(ok);
        assertEq(reg.keyHolderOf(keccak256("never-bound")).kind, reg.KEY_NONE());
    }
}
