// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {ValidatorRegistryV2} from "../../src/consensus/ValidatorRegistryV2.sol";
import {FixtureSBT, FixtureFreshness, FixtureStake, FixtureAttestors} from "./ValidatorRegistryV2.t.sol";

/// @title ValidatorRegistryV2KeysTest: consensus key binding to tokenId (TOK1B CONS-S1 C1-3, chain half)
/// @notice INV-C4 (aggregation key with proof of possession) and INV-C5 (each validator and VRF key
///         bound to exactly one token), CommitteeFinality.tla (chain#515: one VRF key and one BLS key
///         with PoP per token; the _vrfkey and _pop negatives). Interface X7 + amendment 1 (the key set
///         lives on one own node). The ed25519 precompile 0x0120 and the P-256 verifier are mocked
///         valid except where a test turns them off; the BLS PoP is checked by every node, not here.
contract ValidatorRegistryV2KeysTest is Test {
    address internal constant P256_VERIFIER = 0xc2b78104907F722DABAc4C69f826a522B2754De4;

    ValidatorRegistryV2 internal reg;
    FixtureSBT internal sbt;
    FixtureFreshness internal fresh;
    FixtureStake internal stk;
    FixtureAttestors internal att;

    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);
    uint256 internal ka;
    uint256 internal kb;
    bytes32 internal nodeA;
    bytes32 internal nodeA2;
    bytes32 internal nodeB;

    function setUp() public {
        sbt = new FixtureSBT();
        fresh = new FixtureFreshness();
        stk = new FixtureStake();
        att = new FixtureAttestors();
        reg = new ValidatorRegistryV2(address(this), fresh, stk, att);
        vm.roll(0);
        reg.bindMemberSbt(address(sbt));
        _verifiers(true, true);
        ka = sbt.mint(alice);
        kb = sbt.mint(bob);
        vm.startPrank(alice);
        nodeA = reg.registerNode(keccak256("node-a"), new bytes(64), ka, bytes32(0), 1);
        nodeA2 = reg.registerNode(keccak256("node-a2"), new bytes(64), ka, bytes32(0), 0);
        vm.stopPrank();
        vm.prank(bob);
        nodeB = reg.registerNode(keccak256("node-b"), new bytes(64), kb, bytes32(0), 0);
    }

    function _verifiers(bool ed, bool p256) internal {
        vm.clearMockedCalls();
        vm.mockCall(address(0x0120), bytes(""), abi.encode(uint256(ed ? 1 : 0)));
        vm.mockCall(P256_VERIFIER, bytes(""), abi.encode(uint256(p256 ? 1 : 0)));
    }

    function _vrf(uint256 x) internal pure returns (uint256[4] memory v) {
        v[0] = x;
        v[1] = x + 1;
        v[2] = 7; // r
        v[3] = 9; // s <= n/2
    }

    function _bls(bytes32 seed) internal pure returns (bytes memory k) {
        k = abi.encodePacked(seed, bytes16(seed));
    }

    function _bind(address who, uint256 k, bytes32 node, bytes32 ed, uint256 vrfX, bytes32 bls) internal {
        vm.prank(who);
        reg.bindKeys(k, node, ed, new bytes(64), _vrf(vrfX), _bls(bls), new bytes(96));
    }

    function test_bindStoresOneKeySetOnOneNode() public {
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        ValidatorRegistryV2.KeySet memory ks = reg.keySetOf(ka);
        assertTrue(ks.live);
        assertEq(ks.nodeId, nodeA, "the signing node");
        assertEq(ks.edKey, keccak256("ed-a"));
        assertEq(ks.vrfX, 100);
        assertEq(ks.vrfY, 101);
        assertEq(ks.blsKey, _bls(keccak256("bls-a")), "BLS key stored verbatim for the node's PoP check");
        assertEq(ks.blsPop.length, 96);
        assertEq(reg.bindNonce(ka), 1);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.KeysAlreadyBound.selector, ka));
        reg.bindKeys(ka, nodeA2, keccak256("ed-a2"), new bytes(64), _vrf(200), _bls(keccak256("bls-a2")), new bytes(96));
    }

    /// TRIPWIRE INV-C5 (CommitteeFinality_vrfkey.negative.cfg, CRY-M2): a key bound to one token
    /// can never bind to another, for each of the three key kinds.
    function test_INV_C5_keysBindToOneTokenEver() public {
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        bytes32 h = keccak256(abi.encode("ed25519", keccak256("ed-a")));
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.KeyUsed.selector, h));
        reg.bindKeys(kb, nodeB, keccak256("ed-a"), new bytes(64), _vrf(300), _bls(keccak256("bls-b")), new bytes(96));
        h = keccak256(abi.encode("vrf-p256", keccak256(abi.encode(uint256(100), uint256(101)))));
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.KeyUsed.selector, h));
        reg.bindKeys(kb, nodeB, keccak256("ed-b"), new bytes(64), _vrf(100), _bls(keccak256("bls-b")), new bytes(96));
        h = keccak256(abi.encode("bls12-381", keccak256(_bls(keccak256("bls-a")))));
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.KeyUsed.selector, h));
        reg.bindKeys(kb, nodeB, keccak256("ed-b"), new bytes(64), _vrf(300), _bls(keccak256("bls-a")), new bytes(96));
        _bind(bob, kb, nodeB, keccak256("ed-b"), 300, keccak256("bls-b"));
        assertTrue(reg.keySetOf(kb).live);
    }

    function test_rotationBurnsOldKeys() public {
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        vm.prank(alice);
        reg.unbindKeys(ka);
        assertFalse(reg.keySetOf(ka).live);
        bytes32 h = keccak256(abi.encode("ed25519", keccak256("ed-a")));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.KeyUsed.selector, h));
        reg.bindKeys(ka, nodeA, keccak256("ed-a"), new bytes(64), _vrf(500), _bls(keccak256("bls-x")), new bytes(96));
        _bind(alice, ka, nodeA2, keccak256("ed-a-2"), 500, keccak256("bls-x"));
        assertEq(reg.keySetOf(ka).nodeId, nodeA2);
        assertEq(reg.bindNonce(ka), 2, "fresh digest per binding");
    }

    function test_removingTheSigningNodeRetiresTheKeys() public {
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        vm.prank(alice);
        reg.removeNode(nodeA2);
        assertTrue(reg.keySetOf(ka).live, "a non-signing node leaving changes nothing");
        vm.prank(alice);
        reg.removeNode(nodeA);
        assertFalse(reg.keySetOf(ka).live, "keys live only on a live node");
    }

    function test_refusals() public {
        // not the holder
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotTokenHolder.selector, ka));
        reg.bindKeys(ka, nodeA, keccak256("e"), new bytes(64), _vrf(1), _bls(keccak256("b")), new bytes(96));
        // someone else's node
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotSigningNode.selector, nodeB));
        reg.bindKeys(ka, nodeB, keccak256("e"), new bytes(64), _vrf(1), _bls(keccak256("b")), new bytes(96));
        // wrong BLS lengths (INV-C4 needs a well-formed key and PoP to check)
        vm.prank(alice);
        vm.expectRevert(ValidatorRegistryV2.BadKeyLength.selector);
        reg.bindKeys(ka, nodeA, keccak256("e"), new bytes(64), _vrf(1), new bytes(47), new bytes(96));
        vm.prank(alice);
        vm.expectRevert(ValidatorRegistryV2.BadKeyLength.selector);
        reg.bindKeys(ka, nodeA, keccak256("e"), new bytes(64), _vrf(1), _bls(keccak256("b")), new bytes(95));
        // bad ed25519 signature
        _verifiers(false, true);
        vm.prank(alice);
        vm.expectRevert(ValidatorRegistryV2.BadKeySignature.selector);
        reg.bindKeys(ka, nodeA, keccak256("e"), new bytes(64), _vrf(1), _bls(keccak256("b")), new bytes(96));
        // bad VRF (P-256) signature
        _verifiers(true, false);
        vm.prank(alice);
        vm.expectRevert(ValidatorRegistryV2.BadKeySignature.selector);
        reg.bindKeys(ka, nodeA, keccak256("e"), new bytes(64), _vrf(1), _bls(keccak256("b")), new bytes(96));
        // malleable s is refused before the verifier
        _verifiers(true, true);
        uint256[4] memory v = _vrf(1);
        v[3] = type(uint256).max;
        vm.prank(alice);
        vm.expectRevert(ValidatorRegistryV2.BadKeySignature.selector);
        reg.bindKeys(ka, nodeA, keccak256("e"), new bytes(64), v, _bls(keccak256("b")), new bytes(96));
        // no verifier deployed: fails closed
        vm.clearMockedCalls();
        vm.mockCall(address(0x0120), bytes(""), abi.encode(uint256(1)));
        vm.prank(alice);
        vm.expectRevert(ValidatorRegistryV2.BadKeySignature.selector);
        reg.bindKeys(ka, nodeA, keccak256("e"), new bytes(64), _vrf(1), _bls(keccak256("b")), new bytes(96));
        // revoked token
        _verifiers(true, true);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.KeysNotBound.selector, ka));
        reg.unbindKeys(ka);
        sbt.setLive(ka, false);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotTokenHolder.selector, ka));
        reg.bindKeys(ka, nodeA, keccak256("e"), new bytes(64), _vrf(1), _bls(keccak256("b")), new bytes(96));
    }

    function test_bindKeysDigestBindsEveryField() public view {
        bytes32 d = reg.bindKeysDigest(1, bytes32(uint256(2)), bytes32(uint256(3)), bytes32(uint256(4)), bytes32(uint256(5)), 0);
        assertTrue(d != reg.bindKeysDigest(9, bytes32(uint256(2)), bytes32(uint256(3)), bytes32(uint256(4)), bytes32(uint256(5)), 0));
        assertTrue(d != reg.bindKeysDigest(1, bytes32(uint256(9)), bytes32(uint256(3)), bytes32(uint256(4)), bytes32(uint256(5)), 0));
        assertTrue(d != reg.bindKeysDigest(1, bytes32(uint256(2)), bytes32(uint256(9)), bytes32(uint256(4)), bytes32(uint256(5)), 0));
        assertTrue(d != reg.bindKeysDigest(1, bytes32(uint256(2)), bytes32(uint256(3)), bytes32(uint256(9)), bytes32(uint256(5)), 0));
        assertTrue(d != reg.bindKeysDigest(1, bytes32(uint256(2)), bytes32(uint256(3)), bytes32(uint256(4)), bytes32(uint256(9)), 0));
        assertTrue(d != reg.bindKeysDigest(1, bytes32(uint256(2)), bytes32(uint256(3)), bytes32(uint256(4)), bytes32(uint256(5)), 1));
    }
    // ───────────── institution key sets (owner 2026-11-30 07:05Z) ─────────────

    address internal kyb = address(0xA77E);
    address internal instAdmin = address(0xAD);
    address internal carol = address(0xCA201);
    bytes32 internal constant OWNER = keccak256("owner-group-1");
    bytes32 internal constant OWNER2 = keccak256("owner-group-2");
    bytes32 internal constant INST = keccak256("inst-1");
    bytes32 internal constant INST2 = keccak256("inst-2");

    /// Carol is staff of INST (owner group OWNER) with one node on its hardware and one of her own.
    function _institutionSetup() internal returns (uint256 kc, bytes32 nodeI, bytes32 nodeC) {
        att.set(kyb, 2);
        vm.prank(kyb);
        reg.registerInstitution(INST, OWNER, instAdmin);
        kc = sbt.mint(carol);
        vm.prank(instAdmin);
        reg.offerStaff(INST, kc);
        vm.prank(carol);
        reg.acceptStaff(INST, kc);
        vm.prank(instAdmin);
        nodeI = reg.registerNode(keccak256("node-i"), new bytes(64), kc, INST, 2);
        vm.prank(carol);
        nodeC = reg.registerNode(keccak256("node-c"), new bytes(64), kc, bytes32(0), 0);
    }

    function _bindInst(bytes32 group, bytes32 node, bytes32 ed, uint256 vrfX, bytes32 bls) internal {
        vm.prank(instAdmin);
        reg.bindInstitutionKeys(group, node, ed, new bytes(64), _vrf(vrfX), _bls(bls), new bytes(96));
    }

    function test_institutionKeySetBindsToTheOwnerGroupNotAPerson() public {
        (uint256 kc, bytes32 nodeI,) = _institutionSetup();
        _bindInst(OWNER, nodeI, keccak256("ed-i"), 900, keccak256("bls-i"));
        ValidatorRegistryV2.KeySet memory ks = reg.institutionKeySetOf(OWNER);
        assertTrue(ks.live);
        assertEq(ks.nodeId, nodeI);
        ValidatorRegistryV2.KeyHolder memory h = reg.keyHolderOf(keccak256("ed-i"));
        assertEq(h.kind, reg.KEY_INSTITUTION());
        assertEq(h.ownerGroup, OWNER);
        assertEq(h.tokenId, 0, "bound to no person");
        assertFalse(reg.keySetOf(kc).live, "the staff operator's own key slot is untouched");
        assertEq(reg.institutionBindNonce(OWNER), 1);
    }

    /// TRIPWIRE: a staff member's key carries only her own weight; it can never be bound as the
    /// institution's key, for any key kind.
    function test_staffKeyCannotCastInstitutionWeight() public {
        (uint256 kc, bytes32 nodeI, bytes32 nodeC) = _institutionSetup();
        vm.prank(carol);
        reg.bindKeys(kc, nodeC, keccak256("ed-c"), new bytes(64), _vrf(700), _bls(keccak256("bls-c")), new bytes(96));
        bytes32 h = keccak256(abi.encode("ed25519", keccak256("ed-c")));
        vm.prank(instAdmin);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.KeyUsed.selector, h));
        reg.bindInstitutionKeys(OWNER, nodeI, keccak256("ed-c"), new bytes(64), _vrf(900), _bls(keccak256("bls-i")), new bytes(96));
        h = keccak256(abi.encode("vrf-p256", keccak256(abi.encode(uint256(700), uint256(701)))));
        vm.prank(instAdmin);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.KeyUsed.selector, h));
        reg.bindInstitutionKeys(OWNER, nodeI, keccak256("ed-i"), new bytes(64), _vrf(700), _bls(keccak256("bls-i")), new bytes(96));
        h = keccak256(abi.encode("bls12-381", keccak256(_bls(keccak256("bls-c")))));
        vm.prank(instAdmin);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.KeyUsed.selector, h));
        reg.bindInstitutionKeys(OWNER, nodeI, keccak256("ed-i"), new bytes(64), _vrf(900), _bls(keccak256("bls-c")), new bytes(96));
        ValidatorRegistryV2.KeyHolder memory k = reg.keyHolderOf(keccak256("ed-c"));
        assertEq(k.kind, reg.KEY_TOKEN());
        assertEq(k.tokenId, kc);
        assertEq(k.ownerGroup, bytes32(0), "a staff key names no owner group");
    }

    /// TRIPWIRE: an institution key never carries individual weight: it cannot be bound to a token.
    function test_institutionKeyCannotCarryIndividualWeight() public {
        (uint256 kc, bytes32 nodeI, bytes32 nodeC) = _institutionSetup();
        _bindInst(OWNER, nodeI, keccak256("ed-i"), 900, keccak256("bls-i"));
        bytes32 h = keccak256(abi.encode("ed25519", keccak256("ed-i")));
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.KeyUsed.selector, h));
        reg.bindKeys(kc, nodeC, keccak256("ed-i"), new bytes(64), _vrf(700), _bls(keccak256("bls-c")), new bytes(96));
        h = keccak256(abi.encode("bls12-381", keccak256(_bls(keccak256("bls-i")))));
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.KeyUsed.selector, h));
        reg.bindKeys(kc, nodeC, keccak256("ed-c"), new bytes(64), _vrf(700), _bls(keccak256("bls-i")), new bytes(96));
        // Nor can a staff member bind personal keys on the institution's node.
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotSigningNode.selector, nodeI));
        reg.bindKeys(kc, nodeI, keccak256("ed-c"), new bytes(64), _vrf(700), _bls(keccak256("bls-c")), new bytes(96));
    }

    function test_institutionKeyRefusals() public {
        (, bytes32 nodeI, bytes32 nodeC) = _institutionSetup();
        // not the admin (the staff operator included)
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotOwnerGroupAdmin.selector, OWNER));
        reg.bindInstitutionKeys(OWNER, nodeI, keccak256("e"), new bytes(64), _vrf(1), _bls(keccak256("b")), new bytes(96));
        // a node on own hardware
        vm.prank(instAdmin);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotSigningNode.selector, nodeC));
        reg.bindInstitutionKeys(OWNER, nodeC, keccak256("e"), new bytes(64), _vrf(1), _bls(keccak256("b")), new bytes(96));
        // a node of another owner group
        vm.prank(instAdmin);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotSigningNode.selector, nodeI));
        reg.bindInstitutionKeys(OWNER2, nodeI, keccak256("e"), new bytes(64), _vrf(1), _bls(keccak256("b")), new bytes(96));
        // same PoP rules: lengths
        vm.prank(instAdmin);
        vm.expectRevert(ValidatorRegistryV2.BadKeyLength.selector);
        reg.bindInstitutionKeys(OWNER, nodeI, keccak256("e"), new bytes(64), _vrf(1), _bls(keccak256("b")), new bytes(95));
        // bad signatures
        _verifiers(false, true);
        vm.prank(instAdmin);
        vm.expectRevert(ValidatorRegistryV2.BadKeySignature.selector);
        reg.bindInstitutionKeys(OWNER, nodeI, keccak256("e"), new bytes(64), _vrf(1), _bls(keccak256("b")), new bytes(96));
        _verifiers(true, false);
        vm.prank(instAdmin);
        vm.expectRevert(ValidatorRegistryV2.BadKeySignature.selector);
        reg.bindInstitutionKeys(OWNER, nodeI, keccak256("e"), new bytes(64), _vrf(1), _bls(keccak256("b")), new bytes(96));
        _verifiers(true, true);
        // one live set per group
        _bindInst(OWNER, nodeI, keccak256("ed-i"), 900, keccak256("bls-i"));
        vm.prank(instAdmin);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.InstitutionKeysAlreadyBound.selector, OWNER));
        reg.bindInstitutionKeys(OWNER, nodeI, keccak256("e2"), new bytes(64), _vrf(2), _bls(keccak256("b2")), new bytes(96));
        // a retired institution's node cannot sign
        vm.prank(instAdmin);
        reg.unbindInstitutionKeys(OWNER, INST);
        vm.prank(kyb);
        reg.retireInstitution(INST);
        vm.prank(instAdmin);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotSigningNode.selector, nodeI));
        reg.bindInstitutionKeys(OWNER, nodeI, keccak256("e3"), new bytes(64), _vrf(3), _bls(keccak256("b3")), new bytes(96));
    }

    function test_institutionKeyRotationAndSigningNodeRemoval() public {
        (uint256 kc, bytes32 nodeI,) = _institutionSetup();
        _bindInst(OWNER, nodeI, keccak256("ed-i"), 900, keccak256("bls-i"));
        vm.prank(instAdmin);
        reg.unbindInstitutionKeys(OWNER, INST);
        assertFalse(reg.institutionKeySetOf(OWNER).live);
        bytes32 h = keccak256(abi.encode("ed25519", keccak256("ed-i")));
        vm.prank(instAdmin);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.KeyUsed.selector, h));
        reg.bindInstitutionKeys(OWNER, nodeI, keccak256("ed-i"), new bytes(64), _vrf(901), _bls(keccak256("bls-j")), new bytes(96));
        _bindInst(OWNER, nodeI, keccak256("ed-j"), 901, keccak256("bls-j"));
        assertEq(reg.institutionBindNonce(OWNER), 2);
        vm.prank(instAdmin);
        reg.removeNode(nodeI);
        assertFalse(reg.institutionKeySetOf(OWNER).live, "keys live only on a live institution node");
        assertEq(reg.instNodesOf(kc), 0);
    }

    function test_bindInstitutionKeysDigestDiffersFromTokenDigest() public view {
        bytes32 g = bytes32(uint256(1));
        bytes32 d = reg.bindInstitutionKeysDigest(g, bytes32(uint256(2)), bytes32(uint256(3)), bytes32(uint256(4)), bytes32(uint256(5)), 0);
        assertTrue(d != reg.bindKeysDigest(1, bytes32(uint256(2)), bytes32(uint256(3)), bytes32(uint256(4)), bytes32(uint256(5)), 0), "domain separated");
        assertTrue(d != reg.bindInstitutionKeysDigest(bytes32(uint256(9)), bytes32(uint256(2)), bytes32(uint256(3)), bytes32(uint256(4)), bytes32(uint256(5)), 0));
        assertTrue(d != reg.bindInstitutionKeysDigest(g, bytes32(uint256(2)), bytes32(uint256(3)), bytes32(uint256(4)), bytes32(uint256(5)), 1));
    }
}
