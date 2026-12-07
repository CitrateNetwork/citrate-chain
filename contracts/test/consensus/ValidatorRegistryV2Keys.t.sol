// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {ValidatorRegistryV2} from "../../src/consensus/ValidatorRegistryV2.sol";
import {FixtureSBT, FixturePool, FixtureAttestors, FixtureGovernor} from "./ValidatorRegistryV2.t.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";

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
    FixturePool internal stk;
    FixtureGovernor internal gov;
    FixtureAttestors internal att;

    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);
    uint256 internal ka;
    uint256 internal kb;
    bytes32 internal nodeA;
    bytes32 internal nodeA2;
    bytes32 internal nodeB;

    function setUp() public {
        vm.warp(1_900_000_000);
        att = new FixtureAttestors();
        reg = new ValidatorRegistryV2(address(this), att);
        sbt = new FixtureSBT(address(reg));
        stk = new FixturePool(address(reg));
        reg.bindMemberSbt(address(sbt));
        reg.bindGrantPool(address(stk));
        gov = new FixtureGovernor(14 days, 2000);
        reg.bindGovernor(address(gov));
        reg.seal();
        _verifiers(true, true);
        ka = sbt.mint(alice);
        kb = sbt.mint(bob);
        for (uint256 t = ka; t <= kb; ++t) {
            sbt.set(t, uint64(vm.getBlockTimestamp() + 30 days));
            stk.set(t, 10_000 ether);
        }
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

    /// TRIPWIRE INV-C5 (CommitteeFinality_vrfkey.negative.cfg, CRY-M2): a validator or VRF key bound
    /// to one token can never bind to another. BLS keys are not burned on chain (A2C-01): see below.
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

    /// TRIPWIRE: a staff member's key carries only her own weight; her validator and VRF keys can
    /// never be bound as the institution's keys (a shared BLS key is resolved by the node, A2C-01).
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
        reg.unbindInstitutionKeys(OWNER);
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
        reg.unbindInstitutionKeys(OWNER);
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
    // ───────────── A2C-01: no BLS squatting ─────────────

    /// RED TEST (A2C-01): an attacker front-runs with the victim's BLS public key, fresh ed25519 and
    /// VRF keys of its own and a garbage PoP, and repeats after unbindKeys. The victim's bind still
    /// succeeds, and its later bindSeq lets the node keep it: the attacker's PoP fails, so the node
    /// gives the attacker's set weight 0 and the earliest PoP-valid set for that BLS key is the victim's.
    function test_A2C01_frontRunWithVictimsBlsKeyDoesNotBlockTheVictim() public {
        bytes memory victimBls = _bls(keccak256("victim-bls"));
        vm.prank(bob);
        reg.bindKeys(kb, nodeB, keccak256("atk-ed-1"), new bytes(64), _vrf(4_000), victimBls, new bytes(96));
        vm.prank(bob);
        reg.unbindKeys(kb);
        vm.prank(bob);
        reg.bindKeys(kb, nodeB, keccak256("atk-ed-2"), new bytes(64), _vrf(4_100), victimBls, new bytes(96));
        bytes memory pop = abi.encodePacked(keccak256("valid-pop-1"), keccak256("valid-pop-2"), keccak256("valid-pop-3"));
        vm.prank(alice);
        reg.bindKeys(ka, nodeA, keccak256("victim-ed"), new bytes(64), _vrf(4_200), victimBls, pop);
        ValidatorRegistryV2.KeySet memory v = reg.keySetOf(ka);
        ValidatorRegistryV2.KeySet memory a = reg.keySetOf(kb);
        assertTrue(v.live, "victim bound");
        assertEq(v.blsKey, victimBls);
        assertEq(v.blsPop, pop, "victim's PoP stored for the node's check");
        assertTrue(a.bindSeq < v.bindSeq, "the node resolves by bindSeq among PoP-valid sets only");
    }

    // ───────────── A2C-14: only castable weight counts ─────────────

    function test_A2C14_noLiveKeySetNoWeightInW() public {
        assertEq(reg.individualWeight(ka), 65_536, "eligible");
        assertEq(reg.castableIndividualWeight(ka), 0, "no key set: not castable");
        (,,,, uint256 wInd,) = reg.computeWeights();
        assertEq(wInd, 0, "uncastable weight stays out of W and the caps");
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        (,,,, wInd,) = reg.computeWeights();
        assertEq(wInd, 65_536, "castable once the key set is live");
        (, uint256[] memory page,) = reg.tokenSnapshot(0, 10);
        assertEq(page[0], 65_536);
        assertEq(page[1], 0, "bob: no key set");
    }

    function test_A2C14_institutionWeightNeedsTheGroupKeySet() public {
        (uint256 kc, bytes32 nodeI,) = _institutionSetup();
        sbt.set(kc, uint64(vm.getBlockTimestamp() + 30 days));
        assertEq(reg.ownerRaw(OWNER), 65_536, "eligible: min(fleet(1), 2 x 1) = 1");
        assertEq(reg.castableOwnerRaw(OWNER), 0, "no institution key set: not castable");
        (, uint256[] memory raw,,) = reg.ownerSnapshot(0, 5);
        assertEq(raw[0], 0, "the snapshot registry_sync reads carries castable raw weight");
        _bindInst(OWNER, nodeI, keccak256("ed-i"), 900, keccak256("bls-i"));
        assertEq(reg.castableOwnerRaw(OWNER), 65_536);
        (, raw,,) = reg.ownerSnapshot(0, 5);
        assertEq(raw[0], 65_536);
    }

    // ───────────── A2C-13: institution key sets follow their institutions ─────────────

    function test_A2C13_mergeRetiresTheOldGroupsSet() public {
        (, bytes32 nodeI,) = _institutionSetup();
        _bindInst(OWNER, nodeI, keccak256("ed-i"), 900, keccak256("bls-i"));
        vm.prank(kyb);
        reg.setInstitutionOwner(INST, OWNER2);
        assertFalse(reg.institutionKeySetOf(OWNER).live, "OWNER's set may not sign for OWNER2's node");
        _bindInst(OWNER2, nodeI, keccak256("ed-i2"), 901, keccak256("bls-i2"));
        assertTrue(reg.institutionKeySetOf(OWNER2).live);
        vm.prank(instAdmin);
        reg.removeNode(nodeI);
        assertFalse(reg.institutionKeySetOf(OWNER2).live, "removal finds the group that signs on the node");
    }

    function test_A2C13_retireInstitutionRetiresTheSet() public {
        (, bytes32 nodeI,) = _institutionSetup();
        _bindInst(OWNER, nodeI, keccak256("ed-i"), 900, keccak256("bls-i"));
        vm.prank(kyb);
        reg.retireInstitution(INST);
        assertFalse(reg.institutionKeySetOf(OWNER).live);
        vm.prank(instAdmin);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.InstitutionKeysNotBound.selector, OWNER));
        reg.unbindInstitutionKeys(OWNER);
    }

    function test_A2C13_unbindByTheHostingAdminOnly() public {
        (, bytes32 nodeI,) = _institutionSetup();
        _bindInst(OWNER, nodeI, keccak256("ed-i"), 900, keccak256("bls-i"));
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotOwnerGroupAdmin.selector, OWNER));
        reg.unbindInstitutionKeys(OWNER);
        vm.prank(instAdmin);
        reg.unbindInstitutionKeys(OWNER);
        assertFalse(reg.institutionKeySetOf(OWNER).live);
    }

    // ───────────── A2C-03: equivocation slashes through NodeGrantPool and MemberSBTv2 ─────────────

    bytes32 internal constant GENESIS = keccak256("tok1b-genesis");

    function _le64(uint64 x) internal pure returns (bytes8 out) {
        bytes memory b = new bytes(8);
        for (uint256 i; i < 8; ++i) b[i] = bytes1(uint8(x >> (8 * i)));
        out = bytes8(b);
    }

    function _vote(uint64 height, bytes32 blockHash) internal view returns (bytes memory) {
        return abi.encodePacked(
            bytes21("CITRATE-CHECKPOINT-V2"),
            _le64(uint64(block.chainid)),
            GENESIS,
            _le64(uint64(block.timestamp / E.COMMITTEE_EPOCH_SECONDS)), // any epoch: the registry ignores it (option A)
            _le64(height),
            blockHash,
            bytes32(uint256(1)),
            bytes32(uint256(2))
        );
    }

    /// A vote with an explicit epoch field. The registry never interprets the epoch (option A on
    /// #548): only the height ages the evidence.
    function _voteAt(uint64 height, uint64 epoch, bytes32 blockHash) internal view returns (bytes memory) {
        return abi.encodePacked(
            bytes21("CITRATE-CHECKPOINT-V2"),
            _le64(uint64(block.chainid)),
            GENESIS,
            _le64(epoch),
            _le64(height),
            blockHash,
            bytes32(uint256(1)),
            bytes32(uint256(2))
        );
    }

    /// The evidence window in blocks: the generated seconds over the generated slot length.
    uint256 internal constant WINDOW_BLOCKS = E.COMMITTEE_EVIDENCE_WINDOW_SECONDS / E.GENESIS_SLOT_SECONDS;

    function _recordGenesis() internal {
        vm.roll(10);
        vm.setBlockhash(0, GENESIS);
        reg.recordGenesisHash();
    }

    function test_A2C03_tokenEquivocationSlashesBondAndSuspendsSbt() public {
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        vm.expectRevert(ValidatorRegistryV2.GenesisNotRecorded.selector);
        reg.submitEquivocation(keccak256("ed-a"), _vote(5, "x"), new bytes(64), _vote(5, "y"), new bytes(64));
        _recordGenesis();
        assertEq(reg.genesisHash(), GENESIS);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.UnknownKey.selector, keccak256("nobody")));
        reg.submitEquivocation(keccak256("nobody"), _vote(5, "x"), new bytes(64), _vote(5, "y"), new bytes(64));
        vm.prank(bob); // anyone may submit
        reg.submitEquivocation(keccak256("ed-a"), _vote(5, "x"), new bytes(64), _vote(5, "y"), new bytes(64));
        assertTrue(reg.tokenSlashed(ka));
        assertTrue(stk.slashedWith(ka) != bytes32(0), "NodeGrantPool.slash called with the evidence id");
        assertTrue(sbt.suspended(ka), "MemberSBTv2.suspend called");
        assertFalse(reg.keySetOf(ka).live, "key set retired");
        assertEq(reg.castableIndividualWeight(ka), 0);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.EvidenceUsed.selector, stk.slashedWith(ka)));
        reg.submitEquivocation(keccak256("ed-a"), _vote(5, "y"), new bytes(64), _vote(5, "x"), new bytes(64));
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.TokenSlashed.selector, ka));
        reg.submitEquivocation(keccak256("ed-a"), _vote(6, "x"), new bytes(64), _vote(6, "y"), new bytes(64));
    }

    function test_A2C03_lateEvidenceAfterRotationStillSlashes() public {
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        vm.prank(alice);
        reg.unbindKeys(ka);
        _bind(alice, ka, nodeA, keccak256("ed-a2"), 102, keccak256("bls-a2"));
        _recordGenesis();
        reg.submitEquivocation(keccak256("ed-a"), _vote(5, "x"), new bytes(64), _vote(5, "y"), new bytes(64));
        assertTrue(reg.tokenSlashed(ka), "the old key is still attributed to its token");
        assertFalse(reg.keySetOf(ka).live, "the rotated set dies too");
        sbt.setLive(ka, true); // even if governance lifts the suspension
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.TokenSlashed.selector, ka));
        reg.bindKeys(ka, nodeA2, keccak256("ed-a3"), new bytes(64), _vrf(104), _bls(keccak256("bls-a3")), new bytes(96));
    }

    function test_A2C03_badEvidenceIsRefused() public {
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        _recordGenesis();
        vm.expectRevert(abi.encodeWithSignature("SameBlock(bytes32)", bytes32("x")));
        reg.submitEquivocation(keccak256("ed-a"), _vote(5, "x"), new bytes(64), _vote(5, "x"), new bytes(64));
        vm.expectRevert(abi.encodeWithSignature("HeightMismatch(uint64,uint64)", uint64(5), uint64(6)));
        reg.submitEquivocation(keccak256("ed-a"), _vote(5, "x"), new bytes(64), _vote(6, "y"), new bytes(64));
        _verifiers(false, true);
        vm.expectRevert(abi.encodeWithSignature("BadSignature()"));
        reg.submitEquivocation(keccak256("ed-a"), _vote(5, "x"), new bytes(64), _vote(5, "y"), new bytes(64));
        assertFalse(reg.tokenSlashed(ka));
    }

    function test_A2C03_institutionEquivocationBarsTheGroup() public {
        (, bytes32 nodeI,) = _institutionSetup();
        _bindInst(OWNER, nodeI, keccak256("ed-i"), 900, keccak256("bls-i"));
        _recordGenesis();
        reg.submitEquivocation(keccak256("ed-i"), _vote(5, "x"), new bytes(64), _vote(5, "y"), new bytes(64));
        assertTrue(reg.institutionSlashed(OWNER));
        assertFalse(reg.institutionKeySetOf(OWNER).live);
        assertEq(reg.castableOwnerRaw(OWNER), 0);
        vm.prank(instAdmin);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.OwnerGroupSlashed.selector, OWNER));
        reg.bindInstitutionKeys(OWNER, nodeI, keccak256("ed-j"), new bytes(64), _vrf(950), _bls(keccak256("bls-j")), new bytes(96));
    }

    function test_recordGenesisHashOnce() public {
        vm.roll(300); // blockhash(0) is gone after 256 blocks
        vm.expectRevert(ValidatorRegistryV2.GenesisHashUnavailable.selector);
        reg.recordGenesisHash();
        vm.roll(10);
        vm.setBlockhash(0, GENESIS);
        reg.recordGenesisHash();
        vm.expectRevert(ValidatorRegistryV2.GenesisAlreadyRecorded.selector);
        reg.recordGenesisHash();
    }
    // ───────────── overall lead's decisions (owner-delegated), 2026-11-30 ─────────────

    /// (2) The registry refuses evidence older than the generated 14-day window, in blocks
    /// (COMMITTEE_EVIDENCE_WINDOW_SECONDS / GENESIS_SLOT_SECONDS), counted from the votes' height.
    function test_evidenceTooOldIsRefusedAtTheRegistry() public {
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        _recordGenesis();
        bytes memory va = _vote(5, "x");
        bytes memory vb = _vote(5, "y");
        // The hash was recorded at block 10, after height 5, so the window runs from block 10.
        assertEq(reg.genesisHashSetAtBlock(), 10);
        uint256 until = 10 + WINDOW_BLOCKS;
        assertEq(E.COMMITTEE_EVIDENCE_WINDOW_SECONDS, 14 days, "one generated constant");
        assertEq(WINDOW_BLOCKS, 1_209_600, "1 s slots: 14 days of blocks");
        vm.roll(until + 1);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.EvidenceTooOld.selector, uint64(5), until));
        reg.submitEquivocation(keccak256("ed-a"), va, new bytes(64), vb, new bytes(64));
        assertFalse(reg.tokenSlashed(ka));
        vm.roll(until); // the last accepted block
        reg.submitEquivocation(keccak256("ed-a"), va, new bytes(64), vb, new bytes(64));
        assertTrue(reg.tokenSlashed(ka));
    }

    /// RED TEST (#548 option A): evidence at a realistic snapshot height, whose epoch field holds
    /// a snapshot height (the r1007 convention), is accepted inside the window. The registry does
    /// not read the epoch, so the node's epoch convention cannot age the evidence.
    function test_optionA_realisticHeightAcceptedInsideWindow() public {
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        _recordGenesis();
        vm.roll(10_000 + 3); // three blocks deep, as the finality driver votes
        reg.submitEquivocation(
            keccak256("ed-a"), _voteAt(10_000, 9_990, "x"), new bytes(64), _voteAt(10_000, 9_990, "y"), new bytes(64)
        );
        assertTrue(reg.tokenSlashed(ka));
    }

    /// RED TEST (#548 option A): the same evidence is refused one block after the window.
    function test_optionA_refusedOneBlockAfterWindow() public {
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        _recordGenesis();
        bytes memory va = _voteAt(10_000, 9_990, "x");
        bytes memory vb = _voteAt(10_000, 9_990, "y");
        uint256 until = 10_000 + WINDOW_BLOCKS;
        vm.roll(until + 1);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.EvidenceTooOld.selector, uint64(10_000), until));
        reg.submitEquivocation(keccak256("ed-a"), va, new bytes(64), vb, new bytes(64));
        vm.roll(until);
        reg.submitEquivocation(keccak256("ed-a"), va, new bytes(64), vb, new bytes(64));
        assertTrue(reg.tokenSlashed(ka));
    }

    /// RED TEST (#548 option A): evidence from a height above block.number is refused.
    function test_optionA_futureHeightRefused() public {
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        _recordGenesis();
        vm.roll(5_000);
        bytes memory va = _voteAt(5_001, 0, "x");
        bytes memory vb = _voteAt(5_001, 0, "y");
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.EvidenceFromFuture.selector, uint64(5_001), uint256(5_000)));
        reg.submitEquivocation(keccak256("ed-a"), va, new bytes(64), vb, new bytes(64));
        vm.roll(5_001); // the vote's own height is not the future
        reg.submitEquivocation(keccak256("ed-a"), va, new bytes(64), vb, new bytes(64));
        assertTrue(reg.tokenSlashed(ka));
    }

    /// RED TEST (#548 option A): an epoch field far in the "future" (a timestamp-derived epoch on
    /// a chain at height 10,000) neither helps nor hurts: only the height counts.
    function test_optionA_epochFieldIsNotInterpreted() public {
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        _recordGenesis();
        bytes memory va = _voteAt(10_000, type(uint64).max, "x");
        bytes memory vb = _voteAt(10_000, 0, "y");
        vm.roll(10_000 + WINDOW_BLOCKS + 1);
        vm.expectRevert(
            abi.encodeWithSelector(ValidatorRegistryV2.EvidenceTooOld.selector, uint64(10_000), 10_000 + WINDOW_BLOCKS)
        );
        reg.submitEquivocation(keccak256("ed-a"), va, new bytes(64), vb, new bytes(64));
    }

    function _barGroup() internal returns (bytes32 nodeI, bytes32 evidenceId) {
        (, nodeI,) = _institutionSetup();
        _bindInst(OWNER, nodeI, keccak256("ed-i"), 900, keccak256("bls-i"));
        _recordGenesis();
        reg.submitEquivocation(keccak256("ed-i"), _vote(5, "x"), new bytes(64), _vote(5, "y"), new bytes(64));
        evidenceId = reg.institutionBarEvidence(OWNER);
        assertTrue(evidenceId != bytes32(0));
        assertTrue(reg.institutionSlashed(OWNER));
    }

    /// (1) RED TEST: no path but a passed Parameter- or Attestor-class SbtGovernor proposal,
    /// citing the evidence record, clears the bar; never by time; nothing is restored.
    function test_institutionBarLiftsOnlyByGovernanceProposal() public {
        (bytes32 nodeI, bytes32 ev) = _barGroup();
        bytes memory lift = abi.encodeCall(ValidatorRegistryV2.liftInstitutionBar, (OWNER, ev));
        // anyone, the ceremony deployer (this test), the institution admin
        vm.expectRevert(ValidatorRegistryV2.NotGovernanceProposal.selector);
        reg.liftInstitutionBar(OWNER, ev);
        vm.prank(instAdmin);
        vm.expectRevert(ValidatorRegistryV2.NotGovernanceProposal.selector);
        reg.liftInstitutionBar(OWNER, ev);
        // the governor itself, but not executing a proposal
        vm.prank(address(gov));
        vm.expectRevert(ValidatorRegistryV2.NotGovernanceProposal.selector);
        reg.liftInstitutionBar(OWNER, ev);
        // a General-class proposal
        vm.expectRevert(ValidatorRegistryV2.NotGovernanceProposal.selector);
        gov.execute(0, address(reg), lift);
        // time never lifts it
        vm.warp(block.timestamp + 3_650 days);
        assertTrue(reg.institutionSlashed(OWNER), "no lift by time");
        vm.prank(instAdmin);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.OwnerGroupSlashed.selector, OWNER));
        reg.bindInstitutionKeys(OWNER, nodeI, keccak256("ed-j"), new bytes(64), _vrf(950), _bls(keccak256("bls-j")), new bytes(96));
        // the proposal must cite the evidence record that barred the group
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.WrongEvidence.selector, OWNER, bytes32(uint256(1))));
        gov.execute(1, address(reg), abi.encodeCall(ValidatorRegistryV2.liftInstitutionBar, (OWNER, bytes32(uint256(1)))));
        // a Parameter-class proposal naming the group and citing the evidence lifts it
        gov.execute(1, address(reg), lift);
        assertFalse(reg.institutionSlashed(OWNER));
        assertEq(reg.institutionBarEvidence(OWNER), bytes32(0));
        // nothing restored: the old key set stays dead and its keys stay burned
        assertFalse(reg.institutionKeySetOf(OWNER).live);
        bytes32 h = keccak256(abi.encode("ed25519", keccak256("ed-i")));
        vm.prank(instAdmin);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.KeyUsed.selector, h));
        reg.bindInstitutionKeys(OWNER, nodeI, keccak256("ed-i"), new bytes(64), _vrf(951), _bls(keccak256("bls-k")), new bytes(96));
        _bindInst(OWNER, nodeI, keccak256("ed-new"), 952, keccak256("bls-new"));
        assertTrue(reg.institutionKeySetOf(OWNER).live, "a NEW key set after the lift");
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotBarred.selector, OWNER));
        gov.execute(2, address(reg), lift); // nothing left to lift
    }

    function test_institutionBarLiftByAttestorClass() public {
        (, bytes32 ev) = _barGroup();
        gov.execute(2, address(reg), abi.encodeCall(ValidatorRegistryV2.liftInstitutionBar, (OWNER, ev)));
        assertFalse(reg.institutionSlashed(OWNER));
    }

    /// A token's slash has no lift path at all: governance cannot rebind a slashed token's keys.
    function test_tokenSlashHasNoLiftPath() public {
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        _recordGenesis();
        reg.submitEquivocation(keccak256("ed-a"), _vote(5, "x"), new bytes(64), _vote(5, "y"), new bytes(64));
        bytes32 g = bytes32(uint256(ka)); // even a lift naming the token id as a group does nothing
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotBarred.selector, g));
        gov.execute(1, address(reg), abi.encodeCall(ValidatorRegistryV2.liftInstitutionBar, (g, bytes32(0))));
        assertTrue(reg.tokenSlashed(ka));
    }
    // ───────────── TOK-REV-9 on #548 ─────────────

    /// RED TEST (P1): a lapsed equivocator is still suspended, and a later re-proof cannot revive it.
    function test_lapsedEquivocatorIsSuspended() public {
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        _recordGenesis();
        sbt.setLapsed(ka, true); // the holder let its attestation lapse
        assertEq(sbt.statusOf(ka), 3);
        reg.submitEquivocation(keccak256("ed-a"), _vote(5, "x"), new bytes(64), _vote(5, "y"), new bytes(64));
        assertTrue(sbt.suspended(ka), "suspended from Lapsed");
        assertEq(sbt.statusOf(ka), 2);
        vm.expectRevert(bytes("suspended is sticky"));
        sbt.reprove(ka);
    }

    /// RED TEST (P2a): nothing records a genesis hash before the seal (the ceremony devnet state is
    /// dumped into block 0; the builder also asserts the slot is zero).
    function test_genesisHashNotRecordableBeforeSeal() public {
        ValidatorRegistryV2 r2 = new ValidatorRegistryV2(address(this), att);
        vm.roll(10);
        vm.setBlockhash(0, keccak256("devnet-genesis"));
        vm.expectRevert(ValidatorRegistryV2.NotSealed.selector);
        r2.recordGenesisHash();
        assertEq(r2.genesisHash(), bytes32(0), "block-0 state carries no genesis hash");
    }

    /// RED TEST (P2b): when the 256-block window is missed, only a Parameter/Attestor-class
    /// governance proposal can set the hash, once, never to zero.
    function test_missedGenesisWindowRecoversOnlyByGovernance() public {
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        vm.roll(300);
        vm.expectRevert(ValidatorRegistryV2.GenesisHashUnavailable.selector);
        reg.recordGenesisHash();
        bytes memory set = abi.encodeCall(ValidatorRegistryV2.setGenesisHash, (GENESIS));
        vm.expectRevert(ValidatorRegistryV2.NotGovernanceProposal.selector);
        reg.setGenesisHash(GENESIS); // anyone / the deployer
        vm.expectRevert(ValidatorRegistryV2.NotGovernanceProposal.selector);
        gov.execute(0, address(reg), set); // General class
        vm.expectRevert(ValidatorRegistryV2.ZeroId.selector);
        gov.execute(1, address(reg), abi.encodeCall(ValidatorRegistryV2.setGenesisHash, (bytes32(0))));
        gov.execute(2, address(reg), set); // Attestor class
        assertEq(reg.genesisHash(), GENESIS);
        vm.expectRevert(ValidatorRegistryV2.GenesisAlreadyRecorded.selector);
        gov.execute(1, address(reg), abi.encodeCall(ValidatorRegistryV2.setGenesisHash, (keccak256("other"))));
        reg.submitEquivocation(keccak256("ed-a"), _vote(5, "x"), new bytes(64), _vote(5, "y"), new bytes(64));
        assertTrue(reg.tokenSlashed(ka), "slashing works after the recovery");
    }

    /// RED TEST (TOK-REV-10 P2 on #548; TOK1B lead decision, owner-confirmed 2026-11-30): the 14-day
    /// evidence window starts at the LATER of the end of the votes' epoch and the time the genesis
    /// hash was set, so an equivocation from the first days stays slashable after a governance
    /// recovery that takes longer than the window (7 d vote + 2 d reveal + 14 d timelock).
    function test_earlyEquivocationSlashableAfterLateGenesisRecovery() public {
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        bytes memory va = _vote(5, "x"); // signed in the first blocks after genesis
        bytes memory vb = _vote(5, "y");
        // The 256-block window was missed and the governance recovery lands after the 14-day window
        // (23 days of 1 s blocks).
        vm.roll(23 days / E.GENESIS_SLOT_SECONDS);
        vm.warp(block.timestamp + 23 days);
        gov.execute(1, address(reg), abi.encodeCall(ValidatorRegistryV2.setGenesisHash, (GENESIS)));
        assertEq(reg.genesisHashSetAt(), block.timestamp);
        assertEq(reg.genesisHashSetAtBlock(), block.number);
        reg.submitEquivocation(keccak256("ed-a"), va, new bytes(64), vb, new bytes(64));
        assertTrue(reg.tokenSlashed(ka), "early evidence still lands after a late recovery");
    }

    /// The window still closes: 14 days of blocks after the hash was set, evidence from before is
    /// refused.
    function test_evidenceWindowClosesFourteenDaysAfterLateRecovery() public {
        _bind(alice, ka, nodeA, keccak256("ed-a"), 100, keccak256("bls-a"));
        bytes memory va = _vote(5, "x");
        bytes memory vb = _vote(5, "y");
        uint256 setAt = 23 days / E.GENESIS_SLOT_SECONDS;
        vm.roll(setAt);
        gov.execute(1, address(reg), abi.encodeCall(ValidatorRegistryV2.setGenesisHash, (GENESIS)));
        uint256 until = setAt + WINDOW_BLOCKS;
        vm.roll(until + 1);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.EvidenceTooOld.selector, uint64(5), until));
        reg.submitEquivocation(keccak256("ed-a"), va, new bytes(64), vb, new bytes(64));
        vm.roll(until); // the last accepted block
        reg.submitEquivocation(keccak256("ed-a"), va, new bytes(64), vb, new bytes(64));
        assertTrue(reg.tokenSlashed(ka));
    }

    /// recordGenesisHash also stamps the time and the block, so the normal path is unchanged
    /// (window from the votes' height).
    function test_recordGenesisHashStampsTime() public {
        _recordGenesis();
        assertEq(reg.genesisHashSetAt(), block.timestamp);
        assertEq(reg.genesisHashSetAtBlock(), block.number);
    }
}
