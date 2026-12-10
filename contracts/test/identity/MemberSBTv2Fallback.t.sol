// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {AttestorRegistry} from "../../src/identity/AttestorRegistry.sol";
import {MemberSBTv2} from "../../src/identity/MemberSBTv2.sol";
import {CitrateMembershipVerifierV2} from "../../src/identity/zk/CitrateMembershipVerifierV2.sol";
import {NonRevocationReproof} from "../../src/identity/zk/NonRevocationReproof.sol";
import {IPausable} from "../../src/governance/IPausable.sol";
import {PauseSwitch} from "../helpers/PauseSwitch.sol";
import {ClassGovernorHarness, SunsetHarness} from "./fixtures/ClassGovernorHarness.sol";
import {TestStarkProver as P} from "./zk/fixtures/StarkMembershipOracle.sol";

/// @notice Owner round 7 item 5 (ADR_BN254 section 5.4): MemberSBTv2 is cut with exactly one
///         membership path per genesis. MODE_STARK keeps the anonymous 0x0131 proofs; MODE_ATTESTOR
///         is the fallback where a KYC attestor mints and re-attests directly. Each path refuses
///         the other's entry points. Runs the real AttestorRegistry and the real SBT.
contract MemberSBTv2FallbackTest is Test {
    AttestorRegistry internal reg;
    CitrateMembershipVerifierV2 internal ver;
    MemberSBTv2 internal stark;
    MemberSBTv2 internal att;

    address internal gov = address(0x60F);
    address internal kycA = address(0xA1);
    address internal kycC = address(0xC3);
    address internal kybB = address(0xB2);
    address internal slasher = address(0x51A5);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);
    uint64 internal constant WINDOW = 30 days;
    uint64 internal constant T0 = 1_800_000_000;
    bytes32 internal constant TAG_ALICE = keccak256("person alice");
    bytes32 internal constant TAG_BOB = keccak256("person bob");

    function _registry() internal returns (AttestorRegistry r) {
        AttestorRegistry.InitialAttestor[] memory init = new AttestorRegistry.InitialAttestor[](3);
        init[0] = AttestorRegistry.InitialAttestor(kycA, 1, 100, 3300);
        init[1] = AttestorRegistry.InitialAttestor(kycC, 1, 100, 2500);
        init[2] = AttestorRegistry.InitialAttestor(kybB, 2, 100, 3300);
        r = new AttestorRegistry(
            address(this),
            AttestorRegistry.Bounds({guardian: address(0x6A7D), mintEpochSeconds: 3600, maxMintCap: 500, maxGovCapBps: 3300}),
            init
        );
    }

    function _sbt(uint8 mode) internal returns (MemberSBTv2 s, AttestorRegistry r) {
        r = _registry();
        CitrateMembershipVerifierV2 v = new CitrateMembershipVerifierV2(r, 1 hours);
        s = new MemberSBTv2(r, v, address(this), WINDOW, slasher, mode);
        r.bindGovernor(address(new ClassGovernorHarness()));
        r.bindSunset(address(new SunsetHarness()));
        r.bindMinter(address(s));
        r.bindPause(IPausable(address(new PauseSwitch())));
        r.seal();
        s.bindGovernor(gov);
        s.seal();
        ver = v;
    }

    function setUp() public {
        vm.warp(T0);
        vm.etch(P.STARK, P.oracleCode());
        (stark,) = _sbt(1);
        (att, reg) = _sbt(2);
    }

    function test_theModeIsFixedAtConstructionAndChecked() public {
        assertEq(stark.membershipMode(), stark.MODE_STARK());
        assertEq(att.membershipMode(), att.MODE_ATTESTOR());
        for (uint8 m = 0; m < 5; m += 3) {
            vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.BadMode.selector, m));
            new MemberSBTv2(reg, ver, address(this), WINDOW, slasher, m);
        }
    }

    // ── MODE_ATTESTOR (the fallback) ──

    function test_anAttestorMintsAndTheRegistryBurnsTheDerivedNullifier() public {
        vm.prank(kycA);
        uint256 id = att.mintByAttestor(alice, TAG_ALICE);
        assertEq(id, 1);
        assertEq(att.ownerOf(1), alice);
        assertTrue(att.isLive(1) && att.isAttested(1));
        assertEq(att.attestedAt(1), T0);
        assertEq(att.mintAttestorOf(1), kycA);
        bytes memory n = att.attestorNullifier(TAG_ALICE);
        assertEq(n.length, 48);
        for (uint256 i; i < 12; ++i) {
            uint32 limb = uint32(bytes4(abi.encodePacked(n[4 * i], n[4 * i + 1], n[4 * i + 2], n[4 * i + 3])));
            assertLt(limb, 0x7f000001, "a canonical KoalaBear limb");
        }
        assertTrue(reg.isNullifierUsed(1, n), "one person tag, one nullifier, burned");
        assertEq(att.identityOf(1), att.identityKey(n));
        assertEq(att.tokenOfNullifier(n), 1);
    }

    function test_onePersonOneTokenAcrossAttestors() public {
        vm.prank(kycA);
        att.mintByAttestor(alice, TAG_ALICE);
        bytes32 id = att.identityKey(att.attestorNullifier(TAG_ALICE));
        vm.prank(kycC);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.IdentityExists.selector, id));
        att.mintByAttestor(bob, TAG_ALICE);
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.WalletHasToken.selector, alice));
        att.mintByAttestor(alice, TAG_BOB);
    }

    function test_onlyAKycIndividualAttestorMints() public {
        for (uint256 k; k < 2; ++k) {
            address who = k == 0 ? kybB : address(0xBAD);
            vm.prank(who);
            vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.NotAttestor.selector, who));
            att.mintByAttestor(alice, TAG_ALICE);
        }
        vm.prank(kycA);
        vm.expectRevert(MemberSBTv2.ZeroPersonTag.selector);
        att.mintByAttestor(alice, bytes32(0));
        vm.prank(kycA);
        vm.expectRevert(MemberSBTv2.ZeroAddress.selector);
        att.mintByAttestor(address(0), TAG_ALICE);
    }

    function test_theBoundAttestorReattestsAndARevokedMemberLapses() public {
        vm.prank(kycA);
        att.mintByAttestor(alice, TAG_ALICE);
        vm.warp(T0 + WINDOW - 1 days);
        vm.prank(kycA);
        att.reattest(1);
        assertEq(att.attestedAt(1), T0 + WINDOW - 1 days, "dated now");
        assertEq(att.reproofNonce(1), 1);
        // Another attestor cannot refresh it (pinned to the bound attestor).
        vm.prank(kycC);
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.SameAttestor.selector, uint256(1)));
        att.reattest(1);
        // Not re-attested (revoked by its attestor): weight 0 after d.
        vm.warp(T0 + 2 * WINDOW);
        assertFalse(att.isAttested(1), "lapses without a re-attestation (INV-I7)");
        vm.prank(address(0xBAD));
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.NotAttestor.selector, address(0xBAD)));
        att.reattest(1);
    }

    function test_theProofPathsAreOffInTheFallback() public {
        CitrateMembershipVerifierV2.MembershipProofV2 memory p =
            P.prove(ver, P.digest("root"), P.digest("n"), ver.mintMessage(address(att), alice));
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.WrongMode.selector, uint8(2)));
        att.mint(alice, p, kycA);
        vm.prank(kycA);
        att.mintByAttestor(alice, TAG_ALICE);
        vm.expectRevert(NonRevocationReproof.ProofPathOff.selector);
        att.reprove(1, p);
        vm.expectRevert(NonRevocationReproof.ProofPathOff.selector);
        att.migrateAttestor(1, kycC, p);
    }

    // ── MODE_STARK: the attestor entry points are off ──

    function test_theAttestorPathIsOffInStarkMode() public {
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.WrongMode.selector, uint8(1)));
        stark.mintByAttestor(alice, TAG_ALICE);
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.WrongMode.selector, uint8(1)));
        stark.reattest(1);
    }

    function testFuzz_distinctPersonTagsGiveDistinctNullifiers(bytes32 a, bytes32 b) public view {
        vm.assume(a != b);
        assertTrue(keccak256(att.attestorNullifier(a)) != keccak256(att.attestorNullifier(b)));
    }
}
