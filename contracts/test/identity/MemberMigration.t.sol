// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {CitrateMemberSBT} from "../../src/core_membership/CitrateMemberSBT.sol";
import {MembershipSBT} from "../../src/coop/MembershipSBT.sol";
import {KYCRegistry} from "../../src/KYCRegistry.sol";
import {AttestorRegistry} from "../../src/identity/AttestorRegistry.sol";
import {MemberSBTv2} from "../../src/identity/MemberSBTv2.sol";
import {RootBoundVerifier} from "./fixtures/RootBoundVerifier.sol";
import {ICitrateMembershipVerifier} from "../../src/identity/ICitrateMembershipVerifier.sol";

/// @notice TOK1B ID-S3 I3-5 migration test: holders of CitrateMemberSBT (v1, r1007) and coop
///         MembershipSBT re-prove into MemberSBT v2 on the TOK1B genesis. Plan:
///         docs/tok1b/I3-5_MEMBERSHIP_MIGRATION.md. Nothing is copied from the legacy contracts;
///         the only bridge is the person's own membership proof.
contract MemberMigrationTest is Test {
    CitrateMemberSBT internal v1;
    MembershipSBT internal coop;
    KYCRegistry internal kyc;
    AttestorRegistry internal reg;
    MemberSBTv2 internal v2;
    RootBoundVerifier internal ver;

    address internal gov = address(0x60F);
    address internal kycA = address(0xA1);
    address internal kycC = address(0xC3);
    address internal alice = address(0xA11CE); // v1 holder wallet
    address internal aliceCoop = address(0xA11CF); // the same person's coop seat wallet
    address internal bob = address(0xB0B);

    bytes32 internal constant ALICE_SUBHASH = keccak256("oidc-sub-of-alice");
    uint256 internal constant N_ALICE = 4242; // one person, one secret, one nullifier
    uint256 internal constant ROOT = 99;

    function setUp() public {
        vm.warp(1_800_000_000);
        // Legacy (r1007-era) contracts, as deployed today.
        v1 = new CitrateMemberSBT(address(this));
        kyc = new KYCRegistry(address(this), address(this));
        bytes32[] memory none = new bytes32[](0);
        coop = new MembershipSBT(address(kyc), none, address(this), address(this));

        // TOK1B genesis contracts.
        reg = new AttestorRegistry(gov, 1 days);
        ver = new RootBoundVerifier(reg, 1 hours);
        v2 = new MemberSBTv2(reg, ver, gov, 30 days);
        vm.startPrank(gov);
        reg.addAttestor(kycA, 1, 100, 5000);
        reg.addAttestor(kycC, 1, 100, 5000);
        reg.setMinter(1, address(v2));
        vm.stopPrank();
        uint256[] memory c = new uint256[](1);
        c[0] = 7;
        vm.prank(kycA);
        reg.commit(1, c, ROOT);
        c[0] = 8;
        vm.prank(kycC);
        reg.commit(1, c, ROOT + 1);
    }

    function _proofFor(address to, uint256 root, uint256 n)
        internal
        view
        returns (ICitrateMembershipVerifier.MembershipProof memory p)
    {
        p.merkleTreeDepth = 20;
        p.merkleTreeRoot = root;
        p.nullifier = n;
        p.scope = ver.sbtScope();
        p.points[0] = ver.expected(root, n, ver.mintMessage(address(v2), to));
    }

    function _reprove(address to, address att, uint256 root, uint256 n) internal returns (uint256) {
        ICitrateMembershipVerifier.MembershipProof memory p = _proofFor(to, root, n);
        return v2.mint(att, p, to);
    }

    function _wroteValue(address target, bytes32 value) internal returns (bool) {
        (, bytes32[] memory writes) = vm.accesses(target);
        for (uint256 i; i < writes.length; ++i) {
            if (vm.load(target, writes[i]) == value) return true;
        }
        return false;
    }

    // ── 1. A v1 holder re-proves once; the identifier stays behind ─────

    /// Positive control: the storage check finds v1's subHash, so it can bite.
    function test_control_v1MintStoresTheIdentifierHash() public {
        vm.record();
        v1.mintMember(alice, ALICE_SUBHASH, uint64(block.timestamp), uint64(block.timestamp + 365 days));
        assertTrue(_wroteValue(address(v1), ALICE_SUBHASH));
    }

    function test_v1Holder_reprovesIntoV2_withoutTheIdentifier() public {
        v1.mintMember(alice, ALICE_SUBHASH, uint64(block.timestamp), uint64(block.timestamp + 365 days));
        vm.record();
        uint256 id = _reprove(alice, kycA, ROOT, N_ALICE);
        assertEq(id, 1);
        assertEq(v2.ownerOf(1), alice);
        assertTrue(v2.isLive(1));
        assertFalse(_wroteValue(address(v2), ALICE_SUBHASH));
        assertFalse(_wroteValue(address(reg), ALICE_SUBHASH));
    }

    // ── 2. One person with both legacy memberships ends with ONE v2 token ──

    function test_personWithV1AndCoopSeat_getsOneV2Token() public {
        v1.mintMember(alice, ALICE_SUBHASH, uint64(block.timestamp), uint64(block.timestamp + 365 days));
        kyc.setVerifiedWithIdentity(aliceCoop, ALICE_SUBHASH);
        coop.mint(aliceCoop, MembershipSBT.MemberClass.Worker, new bytes32[](0));
        assertTrue(coop.isMember(aliceCoop));

        _reprove(alice, kycA, ROOT, N_ALICE);
        // Same person, same holder secret, other wallet and even another attestor: refused.
        ICitrateMembershipVerifier.MembershipProof memory p = _proofFor(aliceCoop, ROOT + 1, N_ALICE);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NullifierUsed.selector, N_ALICE));
        v2.mint(kycC, p, aliceCoop);
        assertEq(v2.liveCount(), 1);
    }

    // ── 3. Consumer mapping: v1 isActive and v2 isActive/isLive agree per state ──

    function test_statusMapping_v1IsActiveEqualsV2IsLive() public {
        v1.mintMember(alice, ALICE_SUBHASH, uint64(block.timestamp), uint64(block.timestamp + 365 days));
        v1.mintMember(bob, keccak256("oidc-sub-of-bob"), uint64(block.timestamp), uint64(block.timestamp + 365 days));
        _reprove(alice, kycA, ROOT, N_ALICE);
        _reprove(bob, kycC, ROOT + 1, 5151);
        // v1 ids start at 0, v2 ids at 1: consumers re-key by wallet (memberOf), never by id.
        assertEq(v1.ownerOf(0), alice);
        assertEq(v2.ownerOf(1), alice);
        (uint256 tid,,) = v2.memberOf(alice);
        assertEq(tid, 1);

        // active
        assertEq(v1.isActive(0), v2.isActive(1));
        // quarantined
        v1.quarantine(0);
        vm.prank(gov);
        v2.quarantine(1);
        assertEq(v1.isActive(0), v2.isActive(1));
        assertFalse(v2.isLive(1));
        // revoked
        v1.revoke(1);
        vm.prank(gov);
        v2.revoke(2);
        assertEq(v1.isActive(1), v2.isActive(2));
        assertFalse(v2.isActive(2));
    }

    /// AgentSBT-style parents call isActive(uint256); the selector is unchanged in v2.
    function test_isActiveSelector_dropInForParentLinkage() public {
        _reprove(alice, kycA, ROOT, N_ALICE);
        (bool ok1, bytes memory r1) = address(v2).staticcall(abi.encodeWithSignature("isActive(uint256)", uint256(1)));
        assertTrue(ok1);
        assertTrue(abi.decode(r1, (bool)));
    }

    // ── 4. v1 surfaces that must NOT survive (consumers have to change) ──

    function test_v1OnlySurfaces_absentFromV2() public {
        _reprove(alice, kycA, ROOT, N_ALICE);
        string[6] memory gone = [
            "isKycVerified(uint256)",
            "tokenIdForSub(bytes32)",
            "isSubBound(bytes32)",
            "getMember(uint256)",
            "setKycVerified(uint256,bool)",
            "renewTerm(uint256,uint64)"
        ];
        for (uint256 i; i < gone.length; ++i) {
            (bool ok,) = address(v2).call(abi.encodeWithSignature(gone[i], uint256(1), uint256(1)));
            assertFalse(ok, gone[i]);
        }
        (bool okMint,) = address(v2).call(
            abi.encodeWithSignature("mintMember(address,bytes32,uint64,uint64)", bob, bytes32(0), uint64(1), uint64(2))
        );
        assertFalse(okMint);
    }

    /// Positive control: the same probe answers on v1, so the absence on v2 is real.
    function test_control_v1OnlySurfaces_presentOnV1() public {
        v1.mintMember(alice, ALICE_SUBHASH, uint64(block.timestamp), uint64(block.timestamp + 365 days));
        (bool okKyc,) = address(v1).call(abi.encodeWithSignature("isKycVerified(uint256)", uint256(0)));
        (bool okSub,) = address(v1).call(abi.encodeWithSignature("tokenIdForSub(bytes32)", ALICE_SUBHASH));
        (bool okGet,) = address(v1).call(abi.encodeWithSignature("getMember(uint256)", uint256(0)));
        assertTrue(okKyc && okSub && okGet);
    }

    // ── 5. No carry-over: v2 starts empty on the new genesis ───────────

    function test_v2StartsEmpty_noImportPath() public view {
        assertEq(v2.totalMinted(), 0);
        assertEq(v2.liveCount(), 0);
        assertEq(v2.liveCountAt(type(uint64).max), 0);
    }

    // ── 6. A revoked v1 member cannot use v2 to come back on chain alone ──

    /// v1 Q1 (no re-mint after revocation) moves off chain: the attestor's one-person gate
    /// (identity I1-2) refuses a fresh credential. On chain, a used nullifier stays used, so a
    /// member revoked in v2 can never mint again with the same secret.
    function test_revokedInV2_cannotRemint() public {
        _reprove(alice, kycA, ROOT, N_ALICE);
        vm.prank(gov);
        v2.revoke(1);
        ICitrateMembershipVerifier.MembershipProof memory p = _proofFor(alice, ROOT, N_ALICE);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NullifierUsed.selector, N_ALICE));
        v2.mint(kycA, p, alice);
    }
}
