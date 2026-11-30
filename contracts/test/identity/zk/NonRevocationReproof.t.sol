// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {SemaphoreVerifier} from "../../../src/identity/zk/vendor/semaphore-4.14.5/base/SemaphoreVerifier.sol";
import {ISemaphoreVerifier} from "../../../src/identity/zk/vendor/semaphore-4.14.5/interfaces/ISemaphoreVerifier.sol";
import {IMembershipRootSource} from "../../../src/identity/zk/IMembershipRootSource.sol";
import {CitrateMembershipVerifier} from "../../../src/identity/zk/CitrateMembershipVerifier.sol";
import {NonRevocationReproof} from "../../../src/identity/zk/NonRevocationReproof.sol";
import {SemaphoreFixtures as F} from "./fixtures/SemaphoreFixtures.sol";
import {ReproofFixtures as RF} from "./fixtures/ReproofFixtures.sol";

/// @dev Stand-in for AttestorRegistry (I2-2): the X6 root-source reads, with setters.
contract RootSourceStub is IMembershipRootSource {
    mapping(address => mapping(uint8 => mapping(uint256 => uint64))) public superseded;
    mapping(address => mapping(uint8 => mapping(uint256 => bool))) public known;
    mapping(address => mapping(uint8 => bool)) public scoped;
    mapping(address => mapping(uint8 => uint64)) public lastRev;

    function setScope(address a, uint8 s, bool on) external {
        scoped[a][s] = on;
    }

    function setRoot(address a, uint8 s, uint256 root, uint64 supersededAt) external {
        known[a][s][root] = true;
        superseded[a][s][root] = supersededAt;
    }

    function setLastRevocation(address a, uint8 s, uint64 t) external {
        lastRev[a][s] = t;
    }

    function rootStatus(address a, uint8 s, uint256 root) external view returns (bool, uint64) {
        return (known[a][s][root], superseded[a][s][root]);
    }

    function hasScope(address a, uint8 s) external view returns (bool) {
        return scoped[a][s];
    }

    function lastRevocationAt(address a, uint8 s) external view returns (uint64) {
        return lastRev[a][s];
    }
}

/// @dev Minimal MemberSBT v2 stand-in: mint by proof, SBT revocation, and the I3-8 module.
contract MemberSbtHarness is NonRevocationReproof {
    mapping(uint256 => bool) public used;
    mapping(uint256 => bool) public live;
    uint256 public minted;

    error NullifierUsed(uint256 nullifier);

    constructor(CitrateMembershipVerifier v, uint8 scope, uint64 d) NonRevocationReproof(v, scope, d) {}

    function mint(address attestor, CitrateMembershipVerifier.MembershipProof calldata p, address to)
        external
        returns (uint256 tokenId)
    {
        if (used[p.nullifier]) revert NullifierUsed(p.nullifier);
        uint64 asOf = membershipVerifier.verify(attestor, credScope, p, membershipVerifier.mintMessage(address(this), to));
        used[p.nullifier] = true;
        tokenId = ++minted;
        live[tokenId] = true;
        _bindAttestation(tokenId, p.nullifier, attestor, asOf);
    }

    function revokeToken(uint256 tokenId) external {
        live[tokenId] = false;
    }

    function rebind(uint256 tokenId) external {
        _bindAttestation(tokenId, 1, address(1), 1);
    }

    function _isTokenLive(uint256 tokenId) internal view override returns (bool) {
        return live[tokenId];
    }
}

contract NonRevocationReproofTest is Test {
    uint8 internal constant KYC = 1;
    uint64 internal constant GRACE = 1 hours;
    uint64 internal constant D = 30 days;
    address internal constant ATTESTOR = address(0xA77E);
    address internal constant ATTESTOR2 = address(0xA77F); // a second KYC attestor holding the same commitment

    RootSourceStub internal roots;
    CitrateMembershipVerifier internal v;
    MemberSbtHarness internal sbt;
    uint64 internal t0;

    function setUp() public {
        vm.warp(1_800_000_000);
        t0 = uint64(block.timestamp);
        roots = new RootSourceStub();
        v = new CitrateMembershipVerifier(ISemaphoreVerifier(address(new SemaphoreVerifier())), roots, GRACE);
        deployCodeTo("NonRevocationReproof.t.sol:MemberSbtHarness", abi.encode(v, KYC, D), F.CONSUMER);
        sbt = MemberSbtHarness(F.CONSUMER);
        roots.setScope(ATTESTOR, KYC, true);
        roots.setRoot(ATTESTOR, KYC, F.ROOT_1, 0);
    }

    function _p(function() internal pure returns (uint256, uint256, uint256, uint256, uint256[8] memory) fx)
        internal
        pure
        returns (CitrateMembershipVerifier.MembershipProof memory p)
    {
        (uint256 root, uint256 nul, uint256 scope,, uint256[8] memory pts) = fx();
        p = CitrateMembershipVerifier.MembershipProof(F.DEPTH, root, nul, scope, pts);
    }

    function _mintA() internal returns (uint256) {
        return sbt.mint(ATTESTOR, _p(F.MINT_A_ALICE), F.ALICE);
    }

    /// @dev The attestor posts a new root: `prev` is replaced at `at`, `next` becomes current.
    function _replaceRoot(uint256 prev, uint256 next, uint64 at, bool revocation) internal {
        roots.setRoot(ATTESTOR, KYC, prev, at);
        roots.setRoot(ATTESTOR, KYC, next, 0);
        if (revocation) roots.setLastRevocation(ATTESTOR, KYC, at);
    }

    // ── mint binds, lapse quarantines (INV-W1) ─────────────────────────

    function test_mintBindsActiveAttestation() public {
        uint256 id = _mintA();
        assertEq(uint8(sbt.attestationStatus(id)), uint8(NonRevocationReproof.AttestationStatus.Active));
        assertEq(sbt.attestedUntil(id), t0 + D);
        assertEq(sbt.attestedAt(id), t0);
        assertEq(sbt.reproofNonce(id), 0);
        assertEq(sbt.attestorOf(id), ATTESTOR);
        assertTrue(sbt.isAttested(id));
        assertTrue(sbt.isPayoutEligible(id));
    }

    function test_lapseAtDQuarantinesWeightZeroNoPayout() public {
        uint256 id = _mintA();
        vm.warp(t0 + D - 1);
        assertTrue(sbt.isAttested(id));
        vm.warp(t0 + D);
        assertEq(uint8(sbt.attestationStatus(id)), uint8(NonRevocationReproof.AttestationStatus.Quarantined));
        assertFalse(sbt.isAttested(id), "weight must be 0 on lapse");
        assertFalse(sbt.isPayoutEligible(id), "fees, grants, beta blocked");
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.Quarantined.selector, id));
        sbt.requirePayoutEligible(id);
    }

    // ── re-proof ───────────────────────────────────────────────────────

    function test_reproofLiftsQuarantine() public {
        uint256 id = _mintA();
        _replaceRoot(F.ROOT_1, F.ROOT_2, t0 + 1, false); // member D added
        vm.warp(t0 + D + 5);
        sbt.reprove(id, _p(F.REPROOF_A_T1_N0_R2));
        assertTrue(sbt.isAttested(id));
        assertEq(sbt.attestedAt(id), t0 + D + 5);
        assertEq(sbt.attestedUntil(id), t0 + D + 5 + D);
        assertEq(sbt.reproofNonce(id), 1);
        // second re-proof with the next nonce
        vm.warp(t0 + D + 50);
        sbt.reprove(id, _p(RF.REPROOF_A_T1_N1_R2));
        assertEq(sbt.reproofNonce(id), 2);
    }

    function test_reproofIsPermissionlessRelay() public {
        uint256 id = _mintA();
        vm.prank(address(0xBEEF)); // a node relaying the member's proof (I3-9)
        sbt.reprove(id, _p(F.REPROOF_A_T1_N0_R1));
        assertEq(sbt.reproofNonce(id), 1);
    }

    function test_reproofReplayFails() public {
        uint256 id = _mintA();
        sbt.reprove(id, _p(F.REPROOF_A_T1_N0_R1));
        vm.expectRevert(CitrateMembershipVerifier.InvalidProof.selector);
        sbt.reprove(id, _p(F.REPROOF_A_T1_N0_R1));
    }

    function test_reproofForOtherTokenFails() public {
        uint256 a = _mintA();
        uint256 b = sbt.mint(ATTESTOR, _p(F.MINT_B_BOB), F.BOB);
        _replaceRoot(F.ROOT_1, F.ROOT_2, t0 + 1, false);
        // A's proof bound to token 2 cannot refresh token 1 (message) nor token 2 (nullifier).
        vm.expectRevert(CitrateMembershipVerifier.InvalidProof.selector);
        sbt.reprove(a, _p(RF.REPROOF_A_T2_N0_R2));
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.NullifierMismatch.selector, b));
        sbt.reprove(b, _p(RF.REPROOF_A_T2_N0_R2));
    }

    function test_otherHolderCannotReprove() public {
        uint256 id = _mintA();
        _replaceRoot(F.ROOT_1, F.ROOT_2, t0 + 1, false);
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.NullifierMismatch.selector, id));
        sbt.reprove(id, _p(RF.REPROOF_B_T1_N0_R2));
    }

    function test_staleReproofFails() public {
        uint256 id = _mintA();
        uint64 t1 = t0 + 100;
        _replaceRoot(F.ROOT_1, F.ROOT_2, t1, false);
        vm.warp(t1 + 10);
        sbt.reprove(id, _p(F.REPROOF_A_T1_N0_R2)); // asOf = t1 + 10
        vm.warp(t1 + 20); // ROOT_1 still in grace, but dated t1 < t1 + 10
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.StaleReproof.selector, id, t1, t1 + 10));
        sbt.reprove(id, _p(RF.REPROOF_A_T1_N1_R1));
    }

    function test_revokedOrUnknownTokenCannotReprove() public {
        uint256 id = _mintA();
        sbt.revokeToken(id);
        assertEq(uint8(sbt.attestationStatus(id)), uint8(NonRevocationReproof.AttestationStatus.None));
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.NotLive.selector, id));
        sbt.reprove(id, _p(F.REPROOF_A_T1_N0_R1));
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.NotLive.selector, 7));
        sbt.reprove(7, _p(F.REPROOF_A_T1_N0_R1));
        assertEq(sbt.attestedUntil(7), 0);
    }

    function test_removedAttestorCannotReprove() public {
        uint256 id = _mintA();
        roots.setScope(ATTESTOR, KYC, false);
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.AttestorNotInScope.selector, ATTESTOR, KYC));
        sbt.reprove(id, _p(F.REPROOF_A_T1_N0_R1));
    }

    function test_bindTwiceFails() public {
        uint256 id = _mintA();
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.AlreadyBound.selector, id));
        sbt.rebind(id);
    }

    // ── revocation reaches weight within d (INV-I7) and payouts at once (INV-I5) ──

    function test_revocationReachesWeightWithinD() public {
        uint256 id = _mintA();
        uint64 tr = t0 + 10 days;
        _replaceRoot(F.ROOT_1, F.ROOT_3_A_REVOKED, tr, true); // A's leaf set to 0
        vm.warp(tr + 1);
        assertFalse(sbt.isPayoutEligible(id), "payouts stop at the revocation");
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.ReproofRequired.selector, id));
        sbt.requirePayoutEligible(id);
        // A can still prove against the replaced root inside the grace window: dated at tr.
        vm.warp(tr + GRACE - 1);
        sbt.reprove(id, _p(F.REPROOF_A_T1_N0_R1));
        assertEq(sbt.attestedAt(id), tr);
        assertLe(sbt.attestedUntil(id), tr + D, "INV-I7");
        assertFalse(sbt.isPayoutEligible(id), "a proof from the pre-revocation root never pays");
        vm.warp(tr + D);
        assertFalse(sbt.isAttested(id), "weight 0 by revocation + d");
        // Past grace the old root is refused outright.
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.RootExpired.selector, F.ROOT_1, tr));
        sbt.reprove(id, _p(RF.REPROOF_A_T1_N1_R1));
    }

    function test_otherMembersRevocationNeedsFreshProofForPayout() public {
        uint256 id = _mintA();
        uint64 tr = t0 + 1 days;
        _replaceRoot(F.ROOT_1, F.ROOT_2, tr, true); // someone else revoked; A still a member
        vm.warp(tr + 5);
        assertTrue(sbt.isAttested(id), "weight unaffected");
        assertFalse(sbt.isPayoutEligible(id));
        sbt.reprove(id, _p(F.REPROOF_A_T1_N0_R2));
        assertTrue(sbt.isPayoutEligible(id));
        sbt.requirePayoutEligible(id);
    }

    // ── a second attestor: no escape from the bound attestor's revocation (review of #529) ──

    function test_poc_revokedMemberCannotSwitchAttestor() public {
        uint256 id = _mintA();
        roots.setScope(ATTESTOR2, KYC, true);
        roots.setRoot(ATTESTOR2, KYC, F.ROOT_2, 0); // ATTESTOR2 never revokes A
        uint64 tr = t0 + 10 days;
        _replaceRoot(F.ROOT_1, F.ROOT_3_A_REVOKED, tr, true);
        vm.warp(tr + D + 1 days);
        // reprove is pinned to the bound attestor, which does not know ROOT_2
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.UnknownRoot.selector, F.ROOT_2));
        sbt.reprove(id, _p(F.REPROOF_A_T1_N0_R2));
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.RevokedSinceAttestation.selector, id, ATTESTOR));
        sbt.migrateAttestor(id, ATTESTOR2, _p(F.REPROOF_A_T1_N0_R2));
        assertFalse(sbt.isAttested(id));
        assertFalse(sbt.isPayoutEligible(id));
        assertEq(sbt.attestorOf(id), ATTESTOR);
    }

    function test_migrateWhileUnrevoked() public {
        uint256 id = _mintA();
        roots.setScope(ATTESTOR2, KYC, true);
        roots.setRoot(ATTESTOR2, KYC, F.ROOT_2, 0);
        vm.warp(t0 + 5);
        sbt.migrateAttestor(id, ATTESTOR2, _p(F.REPROOF_A_T1_N0_R2));
        assertEq(sbt.attestorOf(id), ATTESTOR2);
        assertEq(sbt.reproofNonce(id), 1);
        assertTrue(sbt.isPayoutEligible(id));
        // from now on re-proofs are pinned to ATTESTOR2
        roots.setRoot(ATTESTOR2, KYC, F.ROOT_2, 0);
        sbt.reprove(id, _p(RF.REPROOF_A_T1_N1_R2));
        assertEq(sbt.attestorOf(id), ATTESTOR2);
    }

    function test_migrateAfterAnyRevocationNeedsReproofFirst() public {
        uint256 id = _mintA();
        roots.setScope(ATTESTOR2, KYC, true);
        roots.setRoot(ATTESTOR2, KYC, F.ROOT_2, 0);
        uint64 tr = t0 + 1 days;
        _replaceRoot(F.ROOT_1, F.ROOT_2, tr, true); // ATTESTOR revoked someone else
        vm.warp(tr + 5);
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.RevokedSinceAttestation.selector, id, ATTESTOR));
        sbt.migrateAttestor(id, ATTESTOR2, _p(F.REPROOF_A_T1_N0_R2));
        sbt.reprove(id, _p(F.REPROOF_A_T1_N0_R2)); // proves A is still in ATTESTOR's post-revocation root
        sbt.migrateAttestor(id, ATTESTOR2, _p(RF.REPROOF_A_T1_N1_R2));
        assertEq(sbt.attestorOf(id), ATTESTOR2);
    }

    function test_migrateToSameAttestorFails() public {
        uint256 id = _mintA();
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.SameAttestor.selector, id));
        sbt.migrateAttestor(id, ATTESTOR, _p(F.REPROOF_A_T1_N0_R1));
    }

    function testFuzz_attestedIffBeforeAsOfPlusD(uint64 dt) public {
        uint256 id = _mintA();
        dt = uint64(bound(dt, 0, 3 * D));
        vm.warp(t0 + dt);
        assertEq(sbt.isAttested(id), dt < D);
    }

    function test_constructorBounds() public {
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.RevocationLimitOutOfBounds.selector, uint64(1 days - 1)));
        new MemberSbtHarness(v, KYC, 1 days - 1);
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.RevocationLimitOutOfBounds.selector, uint64(366 days)));
        new MemberSbtHarness(v, KYC, 366 days);
    }
}
