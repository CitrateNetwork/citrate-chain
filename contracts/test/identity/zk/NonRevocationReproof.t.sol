// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {IMembershipRootSource} from "../../../src/identity/zk/IMembershipRootSource.sol";
import {CitrateMembershipVerifierV2} from "../../../src/identity/zk/CitrateMembershipVerifierV2.sol";
import {NonRevocationReproof} from "../../../src/identity/zk/NonRevocationReproof.sol";
import {TestStarkProver as P} from "./fixtures/StarkMembershipOracle.sol";

/// @dev Stand-in for AttestorRegistry (I2-2): the X6 root-source reads, with setters (48-byte roots).
contract RootSourceStub is IMembershipRootSource {
    mapping(address => mapping(uint8 => mapping(bytes32 => uint64))) public superseded;
    mapping(address => mapping(uint8 => mapping(bytes32 => bool))) public known;
    mapping(address => mapping(uint8 => bool)) public scoped;
    mapping(address => mapping(uint8 => uint64)) public lastRev;

    function setScope(address a, uint8 s, bool on) external {
        scoped[a][s] = on;
    }

    function setRoot(address a, uint8 s, bytes calldata root, uint64 supersededAt) external {
        known[a][s][keccak256(root)] = true;
        superseded[a][s][keccak256(root)] = supersededAt;
    }

    function setLastRevocation(address a, uint8 s, uint64 t) external {
        lastRev[a][s] = t;
    }

    function rootStatus(address a, uint8 s, bytes calldata root) external view returns (bool, uint64) {
        return (known[a][s][keccak256(root)], superseded[a][s][keccak256(root)]);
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
    mapping(bytes32 => bool) public used;
    mapping(uint256 => bool) public live;
    uint256 public minted;

    error NullifierUsed(bytes32 identity);

    constructor(CitrateMembershipVerifierV2 v, uint8 scope, uint64 d) NonRevocationReproof(v, scope, d) {}

    function mint(address to, CitrateMembershipVerifierV2.MembershipProofV2 calldata p, address attestor)
        external
        returns (uint256 tokenId)
    {
        bytes32 id = identityKey(p.nullifier);
        if (used[id]) revert NullifierUsed(id);
        uint64 asOf = membershipVerifier.verify(attestor, credScope, p, membershipVerifier.mintMessage(address(this), to));
        used[id] = true;
        tokenId = ++minted;
        live[tokenId] = true;
        _bindAttestation(tokenId, id, attestor, asOf);
    }

    function revokeToken(uint256 tokenId) external {
        live[tokenId] = false;
    }

    function rebind(uint256 tokenId) external {
        _bindAttestation(tokenId, bytes32(uint256(1)), address(1), 1);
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
    address internal constant ALICE = address(0xA11CE);
    address internal constant BOB = address(0xB0B);

    CitrateMembershipVerifierV2 internal v;
    MemberSbtHarness internal sbt;
    uint64 internal t0;
    bytes internal ROOT_1 = P.digest("root-1");
    bytes internal ROOT_2 = P.digest("root-2");
    bytes internal ROOT_3_A_REVOKED = P.digest("root-3-a-revoked");
    bytes internal N_A = P.digest("nullifier-alice");
    bytes internal N_B = P.digest("nullifier-bob");

    function setUp() public {
        vm.warp(1_800_000_000);
        t0 = uint64(block.timestamp);
        roots = new RootSourceStub();
        vm.etch(P.STARK, P.oracleCode());
        v = new CitrateMembershipVerifierV2(roots, GRACE);
        sbt = new MemberSbtHarness(v, KYC, D);
        roots.setScope(ATTESTOR, KYC, true);
        roots.setRoot(ATTESTOR, KYC, ROOT_1, 0);
    }

    /// @dev A re-proof by the holder of `nul` against `root`, bound to `tokenId` at `nonce`.
    function _rp(bytes memory nul, uint256 tokenId, uint256 nonce, bytes memory root)
        internal
        view
        returns (CitrateMembershipVerifierV2.MembershipProofV2 memory)
    {
        return P.prove(v, root, nul, v.reproofMessage(address(sbt), tokenId, nonce));
    }

    function _mintA() internal returns (uint256) {
        return sbt.mint(ALICE, P.prove(v, ROOT_1, N_A, v.mintMessage(address(sbt), ALICE)), ATTESTOR);
    }

    /// @dev The attestor posts a new root: `prev` is replaced at `at`, `next` becomes current.
    function _replaceRoot(bytes memory prev, bytes memory next, uint64 at, bool revocation) internal {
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
        _replaceRoot(ROOT_1, ROOT_2, t0 + 1, false); // member D added
        vm.warp(t0 + D + 5);
        sbt.reprove(id, _rp(N_A, 1, 0, ROOT_2));
        assertTrue(sbt.isAttested(id));
        assertEq(sbt.attestedAt(id), t0 + D + 5);
        assertEq(sbt.attestedUntil(id), t0 + D + 5 + D);
        assertEq(sbt.reproofNonce(id), 1);
        // second re-proof with the next nonce
        vm.warp(t0 + D + 50);
        sbt.reprove(id, _rp(N_A, 1, 1, ROOT_2));
        assertEq(sbt.reproofNonce(id), 2);
    }

    function test_reproofIsPermissionlessRelay() public {
        uint256 id = _mintA();
        vm.prank(address(0xBEEF)); // a node relaying the member's proof (I3-9)
        sbt.reprove(id, _rp(N_A, 1, 0, ROOT_1));
        assertEq(sbt.reproofNonce(id), 1);
    }

    function test_reproofReplayFails() public {
        uint256 id = _mintA();
        sbt.reprove(id, _rp(N_A, 1, 0, ROOT_1));
        CitrateMembershipVerifierV2.MembershipProofV2 memory pr1 = _rp(N_A, 1, 0, ROOT_1);
        vm.expectRevert(CitrateMembershipVerifierV2.InvalidProof.selector);
        sbt.reprove(id, pr1);
    }

    function test_reproofForOtherTokenFails() public {
        uint256 a = _mintA();
        uint256 b = sbt.mint(BOB, P.prove(v, ROOT_1, N_B, v.mintMessage(address(sbt), BOB)), ATTESTOR);
        _replaceRoot(ROOT_1, ROOT_2, t0 + 1, false);
        // A's proof bound to token 2 cannot refresh token 1 (message) nor token 2 (nullifier).
        CitrateMembershipVerifierV2.MembershipProofV2 memory pr2 = _rp(N_A, 2, 0, ROOT_2);
        vm.expectRevert(CitrateMembershipVerifierV2.InvalidProof.selector);
        sbt.reprove(a, pr2);
        CitrateMembershipVerifierV2.MembershipProofV2 memory pr3 = _rp(N_A, 2, 0, ROOT_2);
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.NullifierMismatch.selector, b));
        sbt.reprove(b, pr3);
    }

    function test_otherHolderCannotReprove() public {
        uint256 id = _mintA();
        _replaceRoot(ROOT_1, ROOT_2, t0 + 1, false);
        CitrateMembershipVerifierV2.MembershipProofV2 memory pr4 = _rp(N_B, 1, 0, ROOT_2);
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.NullifierMismatch.selector, id));
        sbt.reprove(id, pr4);
    }

    function test_staleReproofFails() public {
        uint256 id = _mintA();
        uint64 t1 = t0 + 100;
        _replaceRoot(ROOT_1, ROOT_2, t1, false);
        vm.warp(t1 + 10);
        sbt.reprove(id, _rp(N_A, 1, 0, ROOT_2)); // asOf = t1 + 10
        vm.warp(t1 + 20); // ROOT_1 still in grace, but dated t1 < t1 + 10
        CitrateMembershipVerifierV2.MembershipProofV2 memory pr5 = _rp(N_A, 1, 1, ROOT_1);
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.StaleReproof.selector, id, t1, t1 + 10));
        sbt.reprove(id, pr5);
    }

    function test_revokedOrUnknownTokenCannotReprove() public {
        uint256 id = _mintA();
        sbt.revokeToken(id);
        assertEq(uint8(sbt.attestationStatus(id)), uint8(NonRevocationReproof.AttestationStatus.None));
        CitrateMembershipVerifierV2.MembershipProofV2 memory pr6 = _rp(N_A, 1, 0, ROOT_1);
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.NotLive.selector, id));
        sbt.reprove(id, pr6);
        CitrateMembershipVerifierV2.MembershipProofV2 memory pr7 = _rp(N_A, 1, 0, ROOT_1);
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.NotLive.selector, 7));
        sbt.reprove(7, pr7);
        assertEq(sbt.attestedUntil(7), 0);
    }

    function test_removedAttestorCannotReprove() public {
        uint256 id = _mintA();
        roots.setScope(ATTESTOR, KYC, false);
        CitrateMembershipVerifierV2.MembershipProofV2 memory pr8 = _rp(N_A, 1, 0, ROOT_1);
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifierV2.AttestorNotInScope.selector, ATTESTOR, KYC));
        sbt.reprove(id, pr8);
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
        _replaceRoot(ROOT_1, ROOT_3_A_REVOKED, tr, true); // A's leaf set to 0
        vm.warp(tr + 1);
        assertFalse(sbt.isPayoutEligible(id), "payouts stop at the revocation");
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.ReproofRequired.selector, id));
        sbt.requirePayoutEligible(id);
        // A can still prove against the replaced root inside the grace window: dated at tr.
        vm.warp(tr + GRACE - 1);
        sbt.reprove(id, _rp(N_A, 1, 0, ROOT_1));
        assertEq(sbt.attestedAt(id), tr);
        assertLe(sbt.attestedUntil(id), tr + D, "INV-I7");
        assertFalse(sbt.isPayoutEligible(id), "a proof from the pre-revocation root never pays");
        vm.warp(tr + D);
        assertFalse(sbt.isAttested(id), "weight 0 by revocation + d");
        // Past grace the old root is refused outright.
        CitrateMembershipVerifierV2.MembershipProofV2 memory pr9 = _rp(N_A, 1, 1, ROOT_1);
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifierV2.RootExpired.selector, tr));
        sbt.reprove(id, pr9);
    }

    function test_otherMembersRevocationNeedsFreshProofForPayout() public {
        uint256 id = _mintA();
        uint64 tr = t0 + 1 days;
        _replaceRoot(ROOT_1, ROOT_2, tr, true); // someone else revoked; A still a member
        vm.warp(tr + 5);
        assertTrue(sbt.isAttested(id), "weight unaffected");
        assertFalse(sbt.isPayoutEligible(id));
        sbt.reprove(id, _rp(N_A, 1, 0, ROOT_2));
        assertTrue(sbt.isPayoutEligible(id));
        sbt.requirePayoutEligible(id);
    }

    // ── a second attestor: no escape from the bound attestor's revocation (review of #529) ──

    function test_poc_revokedMemberCannotSwitchAttestor() public {
        uint256 id = _mintA();
        roots.setScope(ATTESTOR2, KYC, true);
        roots.setRoot(ATTESTOR2, KYC, ROOT_2, 0); // ATTESTOR2 never revokes A
        uint64 tr = t0 + 10 days;
        _replaceRoot(ROOT_1, ROOT_3_A_REVOKED, tr, true);
        vm.warp(tr + D + 1 days);
        // reprove is pinned to the bound attestor, which does not know ROOT_2
        CitrateMembershipVerifierV2.MembershipProofV2 memory pr10 = _rp(N_A, 1, 0, ROOT_2);
        vm.expectRevert(CitrateMembershipVerifierV2.UnknownRoot.selector);
        sbt.reprove(id, pr10);
        CitrateMembershipVerifierV2.MembershipProofV2 memory pr11 = _rp(N_A, 1, 0, ROOT_2);
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.RevokedSinceAttestation.selector, id, ATTESTOR));
        sbt.migrateAttestor(id, ATTESTOR2, pr11);
        assertFalse(sbt.isAttested(id));
        assertFalse(sbt.isPayoutEligible(id));
        assertEq(sbt.attestorOf(id), ATTESTOR);
    }

    function test_migrateWhileUnrevoked() public {
        uint256 id = _mintA();
        roots.setScope(ATTESTOR2, KYC, true);
        roots.setRoot(ATTESTOR2, KYC, ROOT_2, 0);
        vm.warp(t0 + 5);
        sbt.migrateAttestor(id, ATTESTOR2, _rp(N_A, 1, 0, ROOT_2));
        assertEq(sbt.attestorOf(id), ATTESTOR2);
        assertEq(sbt.reproofNonce(id), 1);
        assertTrue(sbt.isPayoutEligible(id));
        // from now on re-proofs are pinned to ATTESTOR2
        roots.setRoot(ATTESTOR2, KYC, ROOT_2, 0);
        sbt.reprove(id, _rp(N_A, 1, 1, ROOT_2));
        assertEq(sbt.attestorOf(id), ATTESTOR2);
    }

    function test_migrateAfterAnyRevocationNeedsReproofFirst() public {
        uint256 id = _mintA();
        roots.setScope(ATTESTOR2, KYC, true);
        roots.setRoot(ATTESTOR2, KYC, ROOT_2, 0);
        uint64 tr = t0 + 1 days;
        _replaceRoot(ROOT_1, ROOT_2, tr, true); // ATTESTOR revoked someone else
        vm.warp(tr + 5);
        CitrateMembershipVerifierV2.MembershipProofV2 memory pr12 = _rp(N_A, 1, 0, ROOT_2);
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.RevokedSinceAttestation.selector, id, ATTESTOR));
        sbt.migrateAttestor(id, ATTESTOR2, pr12);
        sbt.reprove(id, _rp(N_A, 1, 0, ROOT_2)); // proves A is still in ATTESTOR's post-revocation root
        sbt.migrateAttestor(id, ATTESTOR2, _rp(N_A, 1, 1, ROOT_2));
        assertEq(sbt.attestorOf(id), ATTESTOR2);
    }

    function test_migrateToSameAttestorFails() public {
        uint256 id = _mintA();
        CitrateMembershipVerifierV2.MembershipProofV2 memory pr13 = _rp(N_A, 1, 0, ROOT_1);
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.SameAttestor.selector, id));
        sbt.migrateAttestor(id, ATTESTOR, pr13);
    }

    function testFuzz_attestedIffBeforeAsOfPlusD(uint64 dt) public {
        uint256 id = _mintA();
        dt = uint64(bound(dt, 0, 3 * D));
        vm.warp(t0 + dt);
        assertEq(sbt.isAttested(id), dt < D);
    }

    // ── identity key (lead decision 2026-12-08: identityOf = keccak256(tag || nullifier48)) ──

    /// Two different 48-byte nullifiers never share an identity key.
    function testFuzz_distinctNullifiersDistinctIdentities(bytes32 a1, bytes16 a2, bytes32 b1, bytes16 b2) public view {
        vm.assume(a1 != b1 || a2 != b2);
        bytes memory a = abi.encodePacked(a1, a2);
        bytes memory b = abi.encodePacked(b1, b2);
        assertEq(a.length, 48);
        assertTrue(sbt.identityKey(a) != sbt.identityKey(b), "distinct nullifiers, distinct identities");
        assertTrue(sbt.identityKey(a) != bytes32(0), "never the unbound marker");
    }

    function test_identityKeyIsTaggedAndLengthChecked() public {
        assertEq(sbt.IDENTITY_TAG(), keccak256("citrate-sbt/v1/identity"));
        assertEq(sbt.identityKey(N_A), keccak256(abi.encodePacked(keccak256("citrate-sbt/v1/identity"), N_A)));
        assertTrue(sbt.identityKey(N_A) != keccak256(N_A), "domain-separated from a bare keccak");
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.BadNullifierLength.selector, uint256(47)));
        sbt.identityKey(new bytes(47));
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.BadNullifierLength.selector, uint256(49)));
        sbt.identityKey(new bytes(49));
    }

    function test_constructorBounds() public {
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.RevocationLimitOutOfBounds.selector, uint64(1 days - 1)));
        new MemberSbtHarness(v, KYC, 1 days - 1);
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.RevocationLimitOutOfBounds.selector, uint64(366 days)));
        new MemberSbtHarness(v, KYC, 366 days);
    }
}
