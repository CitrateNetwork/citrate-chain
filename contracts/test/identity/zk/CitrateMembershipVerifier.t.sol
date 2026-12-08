// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {SemaphoreVerifier} from "../../../src/identity/zk/vendor/semaphore-4.14.5/base/SemaphoreVerifier.sol";
import {ISemaphoreVerifier} from "../../../src/identity/zk/vendor/semaphore-4.14.5/interfaces/ISemaphoreVerifier.sol";
import {IMembershipRootSource} from "../../../src/identity/zk/IMembershipRootSource.sol";
import {CitrateMembershipVerifier} from "../../../src/identity/zk/CitrateMembershipVerifier.sol";
import {SemaphoreFixtures as F} from "./fixtures/SemaphoreFixtures.sol";

/// @dev Stand-in for AttestorRegistry (I2-2) implementing only the X6 root-source reads.
contract MockRootSource is IMembershipRootSource {
    struct S {
        bool known;
        uint64 supersededAt;
    }

    mapping(address => mapping(uint8 => mapping(uint256 => S))) internal _roots;
    mapping(address => mapping(uint8 => bool)) internal _scope;
    mapping(address => mapping(uint8 => uint64)) internal _lastRev;

    function setScope(address a, uint8 s, bool on) external {
        _scope[a][s] = on;
    }

    function setRoot(address a, uint8 s, uint256 root, bool known, uint64 supersededAt) external {
        _roots[a][s][root] = S(known, supersededAt);
    }

    function rootStatus(address a, uint8 s, uint256 root) external view returns (bool, uint64) {
        S memory r = _roots[a][s][root];
        return (r.known, r.supersededAt);
    }

    function hasScope(address a, uint8 s) external view returns (bool) {
        return _scope[a][s];
    }

    function lastRevocationAt(address a, uint8 s) external view returns (uint64) {
        return _lastRev[a][s];
    }
}

/// @dev Minimal consumer mirroring MemberSBT v2's mint path: derive the message, verify, then
///      consume the nullifier (in production AttestorRegistry.consumeMint holds the nullifier set).
contract MintHarness {
    CitrateMembershipVerifier public immutable v;
    mapping(uint256 => bool) public used;
    uint256 public minted;

    error NullifierUsed(uint256 nullifier);

    constructor(CitrateMembershipVerifier v_) {
        v = v_;
    }

    function mint(address attestor, uint8 credScope, CitrateMembershipVerifier.MembershipProof calldata p, address to)
        external
        returns (uint256 tokenId)
    {
        if (used[p.nullifier]) revert NullifierUsed(p.nullifier);
        v.verify(attestor, credScope, p, v.mintMessage(address(this), to));
        used[p.nullifier] = true;
        tokenId = ++minted;
    }
}

contract CitrateMembershipVerifierTest is Test {
    uint8 internal constant KYC = 1; // AttestorRegistry.SCOPE_KYC_INDIVIDUAL
    uint8 internal constant KYB = 2;
    uint64 internal constant GRACE = 1 hours;
    uint256 internal constant R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    address internal constant ATTESTOR = address(0xA77E);

    SemaphoreVerifier internal semaphore;
    MockRootSource internal roots;
    CitrateMembershipVerifier internal v;
    MintHarness internal sbt;

    function setUp() public {
        vm.warp(1_800_000_000);
        semaphore = new SemaphoreVerifier();
        roots = new MockRootSource();
        v = new CitrateMembershipVerifier(ISemaphoreVerifier(address(semaphore)), roots, GRACE);
        deployCodeTo("CitrateMembershipVerifier.t.sol:MintHarness", abi.encode(v), F.CONSUMER);
        sbt = MintHarness(F.CONSUMER);
        roots.setScope(ATTESTOR, KYC, true);
        roots.setRoot(ATTESTOR, KYC, F.ROOT_1, true, 0);
    }

    function _p(function() internal pure returns (uint256, uint256, uint256, uint256, uint256[8] memory) fx)
        internal
        pure
        returns (CitrateMembershipVerifier.MembershipProof memory p, uint256 message)
    {
        (uint256 root, uint256 nul, uint256 scope, uint256 msg_, uint256[8] memory pts) = fx();
        p = CitrateMembershipVerifier.MembershipProof(F.DEPTH, root, nul, scope, pts);
        message = msg_;
    }

    // ── bindings agree with the off-chain prover ───────────────────────

    function test_scopeAndMessagesMatchProver() public view {
        (CitrateMembershipVerifier.MembershipProof memory p, uint256 m) = _p(F.MINT_A_ALICE);
        assertEq(v.sbtScope(), p.scope, "sbtScope");
        assertEq(v.mintMessage(F.CONSUMER, F.ALICE), m, "mint message");
        (, uint256 rm) = _p(F.REPROOF_A_T1_N0_R2);
        assertEq(v.reproofMessage(F.CONSUMER, 1, 0), rm, "reproof message");
    }

    // ── a valid proof passes ───────────────────────────────────────────

    function test_validMintProofPasses() public {
        (CitrateMembershipVerifier.MembershipProof memory p, uint256 m) = _p(F.MINT_A_ALICE);
        uint256 g = gasleft();
        uint64 asOf = v.verify(ATTESTOR, KYC, p, m);
        emit log_named_uint("verify gas", g - gasleft());
        assertEq(asOf, block.timestamp);
        assertEq(sbt.mint(ATTESTOR, KYC, p, F.ALICE), 1);
    }

    function test_secondMemberMintsWithOwnNullifier() public {
        (CitrateMembershipVerifier.MembershipProof memory a,) = _p(F.MINT_A_ALICE);
        (CitrateMembershipVerifier.MembershipProof memory b,) = _p(F.MINT_B_BOB);
        assertTrue(a.nullifier != b.nullifier);
        sbt.mint(ATTESTOR, KYC, a, F.ALICE);
        assertEq(sbt.mint(ATTESTOR, KYC, b, F.BOB), 2);
    }

    // ── reused nullifier fails ─────────────────────────────────────────

    function test_reusedNullifierFails() public {
        (CitrateMembershipVerifier.MembershipProof memory p,) = _p(F.MINT_A_ALICE);
        sbt.mint(ATTESTOR, KYC, p, F.ALICE);
        vm.expectRevert(abi.encodeWithSelector(MintHarness.NullifierUsed.selector, p.nullifier));
        sbt.mint(ATTESTOR, KYC, p, F.ALICE);
    }

    function test_samePersonNewProofSameNullifierFails() public {
        // A fresh proof by the same secret (to another wallet) carries the same nullifier.
        (CitrateMembershipVerifier.MembershipProof memory p1,) = _p(F.MINT_A_ALICE);
        (CitrateMembershipVerifier.MembershipProof memory p2,) = _p(F.MINT_A_BOB);
        assertEq(p1.nullifier, p2.nullifier);
        sbt.mint(ATTESTOR, KYC, p1, F.ALICE);
        vm.expectRevert(abi.encodeWithSelector(MintHarness.NullifierUsed.selector, p2.nullifier));
        sbt.mint(ATTESTOR, KYC, p2, F.BOB);
    }

    // ── wrong root fails ───────────────────────────────────────────────

    function test_unknownRootFails() public {
        roots.setRoot(ATTESTOR, KYC, F.ROOT_1, false, 0);
        (CitrateMembershipVerifier.MembershipProof memory p, uint256 m) = _p(F.MINT_A_ALICE);
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.UnknownRoot.selector, F.ROOT_1));
        v.verify(ATTESTOR, KYC, p, m);
    }

    function test_substitutedRootFails() public {
        // ROOT_2 is a real, known root, but the proof was made against ROOT_1.
        roots.setRoot(ATTESTOR, KYC, F.ROOT_2, true, 0);
        (CitrateMembershipVerifier.MembershipProof memory p, uint256 m) = _p(F.MINT_A_ALICE);
        p.merkleTreeRoot = F.ROOT_2;
        vm.expectRevert(CitrateMembershipVerifier.InvalidProof.selector);
        v.verify(ATTESTOR, KYC, p, m);
    }

    function test_rootOfOtherAttestorFails() public {
        address other = address(0xB0B0);
        roots.setScope(other, KYC, true);
        (CitrateMembershipVerifier.MembershipProof memory p, uint256 m) = _p(F.MINT_A_ALICE);
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.UnknownRoot.selector, F.ROOT_1));
        v.verify(other, KYC, p, m);
    }

    function test_replacedRootAcceptedInGraceDatedAtReplacement() public {
        uint64 t = uint64(block.timestamp);
        roots.setRoot(ATTESTOR, KYC, F.ROOT_1, true, t);
        roots.setRoot(ATTESTOR, KYC, F.ROOT_3_A_REVOKED, true, 0);
        vm.warp(t + GRACE - 1);
        (CitrateMembershipVerifier.MembershipProof memory p, uint256 m) = _p(F.MINT_A_ALICE);
        assertEq(v.verify(ATTESTOR, KYC, p, m), t, "asOf = supersededAt, not now");
    }

    function test_replacedRootExpiredFails() public {
        uint64 t = uint64(block.timestamp);
        roots.setRoot(ATTESTOR, KYC, F.ROOT_1, true, t);
        vm.warp(t + GRACE);
        (CitrateMembershipVerifier.MembershipProof memory p, uint256 m) = _p(F.MINT_A_ALICE);
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.RootExpired.selector, F.ROOT_1, t));
        v.verify(ATTESTOR, KYC, p, m);
    }

    // ── wrong scope fails ──────────────────────────────────────────────

    function test_wrongScopeFieldFails() public {
        (CitrateMembershipVerifier.MembershipProof memory p, uint256 m) = _p(F.MINT_A_ALICE_WRONG_SCOPE);
        assertEq(p.scope, F.WRONG_SCOPE);
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.WrongScope.selector, F.WRONG_SCOPE));
        v.verify(ATTESTOR, KYC, p, m);
    }

    function test_wrongScopeProofRelabelledFails() public {
        // Proof made under another scope, relabelled with sbtScope: its nullifier is not ours.
        (CitrateMembershipVerifier.MembershipProof memory p, uint256 m) = _p(F.MINT_A_ALICE_WRONG_SCOPE);
        p.scope = v.sbtScope();
        vm.expectRevert(CitrateMembershipVerifier.InvalidProof.selector);
        v.verify(ATTESTOR, KYC, p, m);
    }

    function test_attestorOutOfCredentialScopeFails() public {
        (CitrateMembershipVerifier.MembershipProof memory p, uint256 m) = _p(F.MINT_A_ALICE);
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.AttestorNotInScope.selector, ATTESTOR, KYB));
        v.verify(ATTESTOR, KYB, p, m);
        roots.setScope(ATTESTOR, KYC, false); // governance removed the attestor (INV-I4)
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.AttestorNotInScope.selector, ATTESTOR, KYC));
        v.verify(ATTESTOR, KYC, p, m);
    }

    // ── binding: a proof cannot be redirected ──────────────────────────

    function test_frontRunToOtherWalletFails() public {
        (CitrateMembershipVerifier.MembershipProof memory p,) = _p(F.MINT_A_ALICE);
        vm.expectRevert(CitrateMembershipVerifier.InvalidProof.selector);
        sbt.mint(ATTESTOR, KYC, p, F.BOB);
    }

    function test_mintProofIsNotAReproof() public {
        (CitrateMembershipVerifier.MembershipProof memory p,) = _p(F.MINT_A_ALICE);
        uint256 m = v.reproofMessage(F.CONSUMER, 1, 0);
        vm.expectRevert(CitrateMembershipVerifier.InvalidProof.selector);
        v.verify(ATTESTOR, KYC, p, m);
    }

    function test_otherConsumerFails() public {
        (CitrateMembershipVerifier.MembershipProof memory p,) = _p(F.MINT_A_ALICE);
        uint256 m = v.mintMessage(address(0xD00D), F.ALICE);
        vm.expectRevert(CitrateMembershipVerifier.InvalidProof.selector);
        v.verify(ATTESTOR, KYC, p, m);
    }

    // ── malformed inputs (wycheproof-style) ────────────────────────────

    function test_depthOutOfRangeFails() public {
        (CitrateMembershipVerifier.MembershipProof memory p, uint256 m) = _p(F.MINT_A_ALICE);
        p.merkleTreeDepth = 0;
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.DepthNotSupported.selector, 0));
        v.verify(ATTESTOR, KYC, p, m);
        p.merkleTreeDepth = 33;
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.DepthNotSupported.selector, 33));
        v.verify(ATTESTOR, KYC, p, m);
    }

    function test_wrongDepthKeyFails() public {
        (CitrateMembershipVerifier.MembershipProof memory p, uint256 m) = _p(F.MINT_A_ALICE);
        p.merkleTreeDepth = F.DEPTH - 1;
        vm.expectRevert(CitrateMembershipVerifier.InvalidProof.selector);
        v.verify(ATTESTOR, KYC, p, m);
    }

    function test_nonCanonicalNullifierFails() public {
        // nullifier + r is the same field element; the verifier's field check must reject it
        // so one secret cannot produce two distinct uint256 nullifiers.
        (CitrateMembershipVerifier.MembershipProof memory p, uint256 m) = _p(F.MINT_A_ALICE);
        p.nullifier += R;
        vm.expectRevert(CitrateMembershipVerifier.InvalidProof.selector);
        v.verify(ATTESTOR, KYC, p, m);
    }

    function test_zeroAndInfinityPointsFail() public {
        (CitrateMembershipVerifier.MembershipProof memory p, uint256 m) = _p(F.MINT_A_ALICE);
        uint256[8] memory zero;
        p.points = zero;
        vm.expectRevert(CitrateMembershipVerifier.InvalidProof.selector);
        v.verify(ATTESTOR, KYC, p, m);
    }

    function testFuzz_mutatedPointFails(uint8 idx, uint256 delta) public {
        delta = bound(delta, 1, type(uint256).max);
        (CitrateMembershipVerifier.MembershipProof memory p, uint256 m) = _p(F.MINT_A_ALICE);
        unchecked {
            p.points[idx % 8] += delta;
        }
        vm.expectRevert(CitrateMembershipVerifier.InvalidProof.selector);
        v.verify(ATTESTOR, KYC, p, m);
    }

    function testFuzz_wrongMessageFails(uint256 m) public {
        (CitrateMembershipVerifier.MembershipProof memory p, uint256 good) = _p(F.MINT_A_ALICE);
        vm.assume(m != good);
        // Distinct messages can collide only under keccak >> 8; treat as negligible.
        vm.expectRevert(CitrateMembershipVerifier.InvalidProof.selector);
        v.verify(ATTESTOR, KYC, p, m);
    }

    // ── constructor ────────────────────────────────────────────────────

    function test_constructorBounds() public {
        vm.expectRevert(CitrateMembershipVerifier.ZeroAddress.selector);
        new CitrateMembershipVerifier(ISemaphoreVerifier(address(0)), roots, GRACE);
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.RootGraceTooLong.selector, uint64(1 days + 1)));
        new CitrateMembershipVerifier(ISemaphoreVerifier(address(semaphore)), roots, 1 days + 1);
    }
}
