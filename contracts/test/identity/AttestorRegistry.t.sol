// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {AttestorRegistry} from "../../src/identity/AttestorRegistry.sol";
import {Governable} from "../../src/lib/Governable.sol";

/// @notice TOK1B ID-S2 I2-2, red first. Each test names the invariant of
///         specs/tla/tok1b/AttestorRegistry.tla (T2-3) or the BDD scenario of planset 04 F2.
contract AttestorRegistryTest is Test {
    AttestorRegistry internal reg;

    address internal gov = address(0x60F);
    address internal kycA = address(0xA1); // scoped KYC-individual
    address internal kybB = address(0xB2); // scoped KYB-org
    address internal minter = address(0x5B7); // the MemberSBT v2 stand-in
    address internal stranger = address(0xBAD);

    uint8 internal KYC;
    uint8 internal KYB;
    uint8 internal DEVICE;

    uint64 internal constant EPOCH = 1 days;
    uint256 internal constant EMPTY_REV_ROOT = 0x1111;
    uint256 internal constant FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    function setUp() public {
        vm.warp(1_800_000_000);
        reg = new AttestorRegistry(gov, EPOCH, EMPTY_REV_ROOT);
        KYC = reg.SCOPE_KYC_INDIVIDUAL();
        KYB = reg.SCOPE_KYB_ORG();
        DEVICE = reg.SCOPE_DEVICE();
        vm.startPrank(gov);
        reg.addAttestor(kycA, KYC, 3, 5000);
        reg.addAttestor(kybB, KYB, 3, 5000);
        reg.setMinter(KYC, minter);
        vm.stopPrank();
    }

    // ── helpers ────────────────────────────────────────────────────────

    function _one(uint256 c) internal pure returns (uint256[] memory a) {
        a = new uint256[](1);
        a[0] = c;
    }

    function _commit(address att, uint8 scope, uint256 c, uint256 root) internal {
        vm.prank(att);
        reg.commit(scope, _one(c), root);
    }

    function _mint(uint256 root, uint256 nullifier) internal {
        uint256 rev = reg.revocationRoot(kycA, KYC); // read before the prank
        vm.prank(minter);
        reg.consumeMint(KYC, kycA, root, rev, nullifier);
    }

    // ── scope constants ────────────────────────────────────────────────

    function test_scopes_areDistinctSingleBits() public view {
        assertEq(KYC, 1);
        assertEq(KYB, 2);
        assertEq(DEVICE, 4);
    }

    // ── governed add / remove (INV-I4) ─────────────────────────────────

    function test_addAttestor_onlyGovernance() public {
        vm.prank(stranger);
        vm.expectRevert(Governable.Governable_NotGovernance.selector);
        reg.addAttestor(address(0xC3), KYC, 1, 100);
    }

    function test_removeAttestor_onlyGovernance() public {
        vm.prank(stranger);
        vm.expectRevert(Governable.Governable_NotGovernance.selector);
        reg.removeAttestor(kycA);
    }

    function test_setMinter_onlyGovernance() public {
        vm.prank(stranger);
        vm.expectRevert(Governable.Governable_NotGovernance.selector);
        reg.setMinter(KYC, stranger);
    }

    function test_setScopesAndCaps_onlyGovernance() public {
        vm.startPrank(stranger);
        vm.expectRevert(Governable.Governable_NotGovernance.selector);
        reg.setScopes(kycA, KYC | KYB);
        vm.expectRevert(Governable.Governable_NotGovernance.selector);
        reg.setMintCap(kycA, 100);
        vm.expectRevert(Governable.Governable_NotGovernance.selector);
        reg.setGovCapBps(kycA, 10_000);
        vm.stopPrank();
    }

    function test_addAttestor_validatesInputs() public {
        vm.startPrank(gov);
        vm.expectRevert(AttestorRegistry.ZeroAddress.selector);
        reg.addAttestor(address(0), KYC, 1, 100);
        vm.expectRevert(AttestorRegistry.InvalidScope.selector);
        reg.addAttestor(address(0xC3), 0, 1, 100);
        vm.expectRevert(AttestorRegistry.InvalidScope.selector);
        reg.addAttestor(address(0xC3), 8, 1, 100);
        vm.expectRevert(AttestorRegistry.InvalidMintCap.selector);
        reg.addAttestor(address(0xC3), KYC, 0, 100);
        vm.expectRevert(AttestorRegistry.InvalidGovCap.selector);
        reg.addAttestor(address(0xC3), KYC, 1, 10_001);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.AttestorActive.selector, kycA));
        reg.addAttestor(kycA, KYC, 1, 100);
        vm.stopPrank();
    }

    function test_setMinter_requiresSingleScopeAndNonZero() public {
        vm.startPrank(gov);
        vm.expectRevert(AttestorRegistry.InvalidScope.selector);
        reg.setMinter(KYC | KYB, minter);
        vm.expectRevert(AttestorRegistry.ZeroAddress.selector);
        reg.setMinter(KYB, address(0));
        vm.stopPrank();
    }

    function test_addAttestor_recordsScopeCapAndActive() public view {
        assertTrue(reg.isActive(kycA));
        assertTrue(reg.hasScope(kycA, KYC));
        assertFalse(reg.hasScope(kycA, KYB));
        assertEq(reg.mintCap(kycA), 3);
        assertEq(reg.govCapBps(kycA), 5000);
        assertEq(reg.minterOf(KYC), minter);
    }

    // ── commitments (INV-I1, INV-I4) ───────────────────────────────────

    /// BDD F2 "An attestor acts only within its scope".
    function test_commit_outOfScope_reverts() public {
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.OutOfScope.selector, kycA, KYB));
        reg.commit(KYB, _one(7), 99);
    }

    function test_commit_multiBitOrZeroScope_reverts() public {
        vm.startPrank(kycA);
        vm.expectRevert(AttestorRegistry.InvalidScope.selector);
        reg.commit(KYC | KYB, _one(7), 99);
        vm.expectRevert(AttestorRegistry.InvalidScope.selector);
        reg.commit(0, _one(7), 99);
        vm.stopPrank();
    }

    function test_commit_byNonAttestor_reverts() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotActiveAttestor.selector, stranger));
        reg.commit(KYC, _one(7), 99);
    }

    /// INV-I4: removal stops new attestations.
    function test_commit_afterRemoval_reverts() public {
        vm.prank(gov);
        reg.removeAttestor(kycA);
        assertFalse(reg.isActive(kycA));
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotActiveAttestor.selector, kycA));
        reg.commit(KYC, _one(7), 99);
    }

    /// INV-I4: a governance scope change applies to the next commit.
    function test_commit_afterScopeWithdrawn_reverts() public {
        vm.prank(gov);
        reg.setScopes(kycA, DEVICE);
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.OutOfScope.selector, kycA, KYC));
        reg.commit(KYC, _one(7), 99);
    }

    function test_commit_duplicate_reverts_evenAcrossAttestors() public {
        _commit(kycA, KYC, 7, 99);
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.AlreadyCommitted.selector, 7));
        reg.commit(KYC, _one(7), 100);
        vm.prank(gov);
        reg.setScopes(kybB, KYB | KYC);
        vm.prank(kybB);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.AlreadyCommitted.selector, 7));
        reg.commit(KYC, _one(7), 100);
    }

    function test_commit_rejectsZeroAndOutOfFieldValues() public {
        vm.startPrank(kycA);
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.commit(KYC, _one(0), 99);
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.commit(KYC, _one(FIELD), 99);
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.commit(KYC, _one(7), FIELD);
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.commit(KYC, _one(7), 0);
        vm.expectRevert(AttestorRegistry.EmptyBatch.selector);
        reg.commit(KYC, new uint256[](0), 99);
        vm.stopPrank();
    }

    function test_commit_updatesRootCountAndAppendOnlyLog() public {
        uint256[] memory batch = new uint256[](2);
        batch[0] = 7;
        batch[1] = 8;
        vm.prank(kycA);
        reg.commit(KYC, batch, 99);
        _commit(kycA, KYC, 9, 100);

        assertEq(reg.commitmentRoot(kycA, KYC), 100);
        assertTrue(reg.isKnownRoot(kycA, KYC, 99));
        assertTrue(reg.isKnownRoot(kycA, KYC, 100));
        assertFalse(reg.isKnownRoot(kycA, KYC, 101));
        assertFalse(reg.isKnownRoot(kybB, KYC, 100));
        assertEq(reg.commitmentCount(kycA, KYC), 3);

        bytes32 h = keccak256(abi.encode(bytes32(0), uint256(7)));
        h = keccak256(abi.encode(h, uint256(8)));
        h = keccak256(abi.encode(h, uint256(9)));
        assertEq(reg.commitmentLog(kycA, KYC), h);

        (address att, uint8 scope, bool revoked) = reg.commitmentInfo(8);
        assertEq(att, kycA);
        assertEq(scope, KYC);
        assertFalse(revoked);
    }

    // ── revocation ─────────────────────────────────────────────────────

    function test_revocationRoot_startsAtEmptyTreeRoot() public view {
        assertEq(reg.revocationRoot(kycA, KYC), EMPTY_REV_ROOT);
    }

    function test_revoke_onlyByCommittingAttestor() public {
        _commit(kycA, KYC, 7, 99);
        vm.prank(gov);
        reg.setScopes(kybB, KYB | KYC);
        vm.prank(kybB);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotCommitter.selector, 7));
        reg.revoke(KYC, _one(7), 555);
    }

    function test_revoke_unknownOrDoubleOrWrongScope_reverts() public {
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotCommitter.selector, 7));
        reg.revoke(KYC, _one(7), 555);

        _commit(kycA, KYC, 7, 99);
        vm.prank(gov);
        reg.setScopes(kycA, KYC | DEVICE);
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.ScopeMismatch.selector, 7));
        reg.revoke(DEVICE, _one(7), 555);

        vm.prank(kycA);
        reg.revoke(KYC, _one(7), 555);
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.AlreadyRevoked.selector, 7));
        reg.revoke(KYC, _one(7), 556);
    }

    function test_revoke_updatesRootAndMarks() public {
        _commit(kycA, KYC, 7, 99);
        vm.prank(kycA);
        reg.revoke(KYC, _one(7), 555);
        assertEq(reg.revocationRoot(kycA, KYC), 555);
        (,, bool revoked) = reg.commitmentInfo(7);
        assertTrue(revoked);
        assertEq(reg.revocationRootUpdatedAt(kycA, KYC), block.timestamp);
    }

    /// Revocation only ever increases safety, so a removed attestor can still revoke.
    function test_revoke_stillAllowedAfterRemoval() public {
        _commit(kycA, KYC, 7, 99);
        vm.prank(gov);
        reg.removeAttestor(kycA);
        vm.prank(kycA);
        reg.revoke(KYC, _one(7), 555);
        assertEq(reg.revocationRoot(kycA, KYC), 555);
    }

    // ── consumeMint: nullifier (INV-I2, INV-I3), scope (INV-I4), cap (INV-I5) ──

    function test_consumeMint_onlyMinter() public {
        _commit(kycA, KYC, 7, 99);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotMinter.selector, stranger));
        reg.consumeMint(KYC, kycA, 99, EMPTY_REV_ROOT, 42);
    }

    function test_consumeMint_marksNullifierAndCounts() public {
        _commit(kycA, KYC, 7, 99);
        _mint(99, 42);
        assertTrue(reg.isNullifierUsed(KYC, 42));
        assertEq(reg.mintsThisEpoch(kycA), 1);
    }

    /// BDD F2 "A second SBT for the same person is refused"; INV-I3.
    function test_consumeMint_nullifierReuse_reverts() public {
        _commit(kycA, KYC, 7, 99);
        _commit(kycA, KYC, 8, 100); // the same person's renewal, same secret, same nullifier
        _mint(99, 42);
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NullifierUsed.selector, 42));
        reg.consumeMint(KYC, kycA, 100, EMPTY_REV_ROOT, 42);
    }

    /// INV-I3: a used nullifier stays used across a minter change, a removal and re-add,
    /// a new epoch and another attestor.
    function test_consumeMint_nullifierNeverReusable() public {
        _commit(kycA, KYC, 7, 99);
        _mint(99, 42);

        address minter2 = address(0x5B8);
        vm.startPrank(gov);
        reg.setMinter(KYC, minter2);
        reg.removeAttestor(kycA);
        reg.addAttestor(kycA, KYC, 3, 5000);
        reg.setScopes(kybB, KYB | KYC);
        vm.stopPrank();
        vm.warp(block.timestamp + 10 * EPOCH);
        _commit(kybB, KYC, 8, 200);

        vm.startPrank(minter2);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NullifierUsed.selector, 42));
        reg.consumeMint(KYC, kycA, 99, EMPTY_REV_ROOT, 42);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NullifierUsed.selector, 42));
        reg.consumeMint(KYC, kybB, 200, EMPTY_REV_ROOT, 42);
        vm.stopPrank();
    }

    function test_consumeMint_rejectsZeroAndOutOfFieldNullifier() public {
        _commit(kycA, KYC, 7, 99);
        vm.startPrank(minter);
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.consumeMint(KYC, kycA, 99, EMPTY_REV_ROOT, 0);
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.consumeMint(KYC, kycA, 99, EMPTY_REV_ROOT, FIELD);
        vm.stopPrank();
    }

    function test_consumeMint_unknownRoot_reverts() public {
        _commit(kycA, KYC, 7, 99);
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.UnknownRoot.selector, uint256(98)));
        reg.consumeMint(KYC, kycA, 98, EMPTY_REV_ROOT, 42);
    }

    /// A root posted by another attestor (or for another scope) does not count.
    function test_consumeMint_rootOfOtherAttestor_reverts() public {
        vm.prank(gov);
        reg.setScopes(kybB, KYB | KYC);
        _commit(kybB, KYC, 7, 99);
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.UnknownRoot.selector, uint256(99)));
        reg.consumeMint(KYC, kycA, 99, EMPTY_REV_ROOT, 42);
    }

    /// INV-I5 / H.4: the proof must be against the CURRENT revocation root, so a credential
    /// revoked after the proof was built cannot mint.
    function test_consumeMint_staleRevocationRoot_reverts() public {
        _commit(kycA, KYC, 7, 99);
        _commit(kycA, KYC, 8, 100);
        vm.prank(kycA);
        reg.revoke(KYC, _one(7), 555);
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.StaleRevocationRoot.selector, EMPTY_REV_ROOT));
        reg.consumeMint(KYC, kycA, 100, EMPTY_REV_ROOT, 42);
        vm.prank(minter);
        reg.consumeMint(KYC, kycA, 100, 555, 42);
    }

    /// INV-I4: a removed attestor's tree no longer admits mints.
    function test_consumeMint_removedAttestor_reverts() public {
        _commit(kycA, KYC, 7, 99);
        vm.prank(gov);
        reg.removeAttestor(kycA);
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotActiveAttestor.selector, kycA));
        reg.consumeMint(KYC, kycA, 99, EMPTY_REV_ROOT, 42);
    }

    /// INV-I4: out-of-scope attestation cannot mint, even through a known root.
    function test_consumeMint_scopeWithdrawn_reverts() public {
        _commit(kycA, KYC, 7, 99);
        vm.prank(gov);
        reg.setScopes(kycA, KYB);
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.OutOfScope.selector, kycA, KYC));
        reg.consumeMint(KYC, kycA, 99, EMPTY_REV_ROOT, 42);
    }

    /// INV-I5: mints per attestor per epoch <= cap; the counter resets at the next epoch.
    function test_consumeMint_capPerEpoch() public {
        _commit(kycA, KYC, 7, 99);
        _mint(99, 1);
        _mint(99, 2);
        _mint(99, 3);
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.MintCapReached.selector, kycA));
        reg.consumeMint(KYC, kycA, 99, EMPTY_REV_ROOT, 4);
        assertEq(reg.mintsThisEpoch(kycA), 3);

        vm.warp((block.timestamp / EPOCH + 1) * EPOCH);
        assertEq(reg.mintsThisEpoch(kycA), 0);
        _mint(99, 4);
        assertEq(reg.mintsThisEpoch(kycA), 1);
    }

    function test_consumeMint_capLoweredMidEpoch_applies() public {
        _commit(kycA, KYC, 7, 99);
        _mint(99, 1);
        _mint(99, 2);
        vm.prank(gov);
        reg.setMintCap(kycA, 2);
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.MintCapReached.selector, kycA));
        reg.consumeMint(KYC, kycA, 99, EMPTY_REV_ROOT, 3);
    }

    function test_constructor_validates() public {
        vm.expectRevert(AttestorRegistry.InvalidEpoch.selector);
        new AttestorRegistry(gov, 0, EMPTY_REV_ROOT);
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        new AttestorRegistry(gov, EPOCH, 0);
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        new AttestorRegistry(gov, EPOCH, FIELD);
    }

    // ── fuzz ───────────────────────────────────────────────────────────

    /// INV-I3 for any nullifier: the second consume always reverts.
    function testFuzz_nullifierSecondUseAlwaysReverts(uint256 n) public {
        n = bound(n, 1, FIELD - 1);
        _commit(kycA, KYC, 7, 99);
        _mint(99, n);
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NullifierUsed.selector, n));
        reg.consumeMint(KYC, kycA, 99, EMPTY_REV_ROOT, n);
    }

    /// INV-I4 for any scope value: a KYC-only attestor commits only in KYC.
    function testFuzz_commitOnlyInScope(uint8 scope) public {
        vm.assume(scope != KYC);
        vm.prank(kycA);
        vm.expectRevert();
        reg.commit(scope, _one(7), 99);
    }
}
