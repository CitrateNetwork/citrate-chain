// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {IPausable} from "../../src/governance/IPausable.sol";
import {PauseCheck} from "../helpers/PauseSwitch.sol";
import {AttestorRegistry} from "../../src/identity/AttestorRegistry.sol";
import {IMembershipRootSource} from "../../src/identity/zk/IMembershipRootSource.sol";
import {ClassGovernorHarness, SunsetHarness} from "./fixtures/ClassGovernorHarness.sol";

/// @notice TOK1B ID-S2 I2-2. Each test names the invariant of specs/tla/tok1b/AttestorRegistry.tla
///         (T2-3) or the BDD scenario of planset 04 F2. Revocation model (AIR_MEMBERSHIP_V2, 0x0131):
///         a revoked leaf is zeroed off chain and the new commitment root is posted;
///         IMembershipRootSource is what the verifier reads. Digests are 48-byte, 12-limb values
///         (`d(x)` below), stored in two-level maps keyed by the digest's own bytes (no hash).
contract AttestorRegistryTest is PauseCheck {
    AttestorRegistry internal reg;

    ClassGovernorHarness internal gov;
    IPausable internal pauseIface;
    SunsetHarness internal sunset;
    address internal guardian = address(0x6A7D);
    uint8 internal constant ATTESTOR_CLASS = 2;
    address internal kycA = address(0xA1); // scoped KYC-individual
    address internal kybB = address(0xB2); // scoped KYB-org
    address internal minter = address(0x5B7); // the MemberSBT v2 stand-in
    address internal stranger = address(0xBAD);

    uint8 internal KYC;
    uint8 internal KYB;
    uint8 internal DEVICE;

    // owner 2026-11-30 06:45Z (constructor inputs until TOK-ECON-B's generated constants land)
    uint64 internal constant EPOCH = 3600;
    uint32 internal constant MAX_MINT_CAP = 500;
    uint16 internal constant MAX_GOV_CAP_BPS = 3300;
    /// KoalaBear prime: a limb equal to it is the smallest non-canonical limb.
    uint256 internal constant P = 2130706433;
    /// The old BN254 scalar order: no longer the range rule (ADR G7); as `d(BN254_R)` (limbs 4..11)
    /// it is not a valid digest (limb 5 = 0xe131a029 >= P).
    uint256 internal constant BN254_R =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    function setUp() public {
        vm.warp(1_800_000_000);
        gov = new ClassGovernorHarness();
        sunset = new SunsetHarness();
        pauseIface = _deployPauseSwitch();
        reg = _newRegistry(EPOCH, MAX_MINT_CAP, MAX_GOV_CAP_BPS);
        KYC = reg.SCOPE_KYC_INDIVIDUAL();
        KYB = reg.SCOPE_KYB_ORG();
        DEVICE = reg.SCOPE_DEVICE();
                _gov(abi.encodeCall(AttestorRegistry.addAttestor, (kycA, KYC, 3, 3300)));
        _gov(abi.encodeCall(AttestorRegistry.addAttestor, (kybB, KYB, 3, 3300)));
    }

    // ── helpers ────────────────────────────────────────────────────────

    function _newRegistry(uint64 epoch, uint32 maxCap, uint16 maxGov) internal returns (AttestorRegistry r) {
        r = _unsealedRegistry(epoch, maxCap, maxGov);
        r.bindGovernor(address(gov));
        r.bindSunset(address(sunset));
        r.bindMinter(minter);
        r.bindPause(pauseIface);
        r.seal();
    }

    /// Block-0 method (lead 2026-11-30 ~09:00Z): this test contract is the ceremonyDeployer.
    function _unsealedRegistry(uint64 epoch, uint32 maxCap, uint16 maxGov) internal returns (AttestorRegistry) {
        AttestorRegistry.InitialAttestor[] memory none = new AttestorRegistry.InitialAttestor[](0);
        return new AttestorRegistry(
            address(this),
            AttestorRegistry.Bounds({guardian: guardian, mintEpochSeconds: epoch, maxMintCap: maxCap, maxGovCapBps: maxGov}),
            none
        );
    }

    /// Runs a registry call as a passed Attestor-class proposal (SbtGovernor.execute window).
    function _gov(bytes memory data) internal {
        gov.exec(ATTESTOR_CLASS, address(reg), data);
    }

    /// A 12-limb digest on the registry ABI for a test id `x`: limbs 0..3 zero, limbs 4..11 the
    /// eight 32-bit words of `x` (so the 8-limb test values keep their limb positions).
    function d(uint256 x) internal pure returns (bytes memory) {
        return bytes.concat(bytes16(0), bytes32(x));
    }

    /// What the registry ABI names test digest `x` by: the canonical 48 bytes themselves. The
    /// registry keeps no hash of a digest (INV-I1 tripwire I3-7 is absolute).
    function k(uint256 x) internal pure returns (bytes memory) {
        return d(x);
    }

    /// One step of the commitment / revocation log: keccak256(previous || the 48 digest bytes).
    function _logStep(bytes32 h, uint256 x) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(h, d(x)));
    }

    function _one(uint256 c) internal pure returns (bytes[] memory a) {
        a = new bytes[](1);
        a[0] = d(c);
    }

    function _oneRaw(bytes memory c) internal pure returns (bytes[] memory a) {
        a = new bytes[](1);
        a[0] = c;
    }

    function _commit(address att, uint8 scope, uint256 c, uint256 root) internal {
        vm.prank(att);
        reg.commit(scope, _one(c), d(root));
    }

    function _mint(uint256 nullifier) internal {
        vm.prank(minter);
        reg.consumeMint(KYC, kycA, d(nullifier));
    }

    function _status(address att, uint8 scope, uint256 root) internal view returns (bool known, uint64 sup) {
        return reg.rootStatus(att, scope, k(root));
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
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotAttestorClass.selector, stranger));
        reg.addAttestor(address(0xC3), KYC, 1, 100);
    }

    function test_removeAttestor_onlyGovernance() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotAttestorClass.selector, stranger));
        reg.removeAttestor(kycA);
    }

    function test_setMinter_onlyGovernance() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotAttestorClass.selector, stranger));
        reg.setMinter(KYC, stranger);
    }

    function test_setScopesAndCaps_onlyGovernance() public {
        vm.startPrank(stranger);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotAttestorClass.selector, stranger));
        reg.setScopes(kycA, KYC | KYB);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotAttestorClass.selector, stranger));
        reg.setMintCap(kycA, 100);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotAttestorClass.selector, stranger));
        reg.setGovCapBps(kycA, 10_000);
        vm.stopPrank();
    }

    function test_addAttestor_validatesInputs() public {
                vm.expectRevert(AttestorRegistry.ZeroAddress.selector);
        _gov(abi.encodeCall(AttestorRegistry.addAttestor, (address(0), KYC, 1, 100)));
        vm.expectRevert(AttestorRegistry.InvalidScope.selector);
        _gov(abi.encodeCall(AttestorRegistry.addAttestor, (address(0xC3), 0, 1, 100)));
        vm.expectRevert(AttestorRegistry.InvalidScope.selector);
        _gov(abi.encodeCall(AttestorRegistry.addAttestor, (address(0xC3), 8, 1, 100)));
        vm.expectRevert(AttestorRegistry.InvalidMintCap.selector);
        _gov(abi.encodeCall(AttestorRegistry.addAttestor, (address(0xC3), KYC, 0, 100)));
        vm.expectRevert(AttestorRegistry.InvalidGovCap.selector);
        _gov(abi.encodeCall(AttestorRegistry.addAttestor, (address(0xC3), KYC, 1, 10_001)));
        vm.expectRevert(AttestorRegistry.InvalidGovCap.selector);
        _gov(abi.encodeCall(AttestorRegistry.addAttestor, (address(0xC3), KYC, 1, MAX_GOV_CAP_BPS + 1)));
        vm.expectRevert(AttestorRegistry.InvalidMintCap.selector);
        _gov(abi.encodeCall(AttestorRegistry.addAttestor, (address(0xC3), KYC, MAX_MINT_CAP + 1, 100)));
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.AttestorActive.selector, kycA));
        _gov(abi.encodeCall(AttestorRegistry.addAttestor, (kycA, KYC, 1, 100)));
    }

    function test_setMinter_requiresSingleScopeAndNonZero() public {
                vm.expectRevert(AttestorRegistry.InvalidScope.selector);
        _gov(abi.encodeCall(AttestorRegistry.setMinter, (KYC | KYB, minter)));
        vm.expectRevert(AttestorRegistry.ZeroAddress.selector);
        _gov(abi.encodeCall(AttestorRegistry.setMinter, (KYB, address(0))));
    }

    function test_addAttestor_recordsScopeCapAndActive() public view {
        assertTrue(reg.isActive(kycA));
        assertTrue(reg.hasScope(kycA, KYC));
        assertFalse(reg.hasScope(kycA, KYB));
        assertFalse(reg.hasScope(kycA, KYC | KYB));
        assertEq(reg.mintCap(kycA), 3);
        assertEq(reg.govCapBps(kycA), 3300);
        assertEq(reg.minterOf(KYC), minter);
    }

    // ── commitments (INV-I1, INV-I4) ───────────────────────────────────

    /// BDD F2 "An attestor acts only within its scope".
    function test_commit_outOfScope_reverts() public {
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.OutOfScope.selector, kycA, KYB));
        reg.commit(KYB, _one(7), d(99));
    }

    function test_commit_multiBitOrZeroScope_reverts() public {
        vm.startPrank(kycA);
        vm.expectRevert(AttestorRegistry.InvalidScope.selector);
        reg.commit(KYC | KYB, _one(7), d(99));
        vm.expectRevert(AttestorRegistry.InvalidScope.selector);
        reg.commit(0, _one(7), d(99));
        vm.stopPrank();
    }

    function test_commit_byNonAttestor_reverts() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotActiveAttestor.selector, stranger));
        reg.commit(KYC, _one(7), d(99));
    }

    /// INV-I4: removal stops new attestations.
    function test_commit_afterRemoval_reverts() public {
        _gov(abi.encodeCall(AttestorRegistry.removeAttestor, (kycA)));
        assertFalse(reg.isActive(kycA));
        assertFalse(reg.hasScope(kycA, KYC));
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotActiveAttestor.selector, kycA));
        reg.commit(KYC, _one(7), d(99));
    }

    /// INV-I4: a governance scope change applies to the next commit.
    function test_commit_afterScopeWithdrawn_reverts() public {
        _gov(abi.encodeCall(AttestorRegistry.setScopes, (kycA, DEVICE)));
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.OutOfScope.selector, kycA, KYC));
        reg.commit(KYC, _one(7), d(99));
    }

    function test_commit_duplicateInOwnTree_reverts() public {
        _commit(kycA, KYC, 7, 99);
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.AlreadyCommitted.selector, k(7)));
        reg.commit(KYC, _one(7), d(100));
    }

    /// TOK-REV-2 #521 P3: another attestor cannot grief a batch by front-running its values.
    function test_commit_sameValueOtherAttestor_doesNotBlock() public {
        _gov(abi.encodeCall(AttestorRegistry.setScopes, (kybB, KYB | KYC)));
        _commit(kybB, KYC, 7, 500);
        _commit(kycA, KYC, 7, 99);
        (address att,, bool revoked) = reg.commitmentInfo(kycA, KYC, k(7));
        assertEq(att, kycA);
        assertFalse(revoked);
    }

    function test_commit_rejectsZeroAndOutOfFieldValues() public {
        vm.startPrank(kycA);
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.commit(KYC, _one(0), d(99));
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.commit(KYC, _one(BN254_R), d(99));
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.commit(KYC, _one(7), d(BN254_R));
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.commit(KYC, _one(7), d(0));
        vm.expectRevert(AttestorRegistry.EmptyBatch.selector);
        reg.commit(KYC, new bytes[](0), d(99));
        vm.stopPrank();
    }

    function test_commit_updatesRootCountAndAppendOnlyLog() public {
        bytes[] memory batch = new bytes[](2);
        batch[0] = d(7);
        batch[1] = d(8);
        vm.prank(kycA);
        reg.commit(KYC, batch, d(99));
        _commit(kycA, KYC, 9, 100);

        assertEq(reg.commitmentRoot(kycA, KYC), k(100));
        assertEq(reg.commitmentCount(kycA, KYC), 3);
        bytes32 h = _logStep(bytes32(0), 7);
        h = _logStep(h, 8);
        h = _logStep(h, 9);
        assertEq(reg.commitmentLog(kycA, KYC), h);
    }

    // ── IMembershipRootSource (what the verifier reads, chain#525) ─────

    function test_rootStatus_currentThenSuperseded() public {
        (bool known, uint64 sup) = _status(kycA, KYC, 99);
        assertFalse(known);
        assertEq(sup, 0);
        _commit(kycA, KYC, 7, 99);
        (known, sup) = _status(kycA, KYC, 99);
        assertTrue(known);
        assertEq(sup, 0);
        vm.warp(block.timestamp + 50);
        _commit(kycA, KYC, 8, 100);
        (known, sup) = _status(kycA, KYC, 99);
        assertTrue(known);
        assertEq(sup, block.timestamp);
        (known, sup) = _status(kycA, KYC, 100);
        assertTrue(known);
        assertEq(sup, 0);
        // roots are per (attestor, scope)
        (known,) = _status(kybB, KYC, 100);
        assertFalse(known);
        (known,) = _status(kycA, KYB, 100);
        assertFalse(known);
    }

    /// TOK-REV-2 #521 P1: no rollback. A root, once posted, can never be posted again, so an
    /// attestor cannot restore a pre-revocation root.
    function test_rootPostedOnce_noRollback() public {
        _commit(kycA, KYC, 7, 99);
        _commit(kycA, KYC, 8, 100);
        vm.prank(kycA);
        reg.revoke(KYC, _one(7), d(555));
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.RootAlreadyUsed.selector, k(99)));
        reg.commit(KYC, _one(9), d(99));
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.RootAlreadyUsed.selector, k(555)));
        reg.commit(KYC, _one(9), d(555));
        _commit(kycA, KYC, 9, 556);
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.RootAlreadyUsed.selector, k(99)));
        reg.revoke(KYC, _one(8), d(99));
    }

    // ── revocation (Semaphore model: zeroed leaf, new commitment root) ─

    function test_revoke_supersedesRootAndStampsTime() public {
        _commit(kycA, KYC, 7, 99);
        _commit(kycA, KYC, 8, 100);
        assertEq(reg.lastRevocationAt(kycA, KYC), 0);
        vm.warp(block.timestamp + 10);
        vm.prank(kycA);
        reg.revoke(KYC, _one(7), d(555));
        assertEq(reg.commitmentRoot(kycA, KYC), k(555));
        (bool known, uint64 sup) = _status(kycA, KYC, 100);
        assertTrue(known);
        assertEq(sup, block.timestamp);
        assertEq(reg.lastRevocationAt(kycA, KYC), block.timestamp);
        (,, bool revoked) = reg.commitmentInfo(kycA, KYC, k(7));
        assertTrue(revoked);
        assertEq(reg.revocationCount(kycA, KYC), 1);
        assertEq(reg.revocationLog(kycA, KYC), _logStep(bytes32(0), 7));
    }

    function test_revoke_unknownOrDoubleOrWrongScope_reverts() public {
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.UnknownCommitment.selector, k(7)));
        reg.revoke(KYC, _one(7), d(555));

        _commit(kycA, KYC, 7, 99);
        _commit(kycA, KYC, 8, 100);
        _gov(abi.encodeCall(AttestorRegistry.setScopes, (kycA, KYC | DEVICE)));
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.UnknownCommitment.selector, k(7)));
        reg.revoke(DEVICE, _one(7), d(555));

        vm.prank(kycA);
        reg.revoke(KYC, _one(7), d(555));
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.AlreadyRevoked.selector, k(7)));
        reg.revoke(KYC, _one(7), d(556));
    }

    /// Only the committing attestor can revoke its leaf: another attestor's tree is separate.
    function test_revoke_otherAttestorsCommitment_reverts() public {
        _commit(kycA, KYC, 7, 99);
        _gov(abi.encodeCall(AttestorRegistry.setScopes, (kybB, KYB | KYC)));
        vm.prank(kybB);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.UnknownCommitment.selector, k(7)));
        reg.revoke(KYC, _one(7), d(555));
    }

    // ── consumeMint: nullifier (INV-I2, INV-I3), scope (INV-I4), cap (INV-I5) ──

    function test_consumeMint_onlyMinter() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotMinter.selector, stranger));
        reg.consumeMint(KYC, kycA, d(42));
    }

    function test_consumeMint_marksNullifierAndCounts() public {
        _mint(42);
        assertTrue(reg.isNullifierUsed(KYC, k(42)));
        assertEq(reg.mintsThisEpoch(kycA), 1);
    }

    /// BDD F2 "A second SBT for the same person is refused"; INV-I3.
    function test_consumeMint_nullifierReuse_reverts() public {
        _mint(42);
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NullifierUsed.selector, k(42)));
        reg.consumeMint(KYC, kycA, d(42));
    }

    /// INV-I3: a used nullifier stays used across a minter change, a removal and re-add,
    /// a new epoch and another attestor.
    function test_consumeMint_nullifierNeverReusable() public {
        _mint(42);
        address minter2 = address(0x5B8);
                _gov(abi.encodeCall(AttestorRegistry.setMinter, (KYC, minter2)));
        _gov(abi.encodeCall(AttestorRegistry.removeAttestor, (kycA)));
        _gov(abi.encodeCall(AttestorRegistry.addAttestor, (kycA, KYC, 3, 3300)));
        _gov(abi.encodeCall(AttestorRegistry.setScopes, (kybB, KYB | KYC)));
        vm.warp(block.timestamp + 10 * EPOCH);

        vm.startPrank(minter2);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NullifierUsed.selector, k(42)));
        reg.consumeMint(KYC, kycA, d(42));
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NullifierUsed.selector, k(42)));
        reg.consumeMint(KYC, kybB, d(42));
        vm.stopPrank();
    }

    function test_consumeMint_rejectsZeroAndOutOfFieldNullifier() public {
        vm.startPrank(minter);
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.consumeMint(KYC, kycA, d(0));
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.consumeMint(KYC, kycA, d(BN254_R));
        vm.stopPrank();
    }

    /// ADR G7 / AIR_MEMBERSHIP_V2: a digest is 12 big-endian 32-bit limbs (48 bytes), each < p.
    /// A limb equal to p (or the all-ones limb) in ANY of the 12 positions is refused for
    /// commitments, roots and nullifiers; p - 1 in every position is accepted.
    function test_digestLimbRule_everyPosition() public {
        assertEq(reg.KOALABEAR_P(), P);
        assertEq(reg.DIGEST_LIMBS(), 12);
        assertEq(reg.DIGEST_BYTES(), 48);
        bytes memory base = d(7);
        for (uint256 i; i < 12; ++i) {
            bytes memory atP = _withLimb(base, i, uint32(P));
            bytes memory allOnes = _withLimb(base, i, type(uint32).max);
            vm.startPrank(kycA);
            vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
            reg.commit(KYC, _oneRaw(atP), d(99));
            vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
            reg.commit(KYC, _oneRaw(allOnes), d(99));
            vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
            reg.commit(KYC, _one(7), _withLimb(d(99), i, uint32(P)));
            vm.stopPrank();
            vm.prank(minter);
            vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
            reg.consumeMint(KYC, kycA, atP);
        }
        // p - 1 in every limb is a valid commitment and root; a single 1 in the top limb too.
        bytes memory maxD = base;
        for (uint256 i; i < 12; ++i) {
            maxD = _withLimb(maxD, i, uint32(P - 1));
        }
        bytes memory maxR = _withLimb(maxD, 11, uint32(P - 2));
        vm.prank(kycA);
        reg.commit(KYC, _oneRaw(maxD), maxR);
        vm.prank(kycA);
        reg.commit(KYC, _oneRaw(_withLimb(new bytes(48), 0, 1)), d(99));
    }

    /// A digest is exactly 48 bytes: shorter, longer or empty encodings are refused, so one
    /// digest has one encoding and one key.
    function test_digestLength_isExactly48() public {
        vm.startPrank(kycA);
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.commit(KYC, _oneRaw(abi.encodePacked(bytes32(uint256(7)))), d(99));
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.commit(KYC, _oneRaw(bytes.concat(d(7), bytes1(0))), d(99));
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.commit(KYC, _one(7), "");
        vm.stopPrank();
        vm.prank(minter);
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.consumeMint(KYC, kycA, bytes.concat(d(42), bytes1(0)));
    }

    /// INV-I1 (tripwire I3-7, REVIEWER-3 on #622): digests are stored and looked up by their own
    /// canonical 48 bytes, never by a hash of them. Views name a digest by those bytes.
    function test_digestsAreStoredByTheirOwnBytes() public {
        _commit(kycA, KYC, 7, 99);
        assertEq(reg.commitmentRoot(kycA, KYC), d(99));
        (address att,,) = reg.commitmentInfo(kycA, KYC, d(7));
        assertEq(att, kycA);
        _mint(42);
        assertTrue(reg.isNullifierUsed(KYC, d(42)));
        assertFalse(reg.isNullifierUsed(KYC, d(43)));
    }

    /// The two-level key (first 32 bytes, last 16 bytes) is injective: digests that share
    /// either half are still distinct leaves, roots and nullifiers.
    function test_twoLevelKey_isInjective() public {
        bytes memory a = bytes.concat(bytes32(uint256(5)), bytes16(uint128(1)));
        bytes memory sameHi = bytes.concat(bytes32(uint256(5)), bytes16(uint128(2)));
        bytes memory sameLo = bytes.concat(bytes32(uint256(6)), bytes16(uint128(1)));
        vm.startPrank(kycA);
        reg.commit(KYC, _oneRaw(a), d(99));
        reg.commit(KYC, _oneRaw(sameHi), d(100));
        reg.commit(KYC, _oneRaw(sameLo), d(101));
        vm.stopPrank();
        assertEq(reg.commitmentCount(kycA, KYC), 3);
        (bool known,) = reg.rootStatus(kycA, KYC, d(99));
        assertTrue(known);
        (known,) = reg.rootStatus(kycA, KYC, bytes.concat(bytes32(uint256(99)), bytes16(0)));
        assertFalse(known, "the same words in other limb positions are a different root");

        vm.startPrank(minter);
        reg.consumeMint(KYC, kycA, a);
        reg.consumeMint(KYC, kycA, sameHi);
        reg.consumeMint(KYC, kycA, sameLo);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NullifierUsed.selector, sameHi));
        reg.consumeMint(KYC, kycA, sameHi);
        vm.stopPrank();
    }

    /// Views take any bytes and answer "unknown" for a value that is not a stored canonical
    /// digest (wrong length, the zero digest), without reverting.
    function test_views_nonCanonicalLookupsAreUnknown() public {
        _commit(kycA, KYC, 7, 99);
        _mint(42);
        bytes memory short = bytes.concat(bytes32(uint256(99)));
        (bool known, uint64 sup) = reg.rootStatus(kycA, KYC, short);
        assertFalse(known);
        assertEq(sup, 0);
        (known,) = reg.rootStatus(kycA, KYC, bytes.concat(d(99), bytes1(0)));
        assertFalse(known, "49 bytes");
        (address att,,) = reg.commitmentInfo(kycA, KYC, bytes.concat(bytes32(0), bytes16(0)));
        assertEq(att, address(0));
        assertFalse(reg.isNullifierUsed(KYC, bytes.concat(bytes32(uint256(42)))));
    }

    /// Fuzz: the rule is exactly "48 bytes, not all zero, every limb < p".
    function testFuzz_digestLimbRule(bytes32 hi, bytes16 lo) public {
        bytes memory x = bytes.concat(hi, lo);
        bool ok = hi != bytes32(0) || lo != bytes16(0);
        for (uint256 i; i < 12; ++i) {
            if (_limb(x, i) >= P) ok = false;
        }
        vm.prank(kycA);
        if (!ok) vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.commit(KYC, _oneRaw(x), d(99));
    }

    function _limb(bytes memory x, uint256 i) internal pure returns (uint256 v) {
        for (uint256 j; j < 4; ++j) {
            v = (v << 8) | uint8(x[4 * i + j]);
        }
    }

    function _withLimb(bytes memory x, uint256 i, uint32 v) internal pure returns (bytes memory y) {
        y = bytes.concat(x);
        for (uint256 j; j < 4; ++j) {
            y[4 * i + j] = bytes1(uint8(v >> (8 * (3 - j))));
        }
    }

    /// INV-I4: a removed attestor's tree no longer admits mints.
    function test_consumeMint_removedAttestor_reverts() public {
        _gov(abi.encodeCall(AttestorRegistry.removeAttestor, (kycA)));
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotActiveAttestor.selector, kycA));
        reg.consumeMint(KYC, kycA, d(42));
    }

    /// INV-I4: an out-of-scope attestation cannot mint.
    function test_consumeMint_outOfScope_reverts() public {
        _gov(abi.encodeCall(AttestorRegistry.setMinter, (KYB, minter)));
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.OutOfScope.selector, kycA, KYB));
        reg.consumeMint(KYB, kycA, d(42));
    }

    /// INV-I5: mints per attestor per epoch <= cap; the counter resets at the next epoch.
    function test_consumeMint_capPerEpoch() public {
        _mint(1);
        _mint(2);
        _mint(3);
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.MintCapReached.selector, kycA));
        reg.consumeMint(KYC, kycA, d(4));
        assertEq(reg.mintsThisEpoch(kycA), 3);

        vm.warp((block.timestamp / EPOCH + 1) * EPOCH);
        assertEq(reg.mintsThisEpoch(kycA), 0);
        _mint(4);
        assertEq(reg.mintsThisEpoch(kycA), 1);
    }

    function test_consumeMint_capLoweredMidEpoch_applies() public {
        _mint(1);
        _mint(2);
        _gov(abi.encodeCall(AttestorRegistry.setMintCap, (kycA, 2)));
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.MintCapReached.selector, kycA));
        reg.consumeMint(KYC, kycA, d(3));
    }

    function test_constructor_validates() public {
        vm.expectRevert(AttestorRegistry.InvalidEpoch.selector);
        _newRegistry(0, MAX_MINT_CAP, MAX_GOV_CAP_BPS);
        vm.expectRevert(AttestorRegistry.InvalidMintCap.selector);
        _newRegistry(EPOCH, 0, MAX_GOV_CAP_BPS);
        vm.expectRevert(AttestorRegistry.InvalidGovCap.selector);
        _newRegistry(EPOCH, MAX_MINT_CAP, 10_001);
    }

    /// owner 2026-11-30 06:45Z: epoch 3,600 s, mint cap <= 500 per epoch, governance share cap
    /// <= 3,300 bps; governance can set lower values but never exceed the bounds.
    function test_ownerBounds_0645Z() public {
        assertEq(reg.mintEpochSeconds(), 3600);
        assertEq(reg.maxMintCap(), 500);
        assertEq(reg.maxGovCapBps(), 3300);
                _gov(abi.encodeCall(AttestorRegistry.setMintCap, (kycA, 500)));
        _gov(abi.encodeCall(AttestorRegistry.setGovCapBps, (kycA, 3300)));
        vm.expectRevert(AttestorRegistry.InvalidMintCap.selector);
        _gov(abi.encodeCall(AttestorRegistry.setMintCap, (kycA, 501)));
        vm.expectRevert(AttestorRegistry.InvalidGovCap.selector);
        _gov(abi.encodeCall(AttestorRegistry.setGovCapBps, (kycA, 3301)));
        _gov(abi.encodeCall(AttestorRegistry.setMintCap, (kycA, 10)));
        _gov(abi.encodeCall(AttestorRegistry.setGovCapBps, (kycA, 1000)));
        assertEq(reg.mintCap(kycA), 10);
        assertEq(reg.govCapBps(kycA), 1000);
    }

    /// 500 mints fit in one 3,600 s epoch; the 501st waits for the next epoch.
    function test_ownerCap_500PerHourEpoch() public {
        _gov(abi.encodeCall(AttestorRegistry.setMintCap, (kycA, 500)));
        vm.warp((block.timestamp / EPOCH) * EPOCH); // start of an epoch
        for (uint256 n = 1; n <= 500; ++n) {
            vm.prank(minter);
            reg.consumeMint(KYC, kycA, d(n));
        }
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.MintCapReached.selector, kycA));
        reg.consumeMint(KYC, kycA, d(501));
        vm.warp(block.timestamp + EPOCH);
        vm.prank(minter);
        reg.consumeMint(KYC, kycA, d(501));
    }

    function test_implementsRootSource() public view {
        IMembershipRootSource src = IMembershipRootSource(address(reg));
        assertTrue(src.hasScope(kycA, KYC));
        assertEq(src.lastRevocationAt(kycA, KYC), 0);
    }

    // ── A2C-06: governance setters only inside a passed Attestor-class proposal ──

    /// The governor calling outside an execution, or while executing a General or Parameter
    /// proposal, is refused: a General (open ballot) proposal cannot add attestors, raise caps or
    /// change the minter.
    function test_A2C06_settersRequireAttestorClass() public {
        bytes memory add_ = abi.encodeCall(AttestorRegistry.addAttestor, (address(0xC3), KYC, 1, 100));
        vm.prank(address(gov));
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotAttestorClass.selector, address(gov)));
        reg.addAttestor(address(0xC3), KYC, 1, 100);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotAttestorClass.selector, address(gov)));
        gov.exec(0, address(reg), add_); // General
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotAttestorClass.selector, address(gov)));
        gov.exec(1, address(reg), add_); // Parameter
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotAttestorClass.selector, address(gov)));
        gov.exec(0, address(reg), abi.encodeCall(AttestorRegistry.setMinter, (KYC, stranger)));
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotAttestorClass.selector, address(gov)));
        gov.exec(0, address(reg), abi.encodeCall(AttestorRegistry.setMintCap, (kycA, 500)));
        gov.exec(ATTESTOR_CLASS, address(reg), add_);
        assertTrue(reg.isActive(address(0xC3)));
    }

    /// Block 0 needs attestors before any vote can pass: the constructor seeds them, within the
    /// same bounds.
    function test_A2C06_constructorSeedsGenesisAttestors() public {
        AttestorRegistry.InitialAttestor[] memory init = new AttestorRegistry.InitialAttestor[](2);
        init[0] = AttestorRegistry.InitialAttestor(kycA, KYC, 500, 3300);
        init[1] = AttestorRegistry.InitialAttestor(kybB, KYB, 10, 0);
        AttestorRegistry.Bounds memory bnd = AttestorRegistry.Bounds({
            guardian: guardian,
            mintEpochSeconds: EPOCH,
            maxMintCap: MAX_MINT_CAP,
            maxGovCapBps: MAX_GOV_CAP_BPS
        });
        AttestorRegistry r = new AttestorRegistry(address(this), bnd, init);
        assertTrue(r.isActive(kycA));
        assertEq(r.mintCap(kycA), 500);
        assertEq(r.govCapBps(kycA), 3300);
        init[1] = AttestorRegistry.InitialAttestor(kybB, KYB, 501, 0);
        vm.expectRevert(AttestorRegistry.InvalidMintCap.selector);
        new AttestorRegistry(address(this), bnd, init);
        vm.expectRevert(AttestorRegistry.ZeroAddress.selector);
        new AttestorRegistry(address(0), bnd, new AttestorRegistry.InitialAttestor[](0));
    }

    // ── block-0 deploy method: one-shot binds by the ceremonyDeployer, then seal ──

    function test_bind_onlyCeremonyDeployerOnceThenSeal() public {
        AttestorRegistry r = _unsealedRegistry(EPOCH, MAX_MINT_CAP, MAX_GOV_CAP_BPS);
        assertEq(r.ceremonyDeployer(), address(this));
        assertFalse(r.isSealed());
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotCeremonyDeployer.selector, stranger));
        r.bindGovernor(address(gov));
        // seal needs every bind
        vm.expectRevert(AttestorRegistry.BindMissing.selector);
        r.seal();
        r.bindGovernor(address(gov));
        vm.expectRevert(AttestorRegistry.AlreadyBound.selector);
        r.bindGovernor(stranger);
        r.bindSunset(address(sunset));
        vm.expectRevert(AttestorRegistry.AlreadyBound.selector);
        r.bindSunset(stranger);
        vm.expectRevert(AttestorRegistry.BindMissing.selector);
        r.seal();
        vm.expectRevert(AttestorRegistry.ZeroAddress.selector);
        r.bindMinter(address(0));
        r.bindMinter(minter);
        vm.expectRevert(AttestorRegistry.BindMissing.selector); // bindPause is required too
        r.seal();
        vm.expectRevert(AttestorRegistry.ZeroAddress.selector);
        r.bindPause(IPausable(address(0)));
        r.bindPause(pauseIface);
        vm.expectRevert(AttestorRegistry.AlreadyBound.selector);
        r.bindPause(pauseIface);
        r.seal();
        assertEq(address(r.pause()), address(pauseIface));
        assertTrue(r.isSealed());
        assertEq(address(r.governor()), address(gov));
        assertEq(address(r.sunset()), address(sunset));
        assertEq(r.minterOf(KYC), minter);
        // after the seal the deployer has no power at all
        vm.expectRevert(AttestorRegistry.Sealed.selector);
        r.seal();
        vm.expectRevert(AttestorRegistry.Sealed.selector);
        r.bindMinter(stranger);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotAttestorClass.selector, address(this)));
        r.addAttestor(stranger, KYC, 1, 1);
    }

    /// Before the seal the governed surface is closed (no setters, no freeze), not open.
    function test_beforeSeal_setterAndFreezeRefused() public {
        AttestorRegistry r = _unsealedRegistry(EPOCH, MAX_MINT_CAP, MAX_GOV_CAP_BPS);
        r.bindGovernor(address(gov));
        vm.expectRevert(AttestorRegistry.NotSealed.selector);
        gov.exec(2, address(r), abi.encodeCall(AttestorRegistry.addAttestor, (stranger, KYC, 1, 1)));
        vm.prank(guardian);
        vm.expectRevert(AttestorRegistry.NotSealed.selector);
        r.freezeAttestor(kycA);
    }

    // ── A2C-07: guardian freeze until the sunset; revocations then only through revokeFor ──

    function test_A2C07_guardianFreezesAttestorImmediately() public {
        _commit(kycA, KYC, 7, 99);
        _commit(kycA, KYC, 8, 100);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotGuardian.selector, stranger));
        reg.freezeAttestor(kycA);
        vm.prank(guardian);
        reg.freezeAttestor(kycA);
        assertTrue(reg.isFrozen(kycA));
        assertFalse(reg.hasScope(kycA, KYC)); // the verifier refuses its roots at once
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.AttestorFrozen.selector, kycA));
        reg.commit(KYC, _one(9), d(101));
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.AttestorFrozen.selector, kycA));
        reg.consumeMint(KYC, kycA, d(42));
        // a frozen attestor's key cannot revoke; an Attestor-class proposal revokes for it
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.AttestorFrozen.selector, kycA));
        reg.revoke(KYC, _one(7), d(555));
        _gov(abi.encodeCall(AttestorRegistry.revokeFor, (kycA, KYC, _one(7), d(555))));
        assertEq(reg.lastRevocationAt(kycA, KYC), block.timestamp);
        // only an Attestor-class proposal lifts the freeze
        vm.prank(guardian);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotAttestorClass.selector, guardian));
        reg.unfreezeAttestor(kycA);
        _gov(abi.encodeCall(AttestorRegistry.unfreezeAttestor, (kycA)));
        assertFalse(reg.isFrozen(kycA));
        assertTrue(reg.hasScope(kycA, KYC));
    }

    function test_A2C07_freezeExpiresAtSunset() public {
        sunset.end();
        vm.prank(guardian);
        vm.expectRevert(AttestorRegistry.GuardianExpired.selector);
        reg.freezeAttestor(kycA);
    }

    /// RED TEST (TOK-REV-6/9 P2 on #521; TOK1B lead decision 2026-11-30): a removed attestor's key
    /// can no longer revoke. Removal answers a compromised key, which could otherwise zero every
    /// leaf and reset every member's payout clock. Governance revokes for it instead.
    function test_removedAttestorCannotRevoke_governanceCan() public {
        _commit(kycA, KYC, 7, 99);
        _commit(kycA, KYC, 8, 100);
        _gov(abi.encodeCall(AttestorRegistry.removeAttestor, (kycA)));
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotActiveAttestor.selector, kycA));
        reg.revoke(KYC, _one(7), d(555));
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotActiveAttestor.selector, kycA));
        reg.commit(KYC, _one(9), d(101));
        // only an Attestor-class proposal revokes on its behalf
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NotAttestorClass.selector, stranger));
        reg.revokeFor(kycA, KYC, _one(7), d(555));
        _gov(abi.encodeCall(AttestorRegistry.revokeFor, (kycA, KYC, _one(7), d(555))));
        (,, bool revoked) = reg.commitmentInfo(kycA, KYC, k(7));
        assertTrue(revoked);
        assertEq(reg.commitmentRoot(kycA, KYC), k(555));
    }

    /// RED TEST (same finding): a guardian-frozen attestor's key cannot revoke either.
    function test_frozenAttestorCannotRevoke() public {
        _commit(kycA, KYC, 7, 99);
        vm.prank(guardian);
        reg.freezeAttestor(kycA);
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.AttestorFrozen.selector, kycA));
        reg.revoke(KYC, _one(7), d(555));
        assertEq(reg.lastRevocationAt(kycA, KYC), 0, "no payout clock reset");
    }

    /// RED TEST (TOK-REV-9 P3, A2K-06): revoking the last live leaf empties the tree. The root
    /// becomes 0, the old root is superseded, and root 0 is never a known (provable) root.
    function test_revokingTheLastLeafEmptiesTheTree() public {
        _commit(kycA, KYC, 7, 99);
        vm.prank(kycA);
        reg.revoke(KYC, _one(7), d(0));
        assertEq(reg.commitmentRoot(kycA, KYC), d(0), "the empty tree reads as the zero digest");
        (bool known0,) = reg.rootStatus(kycA, KYC, k(0));
        assertFalse(known0, "the empty root is never provable");
        (bool known99, uint64 sup) = reg.rootStatus(kycA, KYC, k(99));
        assertTrue(known99);
        assertEq(sup, uint64(block.timestamp), "the last root is superseded");
    }

    /// A caller cannot advertise a known nonzero root after revoking the final live leaf.
    function test_revokingTheLastLeafRejectsNonzeroRoot() public {
        _commit(kycA, KYC, 7, 99);
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NonzeroEmptyRoot.selector, k(555)));
        reg.revoke(KYC, _one(7), d(555));
        assertEq(reg.commitmentRoot(kycA, KYC), k(99), "failed revoke leaves the prior root");
        (bool known555,) = reg.rootStatus(kycA, KYC, k(555));
        assertFalse(known555, "an empty tree cannot advertise a known root");
    }

    /// Root 0 is refused while any leaf is still live.
    function test_zeroRootRefusedWhileLeavesRemain() public {
        _commit(kycA, KYC, 7, 99);
        _commit(kycA, KYC, 8, 100);
        vm.prank(kycA);
        vm.expectRevert(AttestorRegistry.InvalidFieldElement.selector);
        reg.revoke(KYC, _one(7), d(0));
    }

    // ── named pause (A2C-08, IPausable #564): commit is AttestorRegistry's named function ──

    function test_commit_isNamedPauseTarget() public {
        assertPauseBlocks(address(reg), kycA, abi.encodeCall(AttestorRegistry.commit, (KYC, _one(7), d(99))));
        // unpaused it commits
        _commit(kycA, KYC, 7, 99);
        assertEq(reg.commitmentRoot(kycA, KYC), k(99));
    }

    /// Only commit is named: revocations and mints still work while the registry is paused.
    function test_pause_doesNotBlockRevokeOrMint() public {
        _commit(kycA, KYC, 7, 99);
        _commit(kycA, KYC, 8, 100);
        pauseSwitch.set(address(reg), true);
        vm.prank(kycA);
        reg.revoke(KYC, _one(7), d(555));
        vm.prank(minter);
        reg.consumeMint(KYC, kycA, d(42));
        assertTrue(reg.isNullifierUsed(KYC, k(42)));
    }

    function test_commit_beforeSeal_reverts() public {
        AttestorRegistry.InitialAttestor[] memory init = new AttestorRegistry.InitialAttestor[](1);
        init[0] = AttestorRegistry.InitialAttestor(kycA, KYC, 3, 3300);
        AttestorRegistry r = new AttestorRegistry(
            address(this),
            AttestorRegistry.Bounds({guardian: guardian, mintEpochSeconds: EPOCH, maxMintCap: MAX_MINT_CAP, maxGovCapBps: MAX_GOV_CAP_BPS}),
            init
        );
        vm.prank(kycA);
        vm.expectRevert(AttestorRegistry.NotSealed.selector);
        r.commit(KYC, _one(7), d(99));
    }

    // ── govCapBpsAt: the INV-I8 cap as of time t (for countedForAttestorVoteAt, #567) ──

    function test_govCapBpsAt_history() public {
        uint64 t0 = uint64(block.timestamp);
        assertEq(reg.govCapBpsAt(kycA, t0), 3300);
        assertEq(reg.govCapBpsAt(kycA, t0 - 1), 0); // not yet an attestor
        vm.warp(t0 + 100);
        _gov(abi.encodeCall(AttestorRegistry.setGovCapBps, (kycA, uint16(1000))));
        vm.warp(t0 + 200);
        _gov(abi.encodeCall(AttestorRegistry.removeAttestor, (kycA)));
        vm.warp(t0 + 300);
        _gov(abi.encodeCall(AttestorRegistry.addAttestor, (kycA, KYC, uint32(3), uint16(2000))));
        assertEq(reg.govCapBpsAt(kycA, t0 + 99), 3300);
        assertEq(reg.govCapBpsAt(kycA, t0 + 100), 1000);
        assertEq(reg.govCapBpsAt(kycA, t0 + 299), 1000);
        assertEq(reg.govCapBpsAt(kycA, t0 + 300), 2000);
        assertEq(reg.govCapBpsAt(kycA, type(uint64).max), reg.govCapBps(kycA));
    }

    // ── fuzz ───────────────────────────────────────────────────────────

    /// Maps any word to a valid packed digest: each limb reduced mod p, never all-zero.
    function _digest(uint256 x) internal pure returns (uint256 d) {
        for (uint256 i; i < 8; ++i) {
            d |= (((x >> (32 * i)) & 0xffffffff) % P) << (32 * i);
        }
        if (d == 0) d = 1;
    }

    /// INV-I3 for any nullifier: the second consume always reverts.
    function testFuzz_nullifierSecondUseAlwaysReverts(uint256 n) public {
        n = _digest(n);
        _mint(n);
        vm.prank(minter);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.NullifierUsed.selector, k(n)));
        reg.consumeMint(KYC, kycA, d(n));
    }

    /// INV-I4 for any scope value: a KYC-only attestor commits only in KYC.
    function testFuzz_commitOnlyInScope(uint8 scope) public {
        vm.assume(scope != KYC);
        vm.prank(kycA);
        vm.expectRevert();
        reg.commit(scope, _one(7), d(99));
    }

    /// No rollback for any root sequence: every posted root is refused a second time.
    function testFuzz_rootNeverReposted(uint256 r1, uint256 r2) public {
        r1 = _digest(r1);
        r2 = _digest(r2);
        vm.assume(r1 != r2);
        _commit(kycA, KYC, 7, r1);
        _commit(kycA, KYC, 8, r2);
        vm.prank(kycA);
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.RootAlreadyUsed.selector, k(r1)));
        reg.commit(KYC, _one(9), d(r1));
    }
}
