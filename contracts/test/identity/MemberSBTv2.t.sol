// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {AttestorRegistry} from "../../src/identity/AttestorRegistry.sol";
import {MemberSBTv2} from "../../src/identity/MemberSBTv2.sol";
import {CitrateMembershipVerifier} from "../../src/identity/zk/CitrateMembershipVerifier.sol";
import {NonRevocationReproof} from "../../src/identity/zk/NonRevocationReproof.sol";
import {ISbtElectorate} from "../../src/governance/ISbtElectorate.sol";
import {SignalBoundSemaphoreVerifier} from "./fixtures/SignalBoundSemaphoreVerifier.sol";
import {IPausable} from "../../src/governance/IPausable.sol";
import {InitialAdmin} from "../../src/lib/InitialAdmin.sol";
import {PauseSwitch} from "../helpers/PauseSwitch.sol";
import {ClassGovernorHarness, SunsetHarness} from "./fixtures/ClassGovernorHarness.sol";

/// @notice TOK1B ID-S3 I3-3. BDD planset 04 F2; invariants INV-I1..I6, INV-I8; ISbtElectorate
///         (TOK-GOV, chain#514) conformance; X5 chain-side ABI (codex/LOG.md). Runs the REAL
///         CitrateMembershipVerifier (chain#525) and NonRevocationReproof (chain#529); only the
///         Groth16 pairing check underneath is a test fixture.
contract MemberSBTv2Test is Test {
    AttestorRegistry internal reg;
    MemberSBTv2 internal sbt;
    CitrateMembershipVerifier internal ver;
    SignalBoundSemaphoreVerifier internal sem;
    ClassGovernorHarness internal regGov; // SbtGovernor stand-in for the registry (Attestor class)

    address internal gov = address(0x60F);
    address internal kycA = address(0xA1);
    address internal kycC = address(0xC3);
    address internal kybB = address(0xB2);
    address internal slasher = address(0x51A5);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);
    address internal stranger = address(0xBAD);

    uint64 internal constant WINDOW = 30 days;
    uint64 internal constant GRACE = 1 hours;
    uint64 internal constant T0 = 1_800_000_000;
    uint256 internal constant ROOT = 99;
    uint256 internal constant N_ALICE = 4242;
    uint256 internal constant N_BOB = 5151;
    uint256 internal constant DEPTH = 20;
    uint256 internal constant FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    function setUp() public {
        vm.warp(T0);
        regGov = new ClassGovernorHarness();
        AttestorRegistry.InitialAttestor[] memory init = new AttestorRegistry.InitialAttestor[](3);
        init[0] = AttestorRegistry.InitialAttestor(kycA, 1, 100, 3300);
        init[1] = AttestorRegistry.InitialAttestor(kycC, 1, 100, 2500);
        init[2] = AttestorRegistry.InitialAttestor(kybB, 2, 100, 3300);
        reg = new AttestorRegistry(
            address(this), // ceremonyDeployer (block-0 deploy method)
            AttestorRegistry.Bounds({
                guardian: address(0x6A7D),
                mintEpochSeconds: 3600, // owner 2026-11-30 06:45Z
                maxMintCap: 500,
                maxGovCapBps: 3300
            }),
            init
        );
        sem = new SignalBoundSemaphoreVerifier();
        ver = new CitrateMembershipVerifier(sem, reg, GRACE);
        sbt = new MemberSBTv2(reg, ver, address(this), WINDOW, slasher);
        reg.bindGovernor(address(regGov));
        reg.bindSunset(address(new SunsetHarness()));
        reg.bindMinter(address(sbt));
        reg.bindPause(IPausable(address(new PauseSwitch())));
        reg.seal();
        sbt.bindGovernor(gov);
        sbt.seal();
        _commit(kycA, 7, ROOT);
        _commit(kycC, 8, ROOT + 1);
    }

    // ── helpers ────────────────────────────────────────────────────────

    function _commit(address att, uint256 c, uint256 root) internal {
        uint256[] memory a = new uint256[](1);
        a[0] = c;
        vm.prank(att);
        reg.commit(1, a, root);
    }

    function _h(uint256 x) internal pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(x))) >> 8;
    }

    function _proofMsg(uint256 root, uint256 n, uint256 message)
        internal
        view
        returns (CitrateMembershipVerifier.MembershipProof memory p)
    {
        p.merkleTreeDepth = DEPTH;
        p.merkleTreeRoot = root;
        p.nullifier = n;
        p.scope = ver.sbtScope();
        p.points[0] = sem.expected([root, n, _h(message), _h(p.scope)], DEPTH);
    }

    function _proof(address to, uint256 root, uint256 n)
        internal
        view
        returns (CitrateMembershipVerifier.MembershipProof memory)
    {
        return _proofMsg(root, n, ver.mintMessage(address(sbt), to));
    }

    function _mint(address to, address att, uint256 root, uint256 n) internal returns (uint256) {
        CitrateMembershipVerifier.MembershipProof memory p = _proof(to, root, n);
        return sbt.mint(att, p, to);
    }

    /// Prepares the mint arguments first, then arms expectRevert for the mint call itself.
    function _expectMintRevert(bytes memory err, address to, address att, uint256 root, uint256 n) internal {
        CitrateMembershipVerifier.MembershipProof memory p = _proof(to, root, n);
        vm.expectRevert(err);
        sbt.mint(att, p, to);
    }

    function _mintAlice() internal returns (uint256) {
        return _mint(alice, kycA, ROOT, N_ALICE);
    }

    // ── constants and construction ─────────────────────────────────────

    function test_constants() public view {
        assertEq(sbt.SCOPE(), 1);
        assertEq(sbt.revocationLimit(), WINDOW);
        assertEq(sbt.credScope(), 1);
        assertEq(address(sbt.registry()), address(reg));
        assertEq(address(sbt.membershipVerifier()), address(ver));
        assertEq(address(sbt.attestationRoots()), address(reg));
        assertEq(sbt.slasher(), slasher);
    }

    function test_constructor_validates() public {
        vm.expectRevert(MemberSBTv2.ZeroAddress.selector);
        new MemberSBTv2(AttestorRegistry(address(0)), ver, gov, WINDOW, slasher);
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.RevocationLimitOutOfBounds.selector, uint64(0)));
        new MemberSBTv2(reg, ver, gov, 0, slasher);
        vm.expectRevert(MemberSBTv2.ZeroAddress.selector);
        new MemberSBTv2(reg, ver, address(0), WINDOW, slasher);
    }

    // ── BDD F2: member mints with a zero-knowledge proof ───────────────

    function test_mint_byProof_mintsSequentialToken() public {
        vm.prank(stranger); // permissionless and relayable: the proof's message binds the recipient
        uint256 id = _mintAlice();
        assertEq(id, 1);
        assertEq(sbt.ownerOf(1), alice);
        assertEq(sbt.balanceOf(alice), 1);
        assertTrue(sbt.isLive(1));
        assertTrue(sbt.isActive(1));
        assertTrue(sbt.isAttested(1));
        assertEq(sbt.statusOf(1), 1);
        assertEq(sbt.mintedAt(1), T0);
        assertEq(sbt.attestedAt(1), T0);
        assertEq(sbt.attestedUntil(1), T0 + WINDOW);
        assertEq(sbt.mintAttestorOf(1), kycA);
        assertEq(sbt.attestorOf(1), kycA);
        assertEq(sbt.tokenOfNullifier(N_ALICE), 1);
        assertEq(sbt.liveCount(), 1);
        assertEq(sbt.liveByAttestor(kycA), 1);
        assertEq(sbt.totalMinted(), 1);
        assertTrue(sbt.locked(1));
        assertTrue(reg.isNullifierUsed(1, N_ALICE));
        (uint256 tid, uint8 st, uint64 until) = sbt.memberOf(alice);
        assertEq(tid, 1);
        assertEq(st, 1);
        assertEq(until, T0 + WINDOW);
        assertEq(_mint(bob, kycC, ROOT + 1, N_BOB), 2);
    }

    function test_mint_emitsLockedAndMinted() public {
        vm.expectEmit(true, true, true, true, address(sbt));
        emit MemberSBTv2.Locked(1);
        vm.expectEmit(true, true, true, true, address(sbt));
        emit MemberSBTv2.Minted(1, alice, kycA, N_ALICE);
        _mintAlice();
    }

    /// BDD F2 "A second SBT for the same person is refused"; INV-I2, INV-I3.
    function test_mint_sameNullifier_reverts() public {
        _mintAlice();
        _expectMintRevert(abi.encodeWithSelector(AttestorRegistry.NullifierUsed.selector, N_ALICE), bob, kycA, ROOT, N_ALICE);
    }

    /// The same person's credential at a second attestor shares the nullifier: still refused.
    function test_mint_sameNullifierOtherAttestor_reverts() public {
        _mintAlice();
        _expectMintRevert(abi.encodeWithSelector(AttestorRegistry.NullifierUsed.selector, N_ALICE), bob, kycC, ROOT + 1, N_ALICE);
    }

    function test_mint_badProof_reverts() public {
        CitrateMembershipVerifier.MembershipProof memory p = _proof(alice, ROOT, N_ALICE);
        p.points[0] ^= 1;
        vm.expectRevert(CitrateMembershipVerifier.InvalidProof.selector);
        sbt.mint(kycA, p, alice);
    }

    /// Front-running: a proof built for Alice cannot mint to anyone else.
    function test_mint_proofBoundToRecipient() public {
        CitrateMembershipVerifier.MembershipProof memory p = _proof(alice, ROOT, N_ALICE);
        vm.expectRevert(CitrateMembershipVerifier.InvalidProof.selector);
        sbt.mint(kycA, p, stranger);
    }

    /// The nullifier the registry burns is the one the proof covers.
    function test_mint_proofBoundToNullifier() public {
        CitrateMembershipVerifier.MembershipProof memory p = _proof(alice, ROOT, N_ALICE);
        p.nullifier = N_ALICE + 1;
        vm.expectRevert(CitrateMembershipVerifier.InvalidProof.selector);
        sbt.mint(kycA, p, alice);
    }

    /// A re-proof message cannot mint (message domains differ).
    function test_mint_reproofMessageCannotMint() public {
        CitrateMembershipVerifier.MembershipProof memory p =
            _proofMsg(ROOT, N_ALICE, ver.reproofMessage(address(sbt), 1, 0));
        vm.expectRevert(CitrateMembershipVerifier.InvalidProof.selector);
        sbt.mint(kycA, p, alice);
    }

    function test_mint_unknownRoot_reverts() public {
        CitrateMembershipVerifier.MembershipProof memory p = _proof(alice, 12345, N_ALICE);
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.UnknownRoot.selector, uint256(12345)));
        sbt.mint(kycA, p, alice);
    }

    /// A credential revoked before the mint: its old root is superseded; past the grace window
    /// the proof is refused (Semaphore model, chain#525).
    function test_mint_revokedCredentialAfterGrace_reverts() public {
        uint256[] memory a = new uint256[](1);
        a[0] = 7;
        vm.prank(kycA);
        reg.revoke(1, a, 0); // at T0; the only leaf goes, so the empty root 0 (#604 NonzeroEmptyRoot)
        vm.warp(T0 + GRACE);
        CitrateMembershipVerifier.MembershipProof memory p = _proof(alice, ROOT, N_ALICE);
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.RootExpired.selector, ROOT, T0));
        sbt.mint(kycA, p, alice);
    }

    /// Within the grace window a superseded root is accepted and the attestation is dated at
    /// the supersession time.
    function test_mint_supersededRootWithinGrace_datesAttestation() public {
        _commit(kycA, 70, ROOT + 7); // supersedes ROOT at T0
        vm.warp(T0 + 10 minutes);
        _mintAlice();
        assertEq(sbt.attestedAt(1), T0);
        assertEq(sbt.attestedUntil(1), T0 + WINDOW);
    }

    /// BDD F2 "An attestor acts only within its scope": a KYB attestor cannot back a member mint.
    function test_mint_outOfScopeAttestor_reverts() public {
        CitrateMembershipVerifier.MembershipProof memory p = _proof(alice, ROOT, N_ALICE);
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.AttestorNotInScope.selector, kybB, uint8(1)));
        sbt.mint(kybB, p, alice);
    }

    function test_mint_wrongScopeOrDepth_reverts() public {
        CitrateMembershipVerifier.MembershipProof memory p = _proof(alice, ROOT, N_ALICE);
        p.scope = 1;
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.WrongScope.selector, uint256(1)));
        sbt.mint(kycA, p, alice);
        p = _proof(alice, ROOT, N_ALICE);
        p.merkleTreeDepth = 33;
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.DepthNotSupported.selector, uint256(33)));
        sbt.mint(kycA, p, alice);
    }

    function test_mint_zeroRecipient_reverts() public {
        CitrateMembershipVerifier.MembershipProof memory p = _proof(address(0), ROOT, N_ALICE);
        vm.expectRevert(MemberSBTv2.ZeroAddress.selector);
        sbt.mint(kycA, p, address(0));
    }

    /// One token per wallet: a second person's proof cannot pile a second vote into one wallet.
    function test_mint_walletAlreadyHolds_reverts() public {
        _mintAlice();
        _expectMintRevert(abi.encodeWithSelector(MemberSBTv2.WalletHasToken.selector, alice), alice, kycC, ROOT + 1, N_BOB);
    }

    function test_mint_capReached_reverts() public {
        regGov.exec(2, address(reg), abi.encodeCall(AttestorRegistry.setMintCap, (kycA, uint32(1))));
        _mintAlice();
        _expectMintRevert(abi.encodeWithSelector(AttestorRegistry.MintCapReached.selector, kycA), bob, kycA, ROOT, N_BOB);
    }

    // ── BDD F2: the SBT cannot be transferred (INV-I6) ─────────────────

    function test_soulbound_everyTransferPathReverts() public {
        _mintAlice();
        vm.startPrank(alice);
        vm.expectRevert(MemberSBTv2.Soulbound.selector);
        sbt.transferFrom(alice, bob, 1);
        vm.expectRevert(MemberSBTv2.Soulbound.selector);
        sbt.safeTransferFrom(alice, bob, 1);
        vm.expectRevert(MemberSBTv2.Soulbound.selector);
        sbt.safeTransferFrom(alice, bob, 1, "");
        vm.expectRevert(MemberSBTv2.Soulbound.selector);
        sbt.approve(bob, 1);
        vm.expectRevert(MemberSBTv2.Soulbound.selector);
        sbt.setApprovalForAll(bob, true);
        vm.stopPrank();
        assertEq(sbt.ownerOf(1), alice);
        assertEq(sbt.getApproved(1), address(0));
        assertFalse(sbt.isApprovedForAll(alice, bob));
    }

    function testFuzz_soulbound(address to) public {
        vm.assume(to != address(0) && to != alice);
        _mintAlice();
        vm.prank(alice);
        vm.expectRevert(MemberSBTv2.Soulbound.selector);
        sbt.transferFrom(alice, to, 1);
        assertEq(sbt.ownerOf(1), alice);
    }

    // ── powers (TOK-REV-1 #530 P1; paper G.7) ──────────────────────────

    /// Governance has no revoke and cannot replace the verifier: the selectors do not exist.
    function test_noGovernanceRevokeOrVerifierSwap() public {
        _mintAlice();
        vm.startPrank(gov);
        (bool okRevoke,) = address(sbt).call(abi.encodeWithSignature("revoke(uint256)", uint256(1)));
        (bool okVer,) = address(sbt).call(abi.encodeWithSignature("setVerifier(address)", address(0xFEED)));
        (bool okQ,) = address(sbt).call(abi.encodeWithSignature("quarantine(uint256)", uint256(1)));
        vm.stopPrank();
        assertFalse(okRevoke);
        assertFalse(okVer);
        assertFalse(okQ);
        assertTrue(sbt.isLive(1));
    }

    /// Only the slasher suspends; governance cannot.
    function test_suspend_onlySlasher() public {
        _mintAlice();
        vm.prank(gov);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.NotSlasher.selector, gov));
        sbt.suspend(1);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.NotSlasher.selector, stranger));
        sbt.suspend(1);

        vm.prank(slasher);
        sbt.suspend(1);
        assertFalse(sbt.isLive(1));
        assertEq(sbt.statusOf(1), 2);
        assertEq(sbt.liveCount(), 0);
        assertEq(sbt.liveByAttestor(kycA), 0);
        assertEq(sbt.ownerOf(1), alice); // still held, never burned
    }

    function test_unsuspend_bySlasherOrGovernance() public {
        _mintAlice();
        vm.prank(slasher);
        sbt.suspend(1);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.NotStatusAuthority.selector, stranger));
        sbt.unsuspend(1);
        vm.prank(gov);
        sbt.unsuspend(1);
        assertTrue(sbt.isLive(1));
        assertEq(sbt.liveCount(), 1);
        vm.prank(slasher);
        sbt.suspend(1);
        vm.prank(slasher);
        sbt.unsuspend(1);
        assertTrue(sbt.isLive(1));
    }

    function test_suspend_wrongState_reverts() public {
        _mintAlice();
        vm.startPrank(slasher);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.BadStatus.selector, uint256(2), uint8(0)));
        sbt.suspend(2);
        sbt.suspend(1);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.BadStatus.selector, uint256(1), uint8(2)));
        sbt.suspend(1);
        vm.stopPrank();
        vm.prank(gov);
        sbt.unsuspend(1);
        vm.prank(gov);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.BadStatus.selector, uint256(1), uint8(1)));
        sbt.unsuspend(1);
    }

    /// TOK-REV-1 #530 P2: the slasher is fixed at construction; governance cannot bind or
    /// change one, so it can never suspend through a slasher it controls.
    function test_slasher_immutable_noGovernanceBind() public {
        vm.expectRevert(MemberSBTv2.ZeroAddress.selector);
        new MemberSBTv2(reg, ver, gov, WINDOW, address(0));
        vm.prank(gov);
        (bool ok,) = address(sbt).call(abi.encodeWithSignature("bindSlasher(address)", stranger));
        assertFalse(ok);
        assertEq(sbt.slasher(), slasher);
    }

    // ── re-proof through NonRevocationReproof (I3-8, chain#529) ────────

    function test_reprove_extendsAttestation_andSuspendedCannotReprove() public {
        _mintAlice();
        vm.warp(T0 + 20 days);
        _commit(kycA, 71, ROOT + 9);
        CitrateMembershipVerifier.MembershipProof memory p =
            _proofMsg(ROOT + 9, N_ALICE, ver.reproofMessage(address(sbt), 1, sbt.reproofNonce(1)));
        vm.prank(stranger);
        sbt.reprove(1, p);
        assertEq(sbt.attestedUntil(1), T0 + 20 days + WINDOW);
        assertEq(sbt.mintAttestorOf(1), kycA);

        vm.prank(slasher);
        sbt.suspend(1);
        p = _proofMsg(ROOT + 9, N_ALICE, ver.reproofMessage(address(sbt), 1, sbt.reproofNonce(1)));
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.NotLive.selector, uint256(1)));
        sbt.reprove(1, p);
    }

    /// Credential revocation reaches the token through the lapse: weight and payouts stop.
    function test_lapse_afterWindow_notAttested() public {
        _mintAlice();
        vm.warp(T0 + WINDOW);
        assertFalse(sbt.isAttested(1));
        assertFalse(sbt.isPayoutEligible(1));
        (,, uint64 until) = sbt.memberOf(alice);
        assertEq(until, T0 + WINDOW);
    }

    // ── owner 2026-11-30 05:20Z: a lapsed token does not vote until it re-proves ──

    function _reproveNow(uint256 id, uint256 newRoot, uint256 n) internal {
        _commit(kycA, newRoot + 1000, newRoot); // a fresh current root for the bound attestor
        CitrateMembershipVerifier.MembershipProof memory p =
            _proofMsg(newRoot, n, ver.reproofMessage(address(sbt), id, sbt.reproofNonce(id)));
        sbt.reprove(id, p);
    }

    /// A lapsed token is out of the electorate of a new proposal (isLive, liveAt, liveCountAt).
    function test_lapse_excludedFromNewProposalElectorate() public {
        _mintAlice();
        _mint(bob, kycC, ROOT + 1, N_BOB);
        uint64 lapse = T0 + WINDOW;
        vm.warp(lapse + 1 days);
        // exact without a sync for the token itself
        assertFalse(sbt.isLive(1));
        assertFalse(sbt.liveAt(1, lapse + 1 days));
        // the count follows on the permissionless sync
        vm.prank(stranger);
        assertTrue(sbt.syncAttestation(1));
        assertEq(sbt.statusOf(1), sbt.STATUS_LAPSED());
        assertEq(sbt.liveCount(), 1); // bob lapses too but is not synced yet
        vm.prank(stranger);
        sbt.syncAttestation(2);
        uint64 snapshot = lapse + 1 days;
        vm.warp(snapshot + 1);
        assertEq(sbt.liveCountAt(snapshot), 0);
        assertFalse(sbt.liveAt(1, snapshot));
        assertFalse(sbt.liveAt(2, snapshot));
        assertEq(sbt.liveByAttestor(kycA), 0);
        // the history before the lapse is unchanged
        assertTrue(sbt.liveAt(1, T0 + 1 days));
        assertEq(sbt.liveCountAt(T0 + 1 days), 2);
    }

    /// It rejoins after a re-proof (re-proof is allowed while lapsed; sync brings it back).
    function test_lapse_rejoinsAfterReproof() public {
        _mintAlice();
        uint64 lapsedAt = T0 + WINDOW + 1 days;
        vm.warp(lapsedAt);
        sbt.syncAttestation(1);
        assertFalse(sbt.isLive(1));
        uint64 back = lapsedAt + 1 days;
        vm.warp(back);
        _reproveNow(1, ROOT + 50, N_ALICE);
        assertTrue(sbt.isAttested(1));
        assertTrue(sbt.isLive(1)); // the re-proof itself rejoins (A2C-15 hook)
        vm.prank(stranger);
        assertFalse(sbt.syncAttestation(1)); // nothing left to sync
        assertEq(sbt.statusOf(1), 1);
        assertEq(sbt.liveCount(), 1);
        assertEq(sbt.liveByAttestor(kycA), 1);
        assertTrue(sbt.liveAt(1, back));
        assertEq(sbt.liveCountAt(back), 1);
        assertEq(sbt.liveCountAt(lapsedAt), 0);
    }

    /// The sync is permissionless and idempotent; it never touches a suspended or unminted token.
    function test_sync_permissionlessAndIdempotent() public {
        _mintAlice();
        _mint(bob, kycC, ROOT + 1, N_BOB);
        // attested and active: nothing to do
        vm.prank(stranger);
        assertFalse(sbt.syncAttestation(1));
        assertEq(sbt.liveCount(), 2);
        vm.warp(T0 + WINDOW + 1);
        vm.prank(stranger);
        assertTrue(sbt.syncAttestation(1));
        vm.prank(address(0xF00));
        assertFalse(sbt.syncAttestation(1)); // second call: no change
        assertEq(sbt.liveCount(), 1);
        // suspended stays suspended; unminted is a no-op
        vm.prank(slasher);
        sbt.suspend(2);
        assertFalse(sbt.syncAttestation(2));
        assertEq(sbt.statusOf(2), 2);
        assertFalse(sbt.syncAttestation(99));
        assertEq(sbt.liveCount(), 0);
        // batch form, same rules
        uint256[] memory ids = new uint256[](3);
        (ids[0], ids[1], ids[2]) = (1, 2, 99);
        assertEq(sbt.syncAttestations(ids), 0);
    }

    /// Lifting a suspension of a token whose attestation lapsed meanwhile lands in Lapsed.
    function test_unsuspend_ofLapsedToken_landsLapsed() public {
        _mintAlice();
        vm.prank(slasher);
        sbt.suspend(1);
        vm.warp(T0 + WINDOW + 1);
        vm.prank(gov);
        sbt.unsuspend(1);
        assertEq(sbt.statusOf(1), sbt.STATUS_LAPSED());
        assertFalse(sbt.isLive(1));
        assertEq(sbt.liveCount(), 0);
    }

    // ── block-0 deploy method (lead 2026-11-30 ~09:00Z; TOK-REV-6) ──────

    function test_bindGovernor_onlyCeremonyDeployerOnceThenSeal() public {
        MemberSBTv2 fresh = new MemberSBTv2(reg, ver, address(this), WINDOW, slasher);
        assertEq(fresh.ceremonyDeployer(), address(this));
        assertFalse(fresh.isSealed());
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.NotCeremonyDeployer.selector, stranger));
        fresh.bindGovernor(gov);
        vm.expectRevert(MemberSBTv2.BindMissing.selector);
        fresh.seal();
        fresh.bindGovernor(gov);
        vm.expectRevert(MemberSBTv2.GovernanceAlreadyBound.selector);
        fresh.bindGovernor(stranger);
        fresh.seal();
        assertTrue(fresh.isSealed());
        assertEq(fresh.governance(), gov);
        vm.expectRevert(MemberSBTv2.Sealed.selector);
        fresh.seal();
        vm.expectRevert(MemberSBTv2.Sealed.selector);
        fresh.bindGovernor(stranger);
        // the deployer is not governance
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.NotStatusAuthority.selector, address(this)));
        fresh.unsuspend(1);
    }

    /// REVIEWER-2 P3 on #530: bindGovernor refuses the Arachnid factory and the ceremony
    /// deployer itself, like the other block-0 binds (InitialAdmin.check plus no overlap).
    function test_bindGovernor_refusesFactoryAndCeremonyDeployer() public {
        MemberSBTv2 fresh = new MemberSBTv2(reg, ver, address(this), WINDOW, slasher);
        vm.expectRevert(MemberSBTv2.ZeroAddress.selector);
        fresh.bindGovernor(address(0));
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        fresh.bindGovernor(InitialAdmin.CREATE2_FACTORY);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.GovernanceIsCeremonyDeployer.selector, address(this)));
        fresh.bindGovernor(address(this));
        assertEq(fresh.governance(), address(0), "nothing bound");
        fresh.bindGovernor(gov);
        assertEq(fresh.governance(), gov);
    }

    function test_mint_beforeSeal_reverts() public {
        MemberSBTv2 fresh = new MemberSBTv2(reg, ver, address(this), WINDOW, slasher);
        CitrateMembershipVerifier.MembershipProof memory p =
            _proofMsg(ROOT, N_ALICE, ver.mintMessage(address(fresh), alice));
        vm.expectRevert(MemberSBTv2.NotSealed.selector);
        fresh.mint(kycA, p, alice);
    }

    /// The real block-0 path: Arachnid CREATE2 factory, real initcodes, every address predicted
    /// BEFORE any of the contracts exists (no cyclic constructor argument), then the binds and the
    /// seals, then a member mints. ValidatorRegistryV2 is represented by a slasher address that is
    /// itself a CREATE2 prediction, deployed after MemberSBTv2.
    function test_ceremony_create2_noCycle_bindsThenSeals() public {
        address factory = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
        vm.etch(
            factory,
            hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
        );
        bytes32 salt = keccak256("citrate.v2.test");
        AttestorRegistry.InitialAttestor[] memory init = new AttestorRegistry.InitialAttestor[](1);
        init[0] = AttestorRegistry.InitialAttestor(kycA, 1, 500, 3300);
        bytes memory regCode = abi.encodePacked(
            type(AttestorRegistry).creationCode,
            abi.encode(
                address(this),
                AttestorRegistry.Bounds({guardian: address(0x6A7D), mintEpochSeconds: 3600, maxMintCap: 500, maxGovCapBps: 3300}),
                init
            )
        );
        address regAddr = _predict(factory, salt, regCode);
        bytes memory semCode = type(SignalBoundSemaphoreVerifier).creationCode;
        address semAddr = _predict(factory, salt, semCode);
        bytes memory verCode =
            abi.encodePacked(type(CitrateMembershipVerifier).creationCode, abi.encode(semAddr, regAddr, GRACE));
        address verAddr = _predict(factory, salt, verCode);
        bytes memory slasherCode = type(ClassGovernorHarness).creationCode; // VR2 stand-in
        address slasherAddr = _predict(factory, keccak256("vr2"), slasherCode);
        bytes memory sbtCode = abi.encodePacked(
            type(MemberSBTv2).creationCode, abi.encode(regAddr, verAddr, address(this), WINDOW, slasherAddr)
        );
        address sbtAddr = _predict(factory, salt, sbtCode);

        assertEq(_deploy(factory, salt, regCode), regAddr);
        assertEq(_deploy(factory, salt, semCode), semAddr);
        assertEq(_deploy(factory, salt, verCode), verAddr);
        assertEq(_deploy(factory, salt, sbtCode), sbtAddr);
        assertEq(_deploy(factory, keccak256("vr2"), slasherCode), slasherAddr);

        AttestorRegistry r = AttestorRegistry(regAddr);
        MemberSBTv2 m = MemberSBTv2(sbtAddr);
        r.bindGovernor(address(regGov));
        r.bindSunset(address(new SunsetHarness()));
        r.bindMinter(sbtAddr);
        r.bindPause(IPausable(address(new PauseSwitch())));
        r.seal();
        m.bindGovernor(gov);
        m.seal();
        assertTrue(r.isSealed() && m.isSealed());
        assertEq(m.slasher(), slasherAddr);
        assertEq(r.minterOf(1), sbtAddr);

        uint256[] memory c = new uint256[](1);
        c[0] = 7;
        vm.prank(kycA);
        r.commit(1, c, ROOT);
        CitrateMembershipVerifier.MembershipProof memory p;
        p.merkleTreeDepth = DEPTH;
        p.merkleTreeRoot = ROOT;
        p.nullifier = N_ALICE;
        p.scope = CitrateMembershipVerifier(verAddr).sbtScope();
        p.points[0] = SignalBoundSemaphoreVerifier(semAddr).expected(
            [ROOT, N_ALICE, _h(CitrateMembershipVerifier(verAddr).mintMessage(sbtAddr, alice)), _h(p.scope)], DEPTH
        );
        assertEq(m.mint(kycA, p, alice), 1);
    }

    function _predict(address factory, bytes32 salt, bytes memory initcode) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), factory, salt, keccak256(initcode))))));
    }

    function _deploy(address factory, bytes32 salt, bytes memory initcode) internal returns (address a) {
        (bool ok, bytes memory ret) = factory.call(abi.encodePacked(salt, initcode));
        assertTrue(ok);
        a = address(bytes20(ret));
    }

    // ── countedForAttestorVoteAt (A2C-05 at the snapshot, #567 / TOK-REV-9) ──

    function _setGovCap(address a, uint16 bps) internal {
        regGov.exec(2, address(reg), abi.encodeCall(AttestorRegistry.setGovCapBps, (a, bps)));
    }

    /// Every term is taken at t: the attestor's live tokens, its cap and the live count.
    function test_countedForAttestorVoteAt_everyTermAtT() public {
        // kycA cap 3300 bps, kycC 2500 bps
        _mintAlice(); // kycA
        _mint(bob, kycA, ROOT, N_BOB); // kycA
        _mint(address(0xD0), kycC, ROOT + 1, 6161); // kycC
        uint64 snapshot = T0 + 10;
        vm.warp(snapshot);
        // at the snapshot: live 3, kycA live 2, cap floor(3300 x 3 / 10000) = 0 -> min = 0
        assertEq(sbt.countedForAttestorVoteAt(kycA, snapshot), 0);
        _mint(address(0xD1), kycC, ROOT + 1, 7171);
        _mint(address(0xD2), kycC, ROOT + 1, 8181);
        _mint(address(0xD3), kycC, ROOT + 1, 9191);
        uint64 t2 = T0 + 20;
        vm.warp(t2);
        // at t2: live 6, kycA live 2, cap floor(3300 x 6 / 10000) = 1 -> 1
        assertEq(sbt.countedForAttestorVoteAt(kycA, t2), 1);
        // kycC: live 4, cap floor(2500 x 6 / 10000) = 1 -> 1
        assertEq(sbt.countedForAttestorVoteAt(kycC, t2), 1);
        // changes AFTER t2 do not move the value at t2
        vm.warp(t2 + 5);
        _setGovCap(kycA, 0);
        vm.prank(slasher);
        sbt.suspend(1);
        _mint(address(0xD4), kycA, ROOT, 9292);
        assertEq(sbt.countedForAttestorVoteAt(kycA, t2), 1);
        assertEq(sbt.countedForAttestorVoteAt(kycC, t2), 1);
        // and the current value follows them
        assertEq(sbt.countedForAttestorVoteAt(kycA, t2 + 5), 0);
        assertEq(sbt.countedForAttestorVote(kycA), 0);
    }

    /// The attestor's own live count is the binding term: more mints after t do not move it.
    function test_countedForAttestorVoteAt_ownCountBinding() public {
        _mintAlice(); // kycA: 1
        for (uint256 i; i < 9; ++i) {
            _mint(address(uint160(0xF000 + i)), kycC, ROOT + 1, 40_000 + i); // kycC: 9
        }
        uint64 t = T0 + 10;
        vm.warp(t);
        // live 10; kycA cap floor(3300 x 10 / 10000) = 3; own 1 -> 1
        assertEq(sbt.countedForAttestorVoteAt(kycA, t), 1);
        vm.warp(t + 5);
        _mint(bob, kycA, ROOT, N_BOB);
        _mint(address(0xD9), kycA, ROOT, 50_001);
        assertEq(sbt.countedForAttestorVoteAt(kycA, t), 1);
        assertEq(sbt.countedForAttestorVoteAt(kycA, t + 5), 3); // min(3, floor(3300 x 12 / 10000) = 3)
    }

    /// A lapse sync after the snapshot does not move it either; before t it is counted out.
    function test_countedForAttestorVoteAt_lapseSyncHistory() public {
        for (uint256 i; i < 10; ++i) {
            _mint(address(uint160(0xE000 + i)), kycA, ROOT, 30_000 + i);
        }
        uint64 t = T0 + WINDOW + 1;
        vm.warp(t);
        // nobody synced yet: the live-count history still holds 10 (known property)
        assertEq(sbt.countedForAttestorVoteAt(kycA, t), 3); // min(10, floor(3300 x 10 / 10000))
        sbt.syncAttestation(1);
        sbt.syncAttestation(2);
        assertEq(sbt.countedForAttestorVoteAt(kycA, t), 2); // min(8, floor(3300 x 8 / 10000))
        assertEq(sbt.countedForAttestorVoteAt(kycA, t - 1), 3); // unchanged before the syncs
        assertEq(sbt.liveByAttestorAt(kycA, t - 1), 10);
        assertEq(sbt.liveByAttestorAt(kycA, t), 8);
    }

    function test_countedForAttestorVoteAt_viaISbtElectorate() public {
        _mintAlice();
        ISbtElectorate e = ISbtElectorate(address(sbt));
        assertEq(e.mintAttestorOf(1), kycA);
        assertEq(e.countedForAttestorVoteAt(kycA, T0), sbt.countedForAttestorVoteAt(kycA, T0));
    }

    // ── internal audit A2C-02 / A2C-15 (TOK-A2C, chain#530) ───────────

    /// A2C-02: a lapsed token suspended mid-flight stays suspended after a re-proof and a sync.
    function test_suspend_lapsedToken_staysSuspendedAfterReproof() public {
        _mintAlice();
        uint64 lapsedAt = T0 + WINDOW + 1;
        vm.warp(lapsedAt);
        vm.prank(alice);
        sbt.syncAttestation(1); // the holder moves it to Lapsed itself
        assertEq(sbt.statusOf(1), sbt.STATUS_LAPSED());
        vm.prank(slasher);
        sbt.suspend(1); // evidence lands while Lapsed: accepted
        assertEq(sbt.statusOf(1), 2);
        vm.warp(lapsedAt + 1 hours);
        _commit(kycA, 9500, ROOT + 95);
        CitrateMembershipVerifier.MembershipProof memory p =
            _proofMsg(ROOT + 95, N_ALICE, ver.reproofMessage(address(sbt), 1, sbt.reproofNonce(1)));
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.NotLive.selector, uint256(1)));
        sbt.reprove(1, p);
        vm.prank(stranger);
        assertFalse(sbt.syncAttestation(1));
        assertEq(sbt.statusOf(1), 2);
        assertFalse(sbt.isLive(1));
        assertEq(sbt.liveCount(), 0);
        // only the slasher or governance lifts it; it then lands Lapsed (not attested)
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.NotStatusAuthority.selector, stranger));
        sbt.unsuspend(1);
        vm.prank(gov);
        sbt.unsuspend(1);
        assertEq(sbt.statusOf(1), sbt.STATUS_LAPSED());
    }

    /// A2C-02: an atomic suspend works on an unsynced lapsed token too.
    function test_suspend_unsyncedLapsedToken() public {
        _mintAlice();
        vm.warp(T0 + WINDOW + 1);
        vm.prank(slasher);
        sbt.suspend(1);
        assertEq(sbt.statusOf(1), 2);
        assertEq(sbt.liveCount(), 0);
    }

    /// A2C-15: liveAt uses the attestation in force at t, not the current one: a token lapsed at
    /// t, never synced, then re-proved later, reads NOT live at t.
    function test_liveAt_usesAttestationAtT() public {
        _mintAlice();
        uint64 t = T0 + WINDOW + 1 days; // lapsed here, nobody syncs
        vm.warp(t + 1 days);
        _reproveNow(1, ROOT + 96, N_ALICE);
        assertTrue(sbt.isLive(1));
        assertFalse(sbt.liveAt(1, t));
        assertTrue(sbt.liveAt(1, T0 + 1 days));
        assertTrue(sbt.liveAt(1, t + 1 days));
    }

    /// A2C-15: metadata names each status, Lapsed included.
    function test_statusName_coversLapsed() public {
        _mintAlice();
        _mint(bob, kycC, ROOT + 1, N_BOB);
        assertEq(sbt.statusName(1), "active");
        vm.prank(slasher);
        sbt.suspend(2);
        assertEq(sbt.statusName(2), "suspended");
        vm.warp(T0 + WINDOW + 1);
        sbt.syncAttestation(1);
        assertEq(sbt.statusName(1), "lapsed");
        assertEq(sbt.statusName(99), "none");
    }

    // ── X5 addendum for NodeGrantPool (TOK-ECON2, chain#528): identityOf, isEligible ──

    /// identityOf = bytes32(nullifier): fixed at mint, unchanged by a re-proof, zero if unminted,
    /// distinct for distinct holder secrets.
    function test_identityOf_isTheNullifier_stableAcrossReproof() public {
        assertEq(sbt.identityOf(1), bytes32(0));
        _mintAlice();
        _mint(bob, kycC, ROOT + 1, N_BOB);
        assertEq(sbt.identityOf(1), bytes32(N_ALICE));
        assertEq(sbt.identityOf(2), bytes32(N_BOB));
        assertTrue(sbt.identityOf(1) != sbt.identityOf(2));
        vm.warp(T0 + 10 days);
        _reproveNow(1, ROOT + 60, N_ALICE);
        assertEq(sbt.identityOf(1), bytes32(N_ALICE));
        // a re-proof can never change it: another nullifier is refused for this token
        _commit(kycA, 9061, ROOT + 61);
        CitrateMembershipVerifier.MembershipProof memory p =
            _proofMsg(ROOT + 61, N_BOB, ver.reproofMessage(address(sbt), 1, sbt.reproofNonce(1)));
        vm.expectRevert(abi.encodeWithSelector(NonRevocationReproof.NullifierMismatch.selector, uint256(1)));
        sbt.reprove(1, p);
    }

    /// isEligible = live (Active and attested) AND a re-proof dated after the bound attestor's
    /// latest revocation (NonRevocationReproof.isPayoutEligible).
    function test_isEligible_requiresLiveAndFreshProof() public {
        assertFalse(sbt.isEligible(1)); // unminted
        _mintAlice();
        _mint(bob, kycA, ROOT, N_BOB);
        vm.warp(T0 + 1 days);
        assertTrue(sbt.isEligible(1));
        // any revocation by the bound attestor makes earlier proofs stale for money paths
        uint256[] memory a = new uint256[](1);
        a[0] = 7;
        vm.prank(kycA);
        reg.revoke(1, a, 0); // the only leaf goes: the empty root 0 (#604 NonzeroEmptyRoot)
        assertTrue(sbt.isLive(1));
        assertFalse(sbt.isEligible(1));
        vm.warp(T0 + 1 days + 1);
        _reproveNow(1, ROOT + 70, N_ALICE);
        assertTrue(sbt.isEligible(1));
        // suspended: not eligible
        vm.prank(slasher);
        sbt.suspend(1);
        assertFalse(sbt.isEligible(1));
        // lapsed: not eligible
        uint64 late = T0 + WINDOW + 2 days;
        vm.warp(late);
        assertFalse(sbt.isEligible(2));
        // lapsed, synced out, then re-proved but not yet synced back: still not eligible
        sbt.syncAttestation(2);
        vm.warp(late + 1);
        _reproveNow(2, ROOT + 80, N_BOB);
        assertTrue(sbt.isPayoutEligible(2));
        assertTrue(sbt.isEligible(2)); // the re-proof rejoins at once (A2C-15 hook)
    }

    /// X7 (TOK-CONS, chain#524): attestedUntil(uint256) returns (uint64) is a public view on
    /// MemberSBTv2 itself, reachable by its plain selector.
    function test_attestedUntil_publicViewForValidatorRegistry() public {
        _mintAlice();
        (bool ok, bytes memory r) =
            address(sbt).staticcall(abi.encodeWithSignature("attestedUntil(uint256)", uint256(1)));
        assertTrue(ok);
        assertEq(abi.decode(r, (uint64)), T0 + WINDOW);
        (ok, r) = address(sbt).staticcall(abi.encodeWithSignature("attestedUntil(uint256)", uint256(99)));
        assertTrue(ok);
        assertEq(abi.decode(r, (uint64)), 0);
    }

    // ── INV-I8: attestor share for attestor-governance votes ───────────

    function test_countedForAttestorVote_capsShare() public {
        _mintAlice(); // kycA, cap 33% (owner 06:45Z bound 3,300 bps)
        _mint(bob, kycA, ROOT, N_BOB); // kycA
        _mint(address(0xD0), kycC, ROOT + 1, 6161); // kycC, cap 25%
        _mint(address(0xD1), kycC, ROOT + 1, 7171); // kycC
        _mint(address(0xD2), kycA, ROOT, 8181); // kycA
        _mint(address(0xD3), kycA, ROOT, 9191); // kycA
        assertEq(sbt.liveCount(), 6);
        assertEq(sbt.countedForAttestorVote(kycA), 1); // min(4, floor(33% of 6) = 1)
        assertEq(sbt.countedForAttestorVote(kycC), 1); // min(2, floor(25% of 6) = 1)
        assertEq(sbt.countedForAttestorVote(kybB), 0);
    }

    // ── ISbtElectorate conformance (TOK-GOV SbtGovernor reads only these) ──

    function test_isbtElectorate_conformance() public {
        ISbtElectorate e = ISbtElectorate(address(sbt));
        assertEq(e.liveCount(), 0);
        assertFalse(e.isLive(1));
        assertEq(e.mintedAt(1), 0);
        _mintAlice();
        assertEq(e.ownerOf(1), alice);
        assertTrue(e.isLive(1));
        assertEq(e.mintedAt(1), T0);
        assertEq(e.liveCount(), 1);
        assertTrue(sbt.supportsInterface(type(ISbtElectorate).interfaceId));
        assertTrue(sbt.supportsInterface(0xb45a3c0e)); // ERC-5192
        assertTrue(sbt.supportsInterface(0x80ac58cd)); // ERC-721
    }

    // ── ISbtElectorate history (liveAt / liveCountAt, chain#514 @dd402164) ──

    function test_liveAt_followsStatusHistory() public {
        _mintAlice();
        vm.warp(T0 + 100);
        _mint(bob, kycC, ROOT + 1, N_BOB);
        vm.warp(T0 + 200);
        vm.prank(slasher);
        sbt.suspend(1);
        vm.warp(T0 + 300);
        vm.prank(gov);
        sbt.unsuspend(1);
        vm.warp(T0 + 400);
        vm.prank(slasher);
        sbt.suspend(1);
        vm.warp(T0 + 500);

        assertFalse(sbt.liveAt(1, T0 - 1));
        assertTrue(sbt.liveAt(1, T0));
        assertTrue(sbt.liveAt(1, T0 + 199));
        assertFalse(sbt.liveAt(1, T0 + 200));
        assertFalse(sbt.liveAt(1, T0 + 299));
        assertTrue(sbt.liveAt(1, T0 + 300));
        assertFalse(sbt.liveAt(1, T0 + 400));
        assertFalse(sbt.liveAt(1, type(uint64).max));
        assertFalse(sbt.liveAt(2, T0 + 99));
        assertTrue(sbt.liveAt(2, T0 + 100));
        assertTrue(sbt.liveAt(2, T0 + 500));
        assertFalse(sbt.liveAt(2, T0 + 100 + WINDOW)); // past its attestation (owner 05:20Z)
        assertFalse(sbt.liveAt(3, T0 + 500));

        assertEq(sbt.liveCountAt(T0 - 1), 0);
        assertEq(sbt.liveCountAt(T0), 1);
        assertEq(sbt.liveCountAt(T0 + 100), 2);
        assertEq(sbt.liveCountAt(T0 + 200), 1);
        assertEq(sbt.liveCountAt(T0 + 300), 2);
        assertEq(sbt.liveCountAt(T0 + 400), 1);
        assertEq(sbt.liveCountAt(type(uint64).max), sbt.liveCount());
    }

    /// SbtGovernor snapshot rule (TOK-GOV, chain#514): a token suspended AFTER the snapshot still
    /// counts for that proposal.
    function test_snapshot_suspendedAfterSnapshot_stillCounts() public {
        _mintAlice(); // at T0
        uint64 snapshot = T0 + 1 days;
        vm.warp(T0 + 2 days);
        vm.prank(slasher);
        sbt.suspend(1);
        assertFalse(sbt.isLive(1));
        assertTrue(sbt.liveAt(1, snapshot));
        assertEq(sbt.liveCountAt(snapshot), 1);
        assertEq(sbt.liveCount(), 0);
    }

    /// ... and a token minted AFTER the snapshot does not.
    function test_snapshot_mintedAfterSnapshot_doesNotCount() public {
        _mintAlice(); // at T0
        uint64 snapshot = T0 + 1 days;
        vm.warp(T0 + 1 days + 1);
        _mint(bob, kycC, ROOT + 1, N_BOB);
        assertTrue(sbt.isLive(2));
        assertFalse(sbt.liveAt(2, snapshot));
        assertEq(sbt.liveCountAt(snapshot), 1);
        assertEq(sbt.liveCount(), 2);
    }

    /// Several changes in one block: the last one at that time wins.
    function test_liveAt_sameTimestampLastChangeWins() public {
        _mintAlice();
        vm.startPrank(slasher);
        sbt.suspend(1);
        sbt.unsuspend(1);
        sbt.suspend(1);
        vm.stopPrank();
        assertFalse(sbt.liveAt(1, T0));
        assertEq(sbt.liveCountAt(T0), 0);
        assertEq(sbt.liveCount(), 0);
    }

    function testFuzz_liveCountAtNowEqualsLiveCount(uint8 ops) public {
        uint256 nextN = 9000;
        uint256 clock = T0; // own clock: via-IR may reuse a block.timestamp read across vm.warp
        for (uint256 i; i < uint256(ops) % 12; ++i) {
            clock += 1;
            vm.warp(clock);
            uint256 pick = uint256(keccak256(abi.encode(ops, i))) % 3;
            uint256 last = sbt.totalMinted();
            if (pick == 0 || last == 0) {
                _mint(address(uint160(0x10000 + i)), kycA, ROOT, ++nextN);
            } else if (pick == 1 && sbt.statusOf(last) == 1) {
                vm.prank(slasher);
                sbt.suspend(last);
            } else if (pick == 2 && sbt.statusOf(last) == 2) {
                vm.prank(gov);
                sbt.unsuspend(last);
            }
            assertEq(sbt.liveCountAt(uint64(clock)), sbt.liveCount());
            for (uint256 id = 1; id <= sbt.totalMinted(); ++id) {
                assertEq(sbt.liveAt(id, uint64(clock)), sbt.isLive(id));
            }
        }
    }

    // ── INV-I1: no identifier in metadata or storage ───────────────────

    function test_tokenURI_isOnChainJson() public {
        _mintAlice();
        string memory uri = sbt.tokenURI(1);
        assertGt(bytes(uri).length, 100);
    }

    function test_mint_writesNoIdentifierToStorage() public {
        vm.record();
        _mintAlice();
        (, bytes32[] memory writes) = vm.accesses(address(sbt));
        bytes32 walletHash = keccak256(abi.encodePacked(alice));
        for (uint256 i; i < writes.length; ++i) {
            assertTrue(vm.load(address(sbt), writes[i]) != walletHash);
        }
    }

    // ── fuzz ───────────────────────────────────────────────────────────

    function testFuzz_mintTwiceWithOneNullifierAlwaysReverts(uint256 n, address to1, address to2) public {
        n = bound(n, 1, FIELD - 1);
        vm.assume(to1 != address(0) && to2 != address(0) && to1 != to2);
        vm.assume(to1.code.length == 0 && to2.code.length == 0);
        _mint(to1, kycA, ROOT, n);
        _expectMintRevert(abi.encodeWithSelector(AttestorRegistry.NullifierUsed.selector, n), to2, kycA, ROOT, n);
    }
}
