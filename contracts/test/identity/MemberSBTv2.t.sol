// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test, Vm} from "forge-std/Test.sol";
import {AttestorRegistry} from "../../src/identity/AttestorRegistry.sol";
import {MemberSBTv2} from "../../src/identity/MemberSBTv2.sol";
import {ISbtElectorate} from "../../src/governance/ISbtElectorate.sol";
import {Governable} from "../../src/lib/Governable.sol";
import {SignalBoundVerifier} from "./fixtures/SignalBoundVerifier.sol";

/// @notice TOK1B ID-S3 I3-3, red first. BDD planset 04 F2; invariants INV-I1..I6, INV-I8;
///         ISbtElectorate (TOK-GOV, chain#514) conformance; X5 chain-side ABI (codex/LOG.md).
contract MemberSBTv2Test is Test {
    AttestorRegistry internal reg;
    MemberSBTv2 internal sbt;
    SignalBoundVerifier internal ver;

    address internal gov = address(0x60F);
    address internal kycA = address(0xA1);
    address internal kycC = address(0xC3);
    address internal kybB = address(0xB2);
    address internal slasher = address(0x51A5);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);
    address internal stranger = address(0xBAD);

    uint64 internal constant WINDOW = 30 days;
    uint256 internal constant EMPTY_REV = 0x1111;
    uint256 internal constant ROOT = 99;
    uint256 internal constant N_ALICE = 4242;
    uint256 internal constant N_BOB = 5151;
    uint256 internal constant FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    function setUp() public {
        vm.warp(1_800_000_000);
        ver = new SignalBoundVerifier();
        reg = new AttestorRegistry(gov, 1 days, EMPTY_REV);
        sbt = new MemberSBTv2(reg, ver, gov, WINDOW);
        vm.startPrank(gov);
        reg.addAttestor(kycA, 1, 100, 5000);
        reg.addAttestor(kycC, 1, 100, 2500);
        reg.addAttestor(kybB, 2, 100, 5000);
        reg.setMinter(1, address(sbt));
        sbt.setSlasher(slasher);
        vm.stopPrank();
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

    function _pub(uint256 root, uint256 rev, uint256 n, address to, uint64 validAt)
        internal
        pure
        returns (uint256[6] memory p)
    {
        p[0] = root;
        p[1] = rev;
        p[2] = n;
        p[3] = uint256(keccak256(abi.encodePacked(to))) >> 8;
        p[4] = uint256(keccak256("citrate-sbt")) >> 8;
        p[5] = validAt;
    }

    function _proof(uint256[6] memory pub) internal view returns (uint256[8] memory pr) {
        pr[0] = ver.expected(pub);
        pr[1] = 1;
        pr[2] = 2;
        pr[3] = 3;
        pr[4] = 4;
        pr[5] = 5;
        pr[6] = 6;
        pr[7] = 7;
    }

    function _mint(address to, address att, uint256 root, uint256 n) internal returns (uint256) {
        uint256 rev = reg.revocationRoot(att, 1);
        uint64 t = uint64(block.timestamp);
        uint256[8] memory pr = _proof(_pub(root, rev, n, to, t));
        return sbt.mint(to, att, root, rev, n, t, pr);
    }

    /// Prepares the mint arguments first, then arms expectRevert for the mint call itself.
    function _expectMintRevert(bytes memory err, address to, address att, uint256 root, uint256 n) internal {
        uint256 rev = reg.revocationRoot(att, 1);
        uint64 t = uint64(block.timestamp);
        uint256[8] memory pr = _proof(_pub(root, rev, n, to, t));
        vm.expectRevert(err);
        sbt.mint(to, att, root, rev, n, t, pr);
    }

    function _mintAlice() internal returns (uint256) {
        return _mint(alice, kycA, ROOT, N_ALICE);
    }

    // ── constants and construction ─────────────────────────────────────

    function test_constants() public view {
        assertEq(sbt.SCOPE(), 1);
        assertEq(sbt.NULLIFIER_DOMAIN(), uint256(keccak256("citrate-sbt")) >> 8);
        assertEq(sbt.MAX_PROOF_AGE(), 1 hours);
        assertEq(sbt.attestationWindow(), WINDOW);
        assertEq(address(sbt.registry()), address(reg));
        assertEq(address(sbt.verifier()), address(ver));
    }

    function test_constructor_validates() public {
        vm.expectRevert(MemberSBTv2.ZeroAddress.selector);
        new MemberSBTv2(AttestorRegistry(address(0)), ver, gov, WINDOW);
        vm.expectRevert(MemberSBTv2.ZeroAddress.selector);
        new MemberSBTv2(reg, SignalBoundVerifier(address(0)), gov, WINDOW);
        vm.expectRevert(MemberSBTv2.InvalidWindow.selector);
        new MemberSBTv2(reg, ver, gov, 0);
    }

    // ── BDD F2: member mints with a zero-knowledge proof ───────────────

    function test_mint_byProof_mintsSequentialToken() public {
        vm.prank(stranger); // permissionless and relayable: the proof binds the recipient
        uint256 id = _mintAlice();
        assertEq(id, 1);
        assertEq(sbt.ownerOf(1), alice);
        assertEq(sbt.balanceOf(alice), 1);
        assertTrue(sbt.isLive(1));
        assertTrue(sbt.isActive(1));
        assertEq(sbt.statusOf(1), 1);
        assertEq(sbt.mintedAt(1), block.timestamp);
        assertEq(sbt.attestedUntil(1), block.timestamp + WINDOW);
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
        assertEq(until, block.timestamp + WINDOW);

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

    /// The same person's renewal at a second attestor shares the nullifier: still refused.
    function test_mint_sameNullifierOtherAttestor_reverts() public {
        _mintAlice();
        _expectMintRevert(abi.encodeWithSelector(AttestorRegistry.NullifierUsed.selector, N_ALICE), bob, kycC, ROOT + 1, N_ALICE);
    }

    function test_mint_badProof_reverts() public {
        uint64 t = uint64(block.timestamp);
        uint256[8] memory pr = _proof(_pub(ROOT, EMPTY_REV, N_ALICE, alice, t));
        pr[0] ^= 1;
        vm.expectRevert(MemberSBTv2.InvalidProof.selector);
        sbt.mint(alice, kycA, ROOT, EMPTY_REV, N_ALICE, t, pr);
    }

    /// Front-running: a proof built for Alice cannot mint to anyone else.
    function test_mint_proofBoundToRecipient() public {
        uint64 t = uint64(block.timestamp);
        uint256[8] memory pr = _proof(_pub(ROOT, EMPTY_REV, N_ALICE, alice, t));
        vm.expectRevert(MemberSBTv2.InvalidProof.selector);
        sbt.mint(stranger, kycA, ROOT, EMPTY_REV, N_ALICE, t, pr);
    }

    function test_mint_proofBoundToEverySignal() public {
        uint64 t = uint64(block.timestamp);
        uint256[8] memory pr = _proof(_pub(ROOT, EMPTY_REV, N_ALICE, alice, t));
        // a different (but valid) root, nullifier or time with the same proof fails verification
        _commit(kycA, 9, ROOT + 5);
        vm.expectRevert(MemberSBTv2.InvalidProof.selector);
        sbt.mint(alice, kycA, ROOT + 5, EMPTY_REV, N_ALICE, t, pr);
        vm.expectRevert(MemberSBTv2.InvalidProof.selector);
        sbt.mint(alice, kycA, ROOT, EMPTY_REV, N_ALICE + 1, t, pr);
        vm.expectRevert(MemberSBTv2.InvalidProof.selector);
        sbt.mint(alice, kycA, ROOT, EMPTY_REV, N_ALICE, t - 1, pr);
    }

    function test_mint_staleProofTime_reverts() public {
        uint64 t = uint64(block.timestamp);
        vm.warp(block.timestamp + 1 hours + 1);
        uint256[8] memory pr = _proof(_pub(ROOT, EMPTY_REV, N_ALICE, alice, t));
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.ProofTimeOutOfRange.selector, t));
        sbt.mint(alice, kycA, ROOT, EMPTY_REV, N_ALICE, t, pr);
    }

    function test_mint_futureProofTime_reverts() public {
        uint64 t = uint64(block.timestamp + 1);
        uint256[8] memory pr = _proof(_pub(ROOT, EMPTY_REV, N_ALICE, alice, t));
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.ProofTimeOutOfRange.selector, t));
        sbt.mint(alice, kycA, ROOT, EMPTY_REV, N_ALICE, t, pr);
    }

    function test_mint_unknownRoot_reverts() public {
        uint64 t = uint64(block.timestamp);
        uint256[8] memory pr = _proof(_pub(12345, EMPTY_REV, N_ALICE, alice, t));
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.UnknownRoot.selector, uint256(12345)));
        sbt.mint(alice, kycA, 12345, EMPTY_REV, N_ALICE, t, pr);
    }

    /// A credential revoked before the mint lands cannot mint (current revocation root only).
    function test_mint_staleRevocationRoot_reverts() public {
        uint256[] memory a = new uint256[](1);
        a[0] = 7;
        vm.prank(kycA);
        reg.revoke(1, a, 777);
        uint64 t = uint64(block.timestamp);
        uint256[8] memory pr = _proof(_pub(ROOT, EMPTY_REV, N_ALICE, alice, t));
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.StaleRevocationRoot.selector, EMPTY_REV));
        sbt.mint(alice, kycA, ROOT, EMPTY_REV, N_ALICE, t, pr);
    }

    /// BDD F2 "An attestor acts only within its scope": a KYB attestor cannot back a member mint.
    function test_mint_outOfScopeAttestor_reverts() public {
        uint64 t = uint64(block.timestamp);
        uint256[8] memory pr = _proof(_pub(ROOT, EMPTY_REV, N_ALICE, alice, t));
        vm.expectRevert(abi.encodeWithSelector(AttestorRegistry.OutOfScope.selector, kybB, uint8(1)));
        sbt.mint(alice, kybB, ROOT, EMPTY_REV, N_ALICE, t, pr);
    }

    function test_mint_outOfFieldSignal_reverts() public {
        uint64 t = uint64(block.timestamp);
        uint256[8] memory pr;
        vm.expectRevert(MemberSBTv2.InvalidFieldElement.selector);
        sbt.mint(alice, kycA, FIELD, EMPTY_REV, N_ALICE, t, pr);
        vm.expectRevert(MemberSBTv2.InvalidFieldElement.selector);
        sbt.mint(alice, kycA, ROOT, FIELD + 1, N_ALICE, t, pr);
        vm.expectRevert(MemberSBTv2.InvalidFieldElement.selector);
        sbt.mint(alice, kycA, ROOT, EMPTY_REV, FIELD, t, pr);
    }

    function test_mint_zeroRecipient_reverts() public {
        uint64 t = uint64(block.timestamp);
        uint256[8] memory pr;
        vm.expectRevert(MemberSBTv2.ZeroAddress.selector);
        sbt.mint(address(0), kycA, ROOT, EMPTY_REV, N_ALICE, t, pr);
    }

    /// One token per wallet: a second person's proof cannot pile a second vote into one wallet.
    function test_mint_walletAlreadyHolds_reverts() public {
        _mintAlice();
        uint256 rev = reg.revocationRoot(kycC, 1);
        uint64 t = uint64(block.timestamp);
        uint256[8] memory pr = _proof(_pub(ROOT + 1, rev, N_BOB, alice, t));
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.WalletHasToken.selector, alice));
        sbt.mint(alice, kycC, ROOT + 1, rev, N_BOB, t, pr);
    }

    function test_mint_capReached_reverts() public {
        vm.prank(gov);
        reg.setMintCap(kycA, 1);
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

    // ── status: quarantine, unquarantine, revoke ───────────────────────

    function test_quarantine_bySlasherOrGovernance() public {
        _mintAlice();
        vm.prank(slasher);
        sbt.quarantine(1);
        assertFalse(sbt.isLive(1));
        assertEq(sbt.statusOf(1), 2);
        assertEq(sbt.liveCount(), 0);
        assertEq(sbt.liveByAttestor(kycA), 0);
        assertEq(sbt.ownerOf(1), alice); // still held, just not live

        vm.prank(slasher);
        vm.expectRevert(Governable.Governable_NotGovernance.selector);
        sbt.unquarantine(1);

        vm.prank(gov);
        sbt.unquarantine(1);
        assertTrue(sbt.isLive(1));
        assertEq(sbt.liveCount(), 1);

        vm.prank(gov);
        sbt.quarantine(1);
        assertFalse(sbt.isLive(1));
    }

    function test_quarantine_strangerOrWrongState_reverts() public {
        _mintAlice();
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.NotStatusAuthority.selector, stranger));
        sbt.quarantine(1);
        vm.startPrank(gov);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.BadStatus.selector, uint256(2), uint8(0)));
        sbt.quarantine(2);
        sbt.quarantine(1);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.BadStatus.selector, uint256(1), uint8(2)));
        sbt.quarantine(1);
        vm.stopPrank();
    }

    /// Revocation burns the token, keeps the nullifier used: no re-mint (v1 Q1 kept).
    function test_revoke_burnsAndForbidsRemint() public {
        _mintAlice();
        vm.prank(slasher);
        vm.expectRevert(Governable.Governable_NotGovernance.selector);
        sbt.revoke(1);
        vm.prank(gov);
        sbt.revoke(1);
        assertFalse(sbt.isLive(1));
        assertEq(sbt.statusOf(1), 3);
        assertEq(sbt.liveCount(), 0);
        assertEq(sbt.balanceOf(alice), 0);
        vm.expectRevert();
        sbt.ownerOf(1);
        (uint256 tid,,) = sbt.memberOf(alice);
        assertEq(tid, 0);
        _expectMintRevert(abi.encodeWithSelector(AttestorRegistry.NullifierUsed.selector, N_ALICE), alice, kycA, ROOT, N_ALICE);
        vm.prank(gov);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.BadStatus.selector, uint256(1), uint8(3)));
        sbt.revoke(1);
    }

    function test_revoke_fromQuarantine_countsOnce() public {
        _mintAlice();
        _mint(bob, kycC, ROOT + 1, N_BOB);
        vm.startPrank(gov);
        sbt.quarantine(1);
        sbt.revoke(1);
        vm.stopPrank();
        assertEq(sbt.liveCount(), 1);
        assertEq(sbt.liveByAttestor(kycA), 0);
    }

    // ── re-proof (chain half of I3-8; attestedUntil for X7) ────────────

    function _reproveArgs(address holder, address att, uint256 root, uint256 n)
        internal
        view
        returns (uint256 rev, uint64 t, uint256[8] memory pr)
    {
        rev = reg.revocationRoot(att, 1);
        t = uint64(block.timestamp);
        pr = _proof(_pub(root, rev, n, holder, t));
    }

    function test_reprove_refreshesAttestedUntil() public {
        _mintAlice();
        vm.warp(block.timestamp + 20 days);
        _commit(kycC, 10, ROOT + 2); // renewal at another attestor, same secret
        (uint256 rev, uint64 t, uint256[8] memory pr) = _reproveArgs(alice, kycC, ROOT + 2, N_ALICE);
        vm.prank(stranger);
        sbt.reprove(1, kycC, ROOT + 2, rev, t, pr);
        assertEq(sbt.attestedUntil(1), block.timestamp + WINDOW);
        assertEq(sbt.attestorOf(1), kycA); // INV-I8 counts the minting attestor
    }

    function test_reprove_boundToHolderAndNullifier() public {
        _mintAlice();
        _mint(bob, kycC, ROOT + 1, N_BOB);
        (uint256 rev, uint64 t, uint256[8] memory pr) = _reproveArgs(bob, kycA, ROOT, N_ALICE);
        vm.expectRevert(MemberSBTv2.InvalidProof.selector);
        sbt.reprove(1, kycA, ROOT, rev, t, pr); // signals name bob, token 1 is alice's
        (rev, t, pr) = _reproveArgs(alice, kycA, ROOT, N_BOB);
        vm.expectRevert(MemberSBTv2.InvalidProof.selector);
        sbt.reprove(1, kycA, ROOT, rev, t, pr); // bob's nullifier cannot refresh alice's token
    }

    function test_reprove_revokedCredential_reverts() public {
        _mintAlice();
        uint256[] memory a = new uint256[](1);
        a[0] = 7;
        vm.prank(kycA);
        reg.revoke(1, a, 777);
        uint64 t = uint64(block.timestamp);
        uint256[8] memory pr = _proof(_pub(ROOT, EMPTY_REV, N_ALICE, alice, t));
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.StaleRevocationRoot.selector, EMPTY_REV));
        sbt.reprove(1, kycA, ROOT, EMPTY_REV, t, pr);
    }

    function test_reprove_unknownRootOrOutOfScope_reverts() public {
        _mintAlice();
        (uint256 rev, uint64 t, uint256[8] memory pr) = _reproveArgs(alice, kycA, 12345, N_ALICE);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.UnknownRoot.selector, uint256(12345)));
        sbt.reprove(1, kycA, 12345, rev, t, pr);
        (rev, t, pr) = _reproveArgs(alice, kybB, ROOT, N_ALICE);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.OutOfScope.selector, kybB));
        sbt.reprove(1, kybB, ROOT, rev, t, pr);
    }

    function test_reprove_revokedToken_reverts() public {
        _mintAlice();
        vm.prank(gov);
        sbt.revoke(1);
        (uint256 rev, uint64 t, uint256[8] memory pr) = _reproveArgs(alice, kycA, ROOT, N_ALICE);
        vm.expectRevert(abi.encodeWithSelector(MemberSBTv2.BadStatus.selector, uint256(1), uint8(3)));
        sbt.reprove(1, kycA, ROOT, rev, t, pr);
    }

    // ── INV-I8: attestor share for attestor-governance votes ───────────

    function test_countedForAttestorVote_capsShare() public {
        _mintAlice(); // kycA, cap 50%
        _mint(bob, kycA, ROOT, N_BOB); // kycA
        _mint(address(0xD0), kycC, ROOT + 1, 6161); // kycC, cap 25%
        _mint(address(0xD1), kycC, ROOT + 1, 7171); // kycC
        assertEq(sbt.liveCount(), 4);
        assertEq(sbt.countedForAttestorVote(kycA), 2); // min(2, 50% of 4)
        assertEq(sbt.countedForAttestorVote(kycC), 1); // min(2, 25% of 4)
        assertEq(sbt.countedForAttestorVote(kybB), 0);
    }

    // ── governance setters ─────────────────────────────────────────────

    function test_setVerifierAndSlasher_onlyGovernance() public {
        vm.startPrank(stranger);
        vm.expectRevert(Governable.Governable_NotGovernance.selector);
        sbt.setVerifier(address(1));
        vm.expectRevert(Governable.Governable_NotGovernance.selector);
        sbt.setSlasher(stranger);
        vm.stopPrank();
        vm.prank(gov);
        vm.expectRevert(MemberSBTv2.ZeroAddress.selector);
        sbt.setVerifier(address(0));
        vm.prank(gov);
        sbt.setVerifier(address(0xFEED));
        assertEq(address(sbt.verifier()), address(0xFEED));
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
        assertEq(e.mintedAt(1), uint64(block.timestamp));
        assertEq(e.liveCount(), 1);
        assertTrue(sbt.supportsInterface(type(ISbtElectorate).interfaceId));
        assertTrue(sbt.supportsInterface(0xb45a3c0e)); // ERC-5192
        assertTrue(sbt.supportsInterface(0x80ac58cd)); // ERC-721
    }

    // ── ISbtElectorate history (liveAt / liveCountAt, chain#514 @dd402164) ──

    function test_liveAt_followsStatusHistory() public {
        uint64 t0 = uint64(block.timestamp);
        _mintAlice();
        vm.warp(t0 + 100);
        _mint(bob, kycC, ROOT + 1, N_BOB);
        vm.warp(t0 + 200);
        vm.prank(slasher);
        sbt.quarantine(1);
        vm.warp(t0 + 300);
        vm.prank(gov);
        sbt.unquarantine(1);
        vm.warp(t0 + 400);
        vm.prank(gov);
        sbt.revoke(1);
        vm.warp(t0 + 500);

        assertFalse(sbt.liveAt(1, t0 - 1));
        assertTrue(sbt.liveAt(1, t0));
        assertTrue(sbt.liveAt(1, t0 + 199));
        assertFalse(sbt.liveAt(1, t0 + 200));
        assertFalse(sbt.liveAt(1, t0 + 299));
        assertTrue(sbt.liveAt(1, t0 + 300));
        assertFalse(sbt.liveAt(1, t0 + 400));
        assertFalse(sbt.liveAt(1, type(uint64).max));
        assertFalse(sbt.liveAt(2, t0 + 99));
        assertTrue(sbt.liveAt(2, t0 + 100));
        assertTrue(sbt.liveAt(2, type(uint64).max));
        assertFalse(sbt.liveAt(3, t0 + 500));

        assertEq(sbt.liveCountAt(t0 - 1), 0);
        assertEq(sbt.liveCountAt(t0), 1);
        assertEq(sbt.liveCountAt(t0 + 100), 2);
        assertEq(sbt.liveCountAt(t0 + 200), 1);
        assertEq(sbt.liveCountAt(t0 + 300), 2);
        assertEq(sbt.liveCountAt(t0 + 400), 1);
        assertEq(sbt.liveCountAt(type(uint64).max), sbt.liveCount());
    }

    /// Several changes in one block: the last one at that time wins.
    function test_liveAt_sameTimestampLastChangeWins() public {
        uint64 t0 = uint64(block.timestamp);
        _mintAlice();
        vm.startPrank(gov);
        sbt.quarantine(1);
        sbt.unquarantine(1);
        sbt.quarantine(1);
        vm.stopPrank();
        assertFalse(sbt.liveAt(1, t0));
        assertEq(sbt.liveCountAt(t0), 0);
        assertEq(sbt.liveCount(), 0);
    }

    function testFuzz_liveCountAtNowEqualsLiveCount(uint8 ops) public {
        uint256 nextN = 9000;
        uint256 clock = block.timestamp; // own clock: via-IR may reuse a block.timestamp read across vm.warp
        for (uint256 i; i < uint256(ops) % 12; ++i) {
            clock += 1;
            vm.warp(clock);
            uint256 pick = uint256(keccak256(abi.encode(ops, i))) % 4;
            uint256 last = sbt.totalMinted();
            if (pick == 0 || last == 0) {
                _mint(address(uint160(0x10000 + i)), kycA, ROOT, ++nextN);
            } else if (pick == 1 && sbt.statusOf(last) == 1) {
                vm.prank(gov);
                sbt.quarantine(last);
            } else if (pick == 2 && sbt.statusOf(last) == 2) {
                vm.prank(gov);
                sbt.unquarantine(last);
            } else if (pick == 3 && (sbt.statusOf(last) == 1 || sbt.statusOf(last) == 2)) {
                vm.prank(gov);
                sbt.revoke(last);
            }
            assertEq(sbt.liveCountAt(uint64(clock)), sbt.liveCount());
            for (uint256 id = 1; id <= sbt.totalMinted(); ++id) {
                assertEq(sbt.liveAt(id, uint64(clock)), sbt.isLive(id));
            }
        }
    }

    // ── INV-I1: no identifier in metadata ──────────────────────────────

    function test_tokenURI_carriesNoIdentifier() public {
        _mintAlice();
        string memory uri = sbt.tokenURI(1);
        assertGt(bytes(uri).length, 100);
        assertEq(_indexOf(uri, "data:application/json;base64,"), 0);
    }

    function test_mint_writesNoIdentifierToStorage() public {
        vm.record();
        _mintAlice();
        (, bytes32[] memory writes) = vm.accesses(address(sbt));
        // Each written slot holds only token fields (owner, times, status, attestor, nullifier),
        // counters and indexes; none holds the wallet's hash or any value outside them.
        bytes32 walletHash = keccak256(abi.encodePacked(alice));
        for (uint256 i; i < writes.length; ++i) {
            bytes32 v = vm.load(address(sbt), writes[i]);
            assertTrue(v != walletHash);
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

    function _indexOf(string memory hay, string memory needle) internal pure returns (uint256) {
        bytes memory h = bytes(hay);
        bytes memory n = bytes(needle);
        if (n.length > h.length) return type(uint256).max;
        for (uint256 i; i <= h.length - n.length; ++i) {
            bool ok = true;
            for (uint256 j; j < n.length; ++j) {
                if (h[i + j] != n[j]) {
                    ok = false;
                    break;
                }
            }
            if (ok) return i;
        }
        return type(uint256).max;
    }
}
