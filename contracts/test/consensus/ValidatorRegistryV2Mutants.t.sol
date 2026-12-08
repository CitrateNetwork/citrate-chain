// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test, Vm} from "forge-std/Test.sol";
import {ValidatorRegistryV2} from "../../src/consensus/ValidatorRegistryV2.sol";
import {EquivocationEvidence} from "../../src/consensus/EquivocationEvidence.sol";
import {Vr2GenesisCheck} from "../../src/consensus/Vr2GenesisCheck.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";
import {FixtureSBT, FixturePool, FixtureAttestors, FixtureGovernor} from "./ValidatorRegistryV2.t.sol";
import {GenesisCheckHarness} from "./Vr2GenesisCheck.t.sol";
import {SigOracles} from "./helpers/SigOracles.sol";
import {Vr2Signer, Vr2Votes} from "./helpers/Vr2Signer.sol";

/// A contract a passed governance proposal calls, which then tries setGenesisHash itself.
contract GovernanceReentrant {
    function poke(ValidatorRegistryV2 reg, bytes32 h) external {
        reg.setGenesisHash(h);
    }
}

/// @title ValidatorRegistryV2MutantsTest: kills the survivors of the mewt campaign on this PR
/// @notice Each test names the mutant (file:line, operator) it kills. Mutation campaign: mewt 4.0.0,
///         335 scoped mutants on the changed / genesis-critical functions; survivors that are
///         equivalent are justified in the PR body, not here.
contract ValidatorRegistryV2MutantsTest is Test {
    bytes32 internal constant GENESIS = keccak256("tok1b-genesis");

    ValidatorRegistryV2 internal reg;
    FixtureSBT internal sbt;
    FixturePool internal stk;
    FixtureGovernor internal gov;
    FixtureAttestors internal att;
    GenesisCheckHarness internal gc;
    Vr2Signer internal keys;
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);
    address internal kyb = address(0xA77E);
    address internal instAdmin = address(0xAD);
    bytes32 internal constant INST = keccak256("inst");
    bytes32 internal constant GROUP = keccak256("grp");
    uint256 internal ka;
    uint256 internal kb;
    bytes32 internal nodeA;

    function setUp() public {
        vm.warp(1_900_000_000);
        SigOracles.install(vm);
        att = new FixtureAttestors();
        att.set(kyb, 2);
        reg = new ValidatorRegistryV2(address(this), att);
        sbt = new FixtureSBT(address(reg));
        stk = new FixturePool(address(reg));
        gov = new FixtureGovernor(14 days, 2000);
        gc = new GenesisCheckHarness();
        keys = new Vr2Signer();
    }

    function _sealAll() internal {
        reg.bindMemberSbt(address(sbt));
        reg.bindGrantPool(address(stk));
        reg.bindGovernor(address(gov));
        reg.seal();
        ka = sbt.mint(alice);
        kb = sbt.mint(bob);
        sbt.set(ka, type(uint64).max);
        sbt.set(kb, type(uint64).max);
        stk.set(ka, 10_000 ether);
        stk.set(kb, 10_000 ether);
        nodeA = _node(alice, ka, bytes32(0), 0);
    }

    function _node(address caller, uint256 t, bytes32 inst, uint8 cls) internal returns (bytes32) {
        bytes32 nk = keys.nodeKey();
        bytes memory sig = keys.signNode(reg, nk, t, inst, cls);
        vm.prank(caller);
        return reg.registerNode(nk, sig, t, inst, cls);
    }

    function _bind(uint256 t, address holder, bytes32 node) internal returns (Vr2Signer.Keys memory k) {
        k = keys.newKeys();
        Vr2Signer.BindSigs memory s = keys.signDigest(k, keys.tokenDigest(reg, t, node, k));
        vm.prank(holder);
        reg.bindKeys(t, node, k.ed, s.edSig, s.vrf, k.pk, s.pop);
    }

    function _instSetup() internal returns (bytes32 nodeI) {
        vm.prank(kyb);
        reg.registerInstitution(INST, GROUP, instAdmin);
        vm.prank(instAdmin);
        reg.offerStaff(INST, kb);
        vm.prank(bob);
        reg.acceptStaff(INST, kb);
        nodeI = _node(instAdmin, kb, INST, 2);
    }

    function _bindInst(bytes32 nodeI) internal returns (Vr2Signer.Keys memory k) {
        k = keys.newKeys();
        Vr2Signer.BindSigs memory s = keys.signDigest(k, keys.instDigest(reg, GROUP, nodeI, k));
        vm.prank(instAdmin);
        reg.bindInstitutionKeys(GROUP, nodeI, k.ed, s.edSig, s.vrf, k.pk, s.pop);
    }

    function _record() internal {
        vm.roll(10);
        vm.setBlockhash(0, GENESIS);
        reg.recordGenesisHash();
    }

    function _ev(Vr2Signer.Keys memory k, uint64 h, uint64 epA, uint64 epB)
        internal
        view
        returns (bytes memory va, bytes memory sa, bytes memory pa, bytes memory vb, bytes memory sb, bytes memory pb)
    {
        va = Vr2Votes.vote(uint64(block.chainid), GENESIS, epA, h, keccak256(abi.encode("a", h)));
        vb = Vr2Votes.vote(uint64(block.chainid), GENESIS, epB, h, keccak256(abi.encode("b", h)));
        (sa, pa) = keys.signVote(k, va);
        (sb, pb) = keys.signVote(k, vb);
    }

    function _submit(Vr2Signer.Keys memory k, uint64 h) internal {
        uint64 ep = Vr2Votes.epochAt(vm.getBlockTimestamp());
        (bytes memory va, bytes memory sa, bytes memory pa, bytes memory vb, bytes memory sb, bytes memory pb) =
            _ev(k, h, ep, ep);
        reg.submitEquivocation(k.ed, va, sa, pa, vb, sb, pb);
    }

    function _count(Vm.Log[] memory logs, bytes32 topic) internal pure returns (uint256 n) {
        for (uint256 i; i < logs.length; ++i) if (logs[i].topics[0] == topic) ++n;
    }

    // ── seal (VR2 seal: `||` -> `&&` in BindMissing) ──

    function test_sealRefusesWithAnyOnePeerMissing() public {
        reg.bindMemberSbt(address(sbt));
        reg.bindGrantPool(address(stk));
        vm.expectRevert(ValidatorRegistryV2.BindMissing.selector); // governor missing
        reg.seal();
        ValidatorRegistryV2 r2 = new ValidatorRegistryV2(address(this), att);
        r2.bindGovernor(address(gov));
        FixturePool p2 = new FixturePool(address(r2));
        r2.bindGrantPool(address(p2));
        vm.expectRevert(ValidatorRegistryV2.BindMissing.selector); // sbt missing
        r2.seal();
    }

    // ── finalizeExit (`if (released)` -> true) ──

    function test_finalizeExitOfANonActiveBondReleasesNothing() public {
        _sealAll();
        _bind(ka, alice, nodeA);
        vm.prank(alice);
        reg.requestExit(ka);
        _record();
        stk.setStatus(ka, 3); // already Exited at the pool
        vm.warp(reg.exitEffectiveAt(ka));
        reg.finalizeExit(ka);
        assertEq(stk.released(ka), 0, "no release call for a non-active bond");
        assertEq(reg.exitEffectiveAt(ka), 0, "the request is consumed");
    }

    /// `if (released)` -> true: the evidence-clock check applies ONLY when this call releases a bond;
    /// a non-active bond finalizes even when now + U is before setAt + W + EPOCH.
    function test_evidenceClockCheckOnlyGuardsARealRelease() public {
        _sealAll();
        _bind(ka, alice, nodeA);
        vm.prank(alice);
        reg.requestExit(ka);
        _record();
        vm.warp(reg.exitEffectiveAt(ka));
        stk.setUnbondingSeconds(1); // after seal: a short U makes now + U < setAt + W + EPOCH
        stk.setStatus(ka, 2); // already Unbonding at the pool: nothing to release
        reg.finalizeExit(ka);
        assertEq(stk.released(ka), 0);
        assertEq(reg.exitEffectiveAt(ka), 0, "the request is consumed without a clock check");
    }

    /// `ks.bindSeq = ++_bindSeq` removed: the global binding order is strictly increasing across
    /// token and institution key sets, and a rotation gets a later number.
    function test_bindSeqIsAStrictGlobalOrder() public {
        _sealAll();
        _bind(ka, alice, nodeA);
        uint64 s1 = reg.keySetOf(ka).bindSeq;
        _bindInst(_instSetup());
        uint64 s2 = reg.institutionKeySetOf(GROUP).bindSeq;
        vm.prank(alice);
        reg.unbindKeys(ka);
        _bind(ka, alice, nodeA);
        uint64 s3 = reg.keySetOf(ka).bindSeq;
        assertEq(s1, 1);
        assertEq(s2, 2);
        assertEq(s3, 3);
    }

    /// Vr2GenesisCheck instKeys.nonce removed: a group that rotated during the ceremony is refused.
    function test_genesisCheckRefusesARotatedInstitutionKeySet() public {
        _sealAll();
        bytes32 nodeI = _instSetup();
        _bindInst(nodeI);
        gc.instKeySet(reg, GROUP);
        vm.prank(instAdmin);
        reg.unbindInstitutionKeys(GROUP);
        _bindInst(nodeI);
        _expectFail("instKeys.nonce");
        gc.instKeySet(reg, GROUP);
    }

    // ── bindKeys (TokenNotLive removed) ──

    function test_bindKeysRefusesANonLiveTokenWhoseHolderStillResolves() public {
        _sealAll();
        vm.mockCall(address(sbt), abi.encodeWithSignature("isLive(uint256)", ka), abi.encode(false));
        Vr2Signer.Keys memory k = keys.newKeys();
        Vr2Signer.BindSigs memory s = keys.signDigest(k, keys.tokenDigest(reg, ka, nodeA, k));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.TokenNotLive.selector, ka));
        reg.bindKeys(ka, nodeA, k.ed, s.edSig, s.vrf, k.pk, s.pop);
    }

    // ── bindInstitutionKeys (`!n.live ||` removed / weakened) ──

    function test_bindInstitutionKeysRefusesARemovedNode() public {
        _sealAll();
        bytes32 nodeI = _instSetup();
        vm.prank(instAdmin);
        reg.removeNode(nodeI);
        Vr2Signer.Keys memory k = keys.newKeys();
        Vr2Signer.BindSigs memory s = keys.signDigest(k, keys.instDigest(reg, GROUP, nodeI, k));
        vm.prank(instAdmin);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotSigningNode.selector, nodeI));
        reg.bindInstitutionKeys(GROUP, nodeI, k.ed, s.edSig, s.vrf, k.pk, s.pop);
    }

    // ── submitEquivocation: token branch ──

    /// `if (ks.live)` -> true: no KeysUnbound for a set already retired.
    function test_slashOfARetiredSetEmitsNoSecondUnbind() public {
        _sealAll();
        Vr2Signer.Keys memory k = _bind(ka, alice, nodeA);
        vm.prank(alice);
        reg.unbindKeys(ka);
        _record();
        vm.recordLogs();
        _submit(k, 5);
        assertEq(_count(vm.getRecordedLogs(), ValidatorRegistryV2.KeysUnbound.selector), 0);
        assertTrue(reg.tokenSlashed(ka));
    }

    /// Pool status gate (`==`/`||` mutants): no pool.slash for a None or Suspended bond.
    function test_slashSkipsThePoolForANoneOrSuspendedBond() public {
        _sealAll();
        Vr2Signer.Keys memory k = _bind(ka, alice, nodeA);
        Vr2Signer.Keys memory k2 = _bind(kb, bob, _node(bob, kb, bytes32(0), 0));
        _record();
        stk.setStatus(ka, 0);
        stk.setStatus(kb, 4);
        vm.expectCall(address(stk), abi.encodeWithSignature("slash(uint256,bytes32)"), 0);
        _submit(k, 5);
        _submit(k2, 6);
        assertEq(stk.slashedWith(ka), bytes32(0), "None: nothing to slash");
        assertEq(stk.slashedWith(kb), bytes32(0), "Suspended: nothing to slash");
        assertTrue(reg.tokenSlashed(ka) && reg.tokenSlashed(kb), "the registry still records both");
    }

    /// Each slashable status (Active, Unbonding, Exited) reaches the pool.
    function test_slashReachesThePoolForEachSlashableStatus() public {
        _sealAll();
        uint8[3] memory sts = [uint8(1), 2, 3];
        for (uint256 i; i < 3; ++i) {
            address who = address(uint160(0x5000 + i));
            uint256 t = sbt.mint(who);
            sbt.set(t, type(uint64).max);
            stk.set(t, 10_000 ether);
            Vr2Signer.Keys memory k = _bind(t, who, _node(who, t, bytes32(0), 0));
            if (i == 0) _record();
            stk.setStatus(t, sts[i]);
            _submit(k, uint64(100 + i));
            assertTrue(stk.slashedWith(t) != bytes32(0), "slashable status reached the pool");
        }
    }

    /// SBT status gate (`IT` mutant): suspend is called only from Active or Lapsed.
    function test_slashDoesNotSuspendAnSbtThatIsNeitherActiveNorLapsed() public {
        _sealAll();
        Vr2Signer.Keys memory k = _bind(ka, alice, nodeA);
        _record();
        vm.mockCall(address(sbt), abi.encodeWithSignature("statusOf(uint256)", ka), abi.encode(uint8(2)));
        vm.expectCall(address(sbt), abi.encodeWithSignature("suspend(uint256)", ka), 0);
        _submit(k, 5);
        assertTrue(reg.tokenSlashed(ka));
    }

    // ── submitEquivocation: institution branch ──

    /// `institutionSlashed` check -> false: a barred group cannot be barred again with new evidence.
    function test_secondEvidenceAgainstABarredGroupReverts() public {
        _sealAll();
        Vr2Signer.Keys memory k = _bindInst(_instSetup());
        _record();
        _submit(k, 5);
        bytes32 bar = reg.institutionBarEvidence(GROUP);
        uint64 ep = Vr2Votes.epochAt(vm.getBlockTimestamp());
        (bytes memory va, bytes memory sa, bytes memory pa, bytes memory vb, bytes memory sb, bytes memory pb) =
            _ev(k, 6, ep, ep);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.OwnerGroupSlashed.selector, GROUP));
        reg.submitEquivocation(k.ed, va, sa, pa, vb, sb, pb);
        assertEq(reg.institutionBarEvidence(GROUP), bar, "the barring record is not overwritten");
    }

    /// `_instKeys[..].live` -> true: no second InstitutionKeysUnbound for an already-retired set.
    function test_institutionSlashOfARetiredSetEmitsNoSecondUnbind() public {
        _sealAll();
        Vr2Signer.Keys memory k = _bindInst(_instSetup());
        vm.prank(instAdmin);
        reg.unbindInstitutionKeys(GROUP);
        _record();
        vm.recordLogs();
        _submit(k, 5);
        assertEq(_count(vm.getRecordedLogs(), ValidatorRegistryV2.InstitutionKeysUnbound.selector), 0);
        assertTrue(reg.institutionSlashed(GROUP));
    }

    // ── setGenesisHash: msg.sender check ──

    /// A contract called BY a passed proposal (isExecuting is true then) is still not the governor.
    function test_setGenesisHashRefusesAReentrantCallDuringAProposal() public {
        _sealAll();
        GovernanceReentrant r = new GovernanceReentrant();
        vm.expectRevert(ValidatorRegistryV2.NotGovernanceProposal.selector);
        gov.execute(1, address(r), abi.encodeCall(GovernanceReentrant.poke, (reg, GENESIS)));
        assertEq(reg.genesisHash(), bytes32(0));
    }

    // ── _requireFresh: the LATER of the two epochs sets the window ──

    function test_windowFollowsTheLaterOfTheTwoVoteEpochs() public {
        _sealAll();
        Vr2Signer.Keys memory k = _bind(ka, alice, nodeA);
        _record();
        uint64 early = Vr2Votes.epochAt(vm.getBlockTimestamp());
        uint64 late = early + 100; // 100 hours later
        vm.warp((uint256(late) + 1) * E.COMMITTEE_EPOCH_SECONDS + E.COMMITTEE_EVIDENCE_WINDOW_SECONDS - 1);
        // past the early vote's window, inside the late vote's window: accepted either order
        (bytes memory va, bytes memory sa, bytes memory pa, bytes memory vb, bytes memory sb, bytes memory pb) =
            _ev(k, 5, early, late);
        reg.submitEquivocation(k.ed, va, sa, pa, vb, sb, pb);
        assertTrue(reg.tokenSlashed(ka));
    }

    // ── EquivocationEvidence.mldsaVerify length pre-check (fail closed even if 0x0123 says 1) ──

    function test_wrongLengthPqSignatureRefusedEvenIfThePrecompileSaysValid() public {
        _sealAll();
        Vr2Signer.Keys memory k = _bind(ka, alice, nodeA);
        _record();
        uint64 ep = Vr2Votes.epochAt(vm.getBlockTimestamp());
        (bytes memory va, bytes memory sa,, bytes memory vb, bytes memory sb, bytes memory pb) = _ev(k, 5, ep, ep);
        vm.mockCall(address(0x0123), bytes(""), abi.encode(uint256(1))); // a lenient verifier (after signing)
        vm.expectRevert(EquivocationEvidence.BadSignature.selector);
        reg.submitEquivocation(k.ed, va, sa, new bytes(3308), vb, sb, pb);
        vm.expectRevert(EquivocationEvidence.BadSignature.selector);
        reg.submitEquivocation(k.ed, va, sa, new bytes(3310), vb, sb, pb);
        assertFalse(reg.tokenSlashed(ka));
    }

    // ── Vr2GenesisCheck pairing and terms negatives ──

    function _book() internal view returns (Vr2GenesisCheck.Book memory) {
        return Vr2GenesisCheck.Book(address(reg), address(sbt), address(stk), address(gov), address(att), address(this));
    }

    function _expectFail(bytes32 what) internal {
        vm.expectRevert(abi.encodeWithSelector(Vr2GenesisCheck.GenesisCheckFailed.selector, what));
    }

    function test_genesisCheckPairingAndTermsNegatives() public {
        _sealAll();
        vm.etch(address(0x0120), "");
        vm.etch(address(0x0123), "");
        gc.block0(reg, _book());
        vm.mockCall(address(reg), abi.encodeWithSignature("freshness()"), abi.encode(address(0xF00)));
        _expectFail("sbt");
        gc.block0(reg, _book());
        vm.clearMockedCalls();
        vm.mockCall(address(sbt), abi.encodeWithSignature("slasher()"), abi.encode(address(0xBAD)));
        _expectFail("sbt.slasher");
        gc.block0(reg, _book());
        vm.clearMockedCalls();
        vm.mockCall(address(stk), abi.encodeWithSignature("registry()"), abi.encode(address(0xBAD)));
        _expectFail("pool.registry");
        gc.block0(reg, _book());
        vm.clearMockedCalls();
        vm.mockCall(address(gov), abi.encodeWithSignature("quorumBps()"), abi.encode(uint16(1999)));
        _expectFail("governor.terms");
        gc.block0(reg, _book());
    }

    function test_genesisCheckKeyHolderAndInstitutionNegatives() public {
        _sealAll();
        Vr2Signer.Keys memory k = _bind(ka, alice, nodeA);
        gc.keySet(reg, ka);
        ValidatorRegistryV2.KeyHolder memory wrong = ValidatorRegistryV2.KeyHolder(1, kb, bytes32(0));
        vm.mockCall(address(reg), abi.encodeCall(ValidatorRegistryV2.keyHolderOf, (k.ed)), abi.encode(wrong));
        _expectFail("keys.holder");
        gc.keySet(reg, ka);
        vm.clearMockedCalls();
        Vr2Signer.Keys memory ki = _bindInst(_instSetup());
        gc.instKeySet(reg, GROUP);
        ValidatorRegistryV2.KeyHolder memory wrongI = ValidatorRegistryV2.KeyHolder(2, 0, keccak256("other"));
        vm.mockCall(address(reg), abi.encodeCall(ValidatorRegistryV2.keyHolderOf, (ki.ed)), abi.encode(wrongI));
        _expectFail("instKeys.holder");
        gc.instKeySet(reg, GROUP);
        vm.clearMockedCalls();
        ValidatorRegistryV2.KeyHolder memory asToken = ValidatorRegistryV2.KeyHolder(1, 0, GROUP);
        vm.mockCall(address(reg), abi.encodeCall(ValidatorRegistryV2.keyHolderOf, (ki.ed)), abi.encode(asToken));
        _expectFail("instKeys.holder");
        gc.instKeySet(reg, GROUP);
        vm.clearMockedCalls();
        vm.mockCall(address(reg), abi.encodeCall(ValidatorRegistryV2.mldsaPubKeyOf, (ki.ed)), abi.encode(new bytes(1952)));
        _expectFail("mldsa.hash");
        gc.instKeySet(reg, GROUP);
    }
}
