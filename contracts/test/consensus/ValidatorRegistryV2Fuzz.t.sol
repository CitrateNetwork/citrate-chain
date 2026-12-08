// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {ValidatorRegistryV2} from "../../src/consensus/ValidatorRegistryV2.sol";
import {EquivocationEvidence} from "../../src/consensus/EquivocationEvidence.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";
import {FixtureSBT, FixturePool, FixtureAttestors, FixtureGovernor} from "./ValidatorRegistryV2.t.sol";
import {SigOracles} from "./helpers/SigOracles.sol";
import {Vr2Signer, Vr2Votes} from "./helpers/Vr2Signer.sol";

/// @title ValidatorRegistryV2FuzzTest: revert paths without a test elsewhere, and fuzzed access,
///        seal, genesis-hash, evidence-window and exit-gate properties (owner's adversarial ask)
/// @notice Signature oracles, no mocked verifier.
contract ValidatorRegistryV2FuzzTest is Test {
    bytes32 internal constant GENESIS = keccak256("tok1b-genesis");

    ValidatorRegistryV2 internal reg;
    FixtureSBT internal sbt;
    FixturePool internal stk;
    FixtureGovernor internal gov;
    FixtureAttestors internal att;
    Vr2Signer internal keys;
    address internal alice = address(0xA11CE);
    address internal kyb = address(0xA77E);
    address internal instAdmin = address(0xAD);
    uint256 internal ka;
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
        reg.bindMemberSbt(address(sbt));
        reg.bindGrantPool(address(stk));
        reg.bindGovernor(address(gov));
        reg.seal();
        keys = new Vr2Signer();
        ka = sbt.mint(alice);
        sbt.set(ka, type(uint64).max);
        stk.set(ka, 10_000 ether);
        nodeA = _node(alice, ka, bytes32(0), 0);
    }

    function _node(address caller, uint256 t, bytes32 inst, uint8 cls) internal returns (bytes32) {
        bytes32 nk = keys.nodeKey();
        bytes memory sig = keys.signNode(reg, nk, t, inst, cls);
        vm.prank(caller);
        return reg.registerNode(nk, sig, t, inst, cls);
    }

    function _bind() internal returns (Vr2Signer.Keys memory k) {
        k = keys.newKeys();
        Vr2Signer.BindSigs memory s = keys.signDigest(k, keys.tokenDigest(reg, ka, nodeA, k));
        vm.prank(alice);
        reg.bindKeys(ka, nodeA, k.ed, s.edSig, s.vrf, k.bls, k.blsPop, k.pk, s.pop);
    }

    // ───────────────────── revert paths not covered elsewhere ─────────────────────

    function test_retireInstitutionByAStrangerReverts() public {
        bytes32 inst = keccak256("inst");
        vm.prank(kyb);
        reg.registerInstitution(inst, keccak256("grp"), instAdmin);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotRegistrar.selector, inst));
        reg.retireInstitution(inst);
        vm.prank(instAdmin);
        reg.retireInstitution(inst);
        vm.prank(kyb);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.InstitutionNotActive.selector, inst));
        reg.retireInstitution(inst);
    }

    function test_removeNodeUnknownOrRemovedReverts() public {
        bytes32 ghost = keccak256("ghost");
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NodeNotLive.selector, ghost));
        reg.removeNode(ghost);
        vm.prank(alice);
        reg.removeNode(nodeA);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NodeNotLive.selector, nodeA));
        reg.removeNode(nodeA);
    }

    function testFuzz_removeNodeOnlyByItsController(address caller) public {
        vm.assume(caller != alice);
        vm.prank(caller);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotNodeController.selector, nodeA));
        reg.removeNode(nodeA);
        // institution node: the admin or the operator, nobody else
        bytes32 inst = keccak256("inst");
        vm.prank(kyb);
        reg.registerInstitution(inst, keccak256("grp"), instAdmin);
        vm.prank(instAdmin);
        reg.offerStaff(inst, ka);
        vm.prank(alice);
        reg.acceptStaff(inst, ka);
        bytes32 nodeI = _node(instAdmin, ka, inst, 2);
        vm.assume(caller != instAdmin);
        vm.prank(caller);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotNodeController.selector, nodeI));
        reg.removeNode(nodeI);
    }

    // ───────────────────────────── access and the seal ─────────────────────────────

    /// Before the seal, only the ceremony deployer binds or seals.
    function testFuzz_onlyTheDeployerBindsBeforeTheSeal(address caller, uint8 which) public {
        vm.assume(caller != address(this));
        ValidatorRegistryV2 r = new ValidatorRegistryV2(address(this), att);
        vm.prank(caller);
        vm.expectRevert(ValidatorRegistryV2.NotCeremonyDeployer.selector);
        _deployerCall(r, which % 4);
    }

    /// After the seal nobody binds or seals again, the deployer included.
    function testFuzz_nothingBindsAfterTheSeal(address caller, uint8 which) public {
        vm.prank(caller);
        if (caller == address(this)) vm.expectRevert(ValidatorRegistryV2.Sealed.selector);
        else vm.expectRevert(ValidatorRegistryV2.NotCeremonyDeployer.selector);
        _deployerCall(reg, which % 4);
        assertEq(address(reg.sbt()), address(sbt));
        assertEq(address(reg.grantPool()), address(stk));
        assertEq(address(reg.governor()), address(gov));
    }

    function _deployerCall(ValidatorRegistryV2 r, uint8 which) internal {
        if (which == 0) r.bindMemberSbt(address(sbt));
        else if (which == 1) r.bindGrantPool(address(stk));
        else if (which == 2) r.bindGovernor(address(gov));
        else r.seal();
    }

    /// Only the token's holder binds its keys.
    function testFuzz_onlyTheHolderBindsKeys(address caller) public {
        vm.assume(caller != alice);
        Vr2Signer.Keys memory k = keys.newKeys();
        Vr2Signer.BindSigs memory s = keys.signDigest(k, keys.tokenDigest(reg, ka, nodeA, k));
        vm.prank(caller);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotTokenHolder.selector, ka));
        reg.bindKeys(ka, nodeA, k.ed, s.edSig, s.vrf, k.bls, k.blsPop, k.pk, s.pop);
    }

    // ───────────────────────────── the genesis hash ─────────────────────────────

    /// recordGenesisHash records blockhash(0) exactly when it is available (blocks 1..256), once.
    function testFuzz_recordGenesisHashOnlyWhileBlockZeroIsVisible(uint256 n) public {
        n = bound(n, 1, 2_000);
        vm.roll(n);
        vm.setBlockhash(0, GENESIS);
        bytes32 seen = blockhash(0);
        if (seen == bytes32(0)) {
            vm.expectRevert(ValidatorRegistryV2.GenesisHashUnavailable.selector);
            reg.recordGenesisHash();
            assertEq(reg.genesisHash(), bytes32(0));
            assertGt(n, 256, "blockhash(0) is visible in blocks 1..256");
        } else {
            reg.recordGenesisHash();
            assertEq(reg.genesisHash(), GENESIS);
            assertEq(reg.genesisHashSetAt(), uint64(vm.getBlockTimestamp()));
            vm.expectRevert(ValidatorRegistryV2.GenesisAlreadyRecorded.selector);
            reg.recordGenesisHash();
        }
    }

    /// Only a Parameter- or Attestor-class proposal recovers the hash; anyone else never.
    function testFuzz_setGenesisHashOnlyByGovernance(address caller, bytes32 h, uint8 cls) public {
        vm.assume(caller != address(gov));
        vm.prank(caller);
        vm.expectRevert(ValidatorRegistryV2.NotGovernanceProposal.selector);
        reg.setGenesisHash(h);
        cls = uint8(bound(cls, 0, 2));
        bytes memory call = abi.encodeCall(ValidatorRegistryV2.setGenesisHash, (h));
        if (cls == 0) {
            vm.expectRevert(ValidatorRegistryV2.NotGovernanceProposal.selector);
        } else if (h == bytes32(0)) {
            vm.expectRevert(ValidatorRegistryV2.ZeroId.selector);
        }
        gov.execute(cls, address(reg), call);
        if (cls != 0 && h != bytes32(0)) assertEq(reg.genesisHash(), h);
    }

    // ───────────────────────────── evidence window ─────────────────────────────

    /// Evidence for a vote of epoch e lands until max((e + 1) * EPOCH, setAt) + W, and never after.
    function testFuzz_evidenceWindowEdge(uint256 dt) public {
        Vr2Signer.Keys memory k = _bind();
        vm.roll(10);
        vm.setBlockhash(0, GENESIS);
        reg.recordGenesisHash();
        uint64 e = Vr2Votes.epochAt(vm.getBlockTimestamp());
        bytes memory va = Vr2Votes.vote(uint64(block.chainid), GENESIS, e, 7, "x");
        bytes memory vb = Vr2Votes.vote(uint64(block.chainid), GENESIS, e, 7, "y");
        (bytes memory sa, bytes memory pa) = keys.signVote(k, va);
        (bytes memory sb, bytes memory pb) = keys.signVote(k, vb);
        uint256 start = (uint256(e) + 1) * E.COMMITTEE_EPOCH_SECONDS;
        uint256 setAt = reg.genesisHashSetAt();
        if (setAt > start) start = setAt;
        uint256 until = start + E.COMMITTEE_EVIDENCE_WINDOW_SECONDS;
        dt = bound(dt, 0, 2 * E.COMMITTEE_EVIDENCE_WINDOW_SECONDS);
        vm.warp(vm.getBlockTimestamp() + dt);
        if (vm.getBlockTimestamp() > until) {
            vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.EvidenceTooOld.selector, e, until));
            reg.submitEquivocation(k.ed, va, sa, pa, vb, sb, pb);
            assertFalse(reg.tokenSlashed(ka));
        } else {
            reg.submitEquivocation(k.ed, va, sa, pa, vb, sb, pb);
            assertTrue(reg.tokenSlashed(ka));
        }
    }

    // ───────────────────────────── the exit gate ─────────────────────────────

    /// Whatever the order of exit request, genesis-hash recovery and finalize, a release never
    /// happens before exitEffectiveAt, while the hash is unset, or with an unlock before
    /// genesisHashSetAt + W + EPOCH.
    function testFuzz_exitNeverUnlocksBeforeTheGenesisClock(uint256 dRecord, uint256 dFinal, bool governance)
        public
    {
        _bind();
        vm.prank(alice);
        reg.requestExit(ka);
        uint64 eff = reg.exitEffectiveAt(ka);
        dRecord = bound(dRecord, 0, 30 days);
        dFinal = bound(dFinal, 0, 30 days);
        vm.warp(vm.getBlockTimestamp() + dRecord);
        if (governance) {
            vm.roll(1_000); // the 256-block window was missed
            gov.execute(1, address(reg), abi.encodeCall(ValidatorRegistryV2.setGenesisHash, (GENESIS)));
        } else {
            vm.roll(10);
            vm.setBlockhash(0, GENESIS);
            reg.recordGenesisHash();
        }
        // finalize either before or after the record (dFinal from the request time)
        uint256 t = vm.getBlockTimestamp() - dRecord + dFinal;
        if (t < vm.getBlockTimestamp()) t = vm.getBlockTimestamp(); // time never runs backwards
        vm.warp(t);
        try reg.finalizeExit(ka) {
            assertGe(vm.getBlockTimestamp(), eff, "released before exitEffectiveAt");
            assertTrue(reg.genesisHash() != bytes32(0), "released with the hash unset");
            assertGe(
                vm.getBlockTimestamp() + stk.unbondingSeconds(),
                uint256(reg.genesisHashSetAt()) + E.COMMITTEE_EVIDENCE_WINDOW_SECONDS + E.COMMITTEE_EPOCH_SECONDS,
                "unlock before the evidence clock"
            );
            assertEq(stk.released(ka), 1);
        } catch {
            assertEq(stk.released(ka), 0);
        }
    }

    /// Without a recorded hash no exit ever finalizes, at any time.
    function testFuzz_noExitWhileTheGenesisHashIsUnset(uint256 dt) public {
        vm.prank(alice);
        reg.requestExit(ka);
        dt = bound(dt, 0, 365 days);
        vm.warp(vm.getBlockTimestamp() + dt);
        vm.expectRevert();
        reg.finalizeExit(ka);
        assertEq(stk.released(ka), 0);
    }

    // ───────────────────────────── evidence framing ─────────────────────────────

    /// Any vote that is not exactly 173 bytes is refused before any signature is checked.
    function testFuzz_badVoteLengthRefused(uint256 len) public {
        Vr2Signer.Keys memory k = _bind();
        vm.roll(10);
        vm.setBlockhash(0, GENESIS);
        reg.recordGenesisHash();
        len = bound(len, 0, 600);
        vm.assume(len != 173);
        bytes memory v = new bytes(len);
        vm.expectRevert(abi.encodeWithSelector(EquivocationEvidence.BadVoteLength.selector, len));
        reg.submitEquivocation(k.ed, v, new bytes(64), new bytes(3309), v, new bytes(64), new bytes(3309));
    }
}
