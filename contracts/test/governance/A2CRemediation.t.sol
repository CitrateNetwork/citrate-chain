// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {SbtGovernor} from "../../src/governance/SbtGovernor.sol";
import {ISbtElectorate} from "../../src/governance/ISbtElectorate.sol";
import {PrivilegedSunset} from "../../src/governance/PrivilegedSunset.sol";
import {GovernedParameters} from "../../src/governance/GovernedParameters.sol";
import {FixtureElectorate, Box, ballotHashOf} from "./SbtGovernor.t.sol";
import {GovernanceCeremony} from "./CeremonyBind.t.sol";

/// @title Internal audit remediation for GOV-S1: A2C-05 (INV-I8), A2C-16, A2C-17
/// @notice Remediates: A2C-05, A2C-16, A2C-17 (handoff/A2C_REPORT.md, TOK-A2C 2026-11-30).
contract A2CGovernorTest is Test {
    FixtureElectorate sbt;
    SbtGovernor gov;
    Box box;

    uint64 constant VOTING = 3 days;
    uint64 constant REVEAL = 2 days;
    uint64 constant TIMELOCK = 2 days;
    uint64 constant WINDOW = 7 days;
    uint256 constant N = 10; // live electorate: INV-I8 cap floor(3,300 x 10 / 10,000) = 3

    address constant ATT_A = address(0xA11CE);
    address constant ATT_B = address(0xB0B0);

    uint8 constant AGAINST = 0;
    uint8 constant FOR = 1;

    function _holder(uint256 k) internal pure returns (address) {
        return address(uint160(0x1000 + k));
    }

    function setUp() public {
        vm.warp(1_000_000);
        sbt = new FixtureElectorate();
        gov = new SbtGovernor(ISbtElectorate(address(sbt)), VOTING, REVEAL, TIMELOCK, WINDOW, 1, address(0), PrivilegedSunset(address(0)));
        box = new Box();
        for (uint256 k = 1; k <= N; ++k) {
            sbt.mint(k, _holder(k));
            sbt.setAttestor(k, k <= 6 ? ATT_A : ATT_B); // A backed 6 of 10, B backed 4
        }
        vm.warp(vm.getBlockTimestamp() + 30 days);
    }

    function _skip(uint256 secs) internal {
        vm.warp(vm.getBlockTimestamp() + secs);
    }

    function _proposeClass(SbtGovernor.ProposalClass c) internal returns (uint256 id) {
        vm.prank(_holder(1));
        id = gov.propose(1, uint8(c), address(box), 0, abi.encodeCall(Box.set, (5)));
    }

    function _none() internal pure returns (uint256[] memory) {
        return new uint256[](0);
    }

    function _sealedVote(uint256 id, uint256 k, uint8 support, uint256[] memory dels) internal {
        bytes32 salt = keccak256(abi.encode(id, k));
        bytes32 h = ballotHashOf(address(gov), id, k, support, salt);
        vm.prank(_holder(k));
        gov.commitVote(id, k, h);
        _pending.push(Pending(k, support, salt, dels));
    }

    struct Pending {
        uint256 k;
        uint8 support;
        bytes32 salt;
        uint256[] dels;
    }

    Pending[] internal _pending;

    function _revealAll(uint256 id) internal {
        _skip(VOTING + 1);
        for (uint256 i; i < _pending.length; ++i) {
            Pending storage q = _pending[i];
            vm.prank(_holder(q.k));
            gov.revealVote(id, q.k, q.support, q.salt, q.dels);
        }
        delete _pending;
    }

    // ------------------------------------------------------------ A2C-05: INV-I8

    /// Six tokens of attestor A vote FOR; only floor(33% x 10) = 3 count. B's four count fully.
    function test_attestorClassCapsEachAttestorAtShareOfElectorate() public {
        uint256 id = _proposeClass(SbtGovernor.ProposalClass.Attestor);
        for (uint256 k = 1; k <= 6; ++k) _sealedVote(id, k, FOR, _none());
        for (uint256 k = 7; k <= 10; ++k) _sealedVote(id, k, AGAINST, _none());
        _revealAll(id);
        (uint256 f, uint256 a,) = gov.tally(id);
        assertEq(f, 3, "A capped at 3,300 bps of the snapshot electorate");
        assertEq(a, 3, "B capped too: 4 votes, cap 3");
        assertEq(gov.attestorCounted(id, ATT_A), 3);
        assertEq(gov.attestorCounted(id, ATT_B), 3);
    }

    /// The SBT's own counted share at the snapshot (countedForAttestorVoteAt) binds when it is lower.
    function test_attestorClassUsesSbtCountedShareWhenLower() public {
        sbt.setCountedForAttestor(ATT_A, 2);
        _skip(1); // the snapshot reads the state once every change with time <= snapshot - 1 applied
        uint256 id = _proposeClass(SbtGovernor.ProposalClass.Attestor);
        for (uint256 k = 1; k <= 6; ++k) _sealedVote(id, k, FOR, _none());
        _revealAll(id);
        (uint256 f,,) = gov.tally(id);
        assertEq(f, 2, "countedForAttestorVoteAt(A, snapshot) = 2");
    }

    /// TOK-REV-9 on #567: the cap is taken at the snapshot. Lapses synced mid-vote (or a changed
    /// attestor cap) lower the SBT's CURRENT counted share, but not A's counted total here.
    function test_attestorCapFixedAtSnapshot() public {
        sbt.setCountedForAttestor(ATT_A, 3);
        _skip(1);
        uint256 id = _proposeClass(SbtGovernor.ProposalClass.Attestor);
        _skip(1);
        sbt.setCountedForAttestor(ATT_A, 1); // e.g. permissionless syncAttestation of lapsed A tokens
        for (uint256 k = 1; k <= 6; ++k) _sealedVote(id, k, FOR, _none());
        _revealAll(id);
        (uint256 f,,) = gov.tally(id);
        assertEq(f, 3, "A's cap is min(3 at the snapshot, floor(33% x 10)) = 3, not the moved 1");
    }

    /// Delegators count against their OWN mint attestor's cap, not the voter's.
    function test_attestorCapAppliesPerDelegatorAttestor() public {
        vm.prank(_holder(2));
        gov.delegate(2, 7); // A token delegates to a B token
        vm.prank(_holder(3));
        gov.delegate(3, 7);
        _skip(1);
        uint256 id = _proposeClass(SbtGovernor.ProposalClass.Attestor);
        _sealedVote(id, 1, FOR, _none()); // A: 1
        _sealedVote(id, 4, FOR, _none()); // A: 2
        _sealedVote(id, 5, FOR, _none()); // A: 3 (cap)
        uint256[] memory dels = new uint256[](2);
        dels[0] = 2; // A: over cap, adds 0
        dels[1] = 3; // A: over cap, adds 0
        _sealedVote(id, 7, FOR, dels); // B: 1
        _revealAll(id);
        (uint256 f,,) = gov.tally(id);
        assertEq(f, 4, "3 for A (cap) + 1 for B; A's delegators beyond the cap add nothing");
        assertTrue(gov.counted(id, 2) && gov.counted(id, 3), "over-cap delegators are still marked counted");
    }

    /// A token over the cap still cannot vote twice.
    function test_overCapTokenIsCountedOnce() public {
        uint256 id = _proposeClass(SbtGovernor.ProposalClass.Attestor);
        for (uint256 k = 1; k <= 4; ++k) _sealedVote(id, k, FOR, _none());
        _revealAll(id);
        vm.prank(_holder(4));
        vm.expectRevert();
        gov.revealVote(id, 4, FOR, keccak256(abi.encode(id, uint256(4))), _none());
    }

    /// General and Parameter classes are not capped by attestor.
    function test_otherClassesAreNotAttestorCapped() public {
        uint256 id = _proposeClass(SbtGovernor.ProposalClass.General);
        for (uint256 k = 1; k <= 6; ++k) {
            vm.prank(_holder(k));
            gov.castVote(id, k, FOR, _none());
        }
        (uint256 f,,) = gov.tally(id);
        assertEq(f, 6);
        uint256 idP = _proposeClass(SbtGovernor.ProposalClass.Parameter);
        for (uint256 k = 1; k <= 6; ++k) _sealedVote(idP, k, FOR, _none());
        _revealAll(idP);
        (f,,) = gov.tally(idP);
        assertEq(f, 6);
        assertEq(gov.attestorCounted(idP, ATT_A), 0);
    }

    function test_attestorShareCapIsOwnerValue() public view {
        assertEq(gov.ATTESTOR_SHARE_CAP_BPS(), 3_300);
    }

    // ------------------------------------------------------------ A2C-17

    /// The proposal threshold: a live token at least 30 days old (owner, INV-V4).
    function test_proposeNeedsLiveTokenThirtyDaysOld() public {
        sbt.mint(11, _holder(11));
        vm.prank(_holder(11));
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotLive.selector, 11));
        gov.propose(11, uint8(SbtGovernor.ProposalClass.General), address(box), 0, "");
        sbt.setLive(2, false);
        vm.prank(_holder(2));
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotLive.selector, 2));
        gov.propose(2, uint8(SbtGovernor.ProposalClass.General), address(box), 0, "");
        _skip(30 days);
        vm.prank(_holder(11));
        gov.propose(11, uint8(SbtGovernor.ProposalClass.General), address(box), 0, "");
    }

    function test_proposeRefusesCodelessTarget() public {
        address eoa = address(0xE0A);
        vm.prank(_holder(1));
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NoCode.selector, eoa));
        gov.propose(1, uint8(SbtGovernor.ProposalClass.General), eoa, 0, "");
    }

    function test_executeRefusesTargetWhoseCodeIsGone() public {
        uint256 id = _proposeClass(SbtGovernor.ProposalClass.General);
        vm.prank(_holder(1));
        gov.castVote(id, 1, FOR, _none());
        _skip(VOTING + 1);
        gov.queue(id);
        _skip(TIMELOCK);
        vm.etch(address(box), "");
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NoCode.selector, address(box)));
        gov.execute(id);
    }

    /// No on-chain view takes the salt: ballotHash(uint256,uint256,uint8,bytes32) is gone, so a
    /// client never sends the salt to a node through eth_call.
    function test_noBallotHashViewTakesTheSalt() public {
        (bool ok,) = address(gov).staticcall(
            abi.encodeWithSignature("ballotHash(uint256,uint256,uint8,bytes32)", 0, 1, FOR, bytes32(uint256(7)))
        );
        assertFalse(ok, "ballotHash view removed");
    }

    /// The commitment the governor checks is exactly the documented encoding.
    function test_sealedBallotEncodingMatchesDocumentedHash() public {
        uint256 id = _proposeClass(SbtGovernor.ProposalClass.Parameter);
        bytes32 salt = keccak256("x");
        bytes32 h = keccak256(abi.encode(block.chainid, address(gov), id, uint256(1), FOR, salt));
        vm.prank(_holder(1));
        gov.commitVote(id, 1, h);
        _skip(VOTING + 1);
        vm.prank(_holder(1));
        gov.revealVote(id, 1, FOR, salt, _none());
        (uint256 f,,) = gov.tally(id);
        assertEq(f, 1);
    }
}

/// @title A2C-16: multi-level rollback and the marketplace fee's full bounds
contract A2CParametersTest is GovernanceCeremony {
    FixtureElectorate sbt;
    SbtGovernor gov;
    GovernedParameters params;
    PrivilegedSunset sunset;
    bytes32 FEE;

    address bob = address(0xB0B);
    address guardian = address(0x6A2D);
    address emergency = address(0xE3E3);
    uint256 constant K1 = 1;

    function setUp() public {
        vm.warp(1_000_000);
        sbt = new FixtureElectorate();
        sbt.mint(K1, bob);
        // Block-0 ceremony path: CREATE2 factory, real initcodes, bind, seal.
        sunset = PrivilegedSunset(_create2("PrivilegedSunset", _sunsetInit(address(this), uint64(block.timestamp + 365 days))));
        gov = SbtGovernor(_create2("SbtGovernor", _govInit(ISbtElectorate(address(sbt)), guardian, sunset)));
        sunset.bindGovernor(address(gov));
        sunset.seal();
        FEE = keccak256("fees.marketplace_fee_bps");
        params = new GovernedParameters(address(gov), _fee(0, 100), emergency);
        vm.warp(vm.getBlockTimestamp() + 30 days);
    }

    function _fee(uint256 lo, uint256 step) internal view returns (GovernedParameters.Init[] memory a) {
        a = new GovernedParameters.Init[](1);
        a[0] = GovernedParameters.Init({id: FEE, value: 1_000, min: lo, max: 1_500, maxStep: step});
    }

    function deployParams(GovernedParameters.Init[] memory a) external returns (GovernedParameters) {
        return new GovernedParameters(address(gov), a, emergency);
    }

    function _skip(uint256 secs) internal {
        vm.warp(vm.getBlockTimestamp() + secs);
    }

    function _changeFee(uint256 to) internal {
        vm.prank(bob);
        uint256 id = gov.propose(K1, uint8(SbtGovernor.ProposalClass.Parameter), address(params), 0,
            abi.encodeCall(GovernedParameters.set, (FEE, to)));
        bytes32 salt = keccak256(abi.encode(to));
        bytes32 h = ballotHashOf(address(gov), id, K1, 1, salt);
        vm.prank(bob);
        gov.commitVote(id, K1, h);
        _skip(VOTING + 1);
        vm.prank(bob);
        gov.revealVote(id, K1, 1, salt, new uint256[](0));
        _skip(REVEAL);
        gov.queue(id);
        _skip(TIMELOCK);
        gov.execute(id);
    }

    function test_rollbackWalksBackEveryGovernedChange() public {
        _changeFee(1_100);
        _changeFee(1_200);
        _changeFee(1_300);
        assertEq(params.rollbackDepth(FEE), 3);
        vm.startPrank(emergency);
        params.rollback(FEE);
        assertEq(params.value(FEE), 1_200);
        params.rollback(FEE);
        assertEq(params.value(FEE), 1_100);
        params.rollback(FEE);
        assertEq(params.value(FEE), 1_000);
        assertEq(params.rollbackDepth(FEE), 0);
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.NothingToRollBack.selector, FEE));
        params.rollback(FEE);
        vm.stopPrank();
    }

    /// A rollback only returns to a value governance itself set, one change at a time, so every
    /// rolled-back value stays within bounds and within one step of the value it replaces.
    function test_rollbackNeverPassesTheGenesisValue() public {
        _changeFee(1_100);
        vm.prank(emergency);
        params.rollback(FEE);
        _changeFee(900);
        vm.prank(emergency);
        params.rollback(FEE);
        assertEq(params.value(FEE), 1_000, "back to genesis, never below it");
        vm.prank(emergency);
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.NothingToRollBack.selector, FEE));
        params.rollback(FEE);
    }

    /// Owner 2026-11-30 06:45Z: marketplace fee [0, 1,500] bps, step 100.
    function test_feeMinAndStepAreFixed() public {
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.FixedValueMismatch.selector, FEE));
        this.deployParams(_fee(100, 100));
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.FixedValueMismatch.selector, FEE));
        this.deployParams(_fee(0, 200));
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.FixedValueMismatch.selector, FEE));
        this.deployParams(_fee(0, 50));
        (uint256 lo, uint256 hi, uint256 step) = params.bounds(FEE);
        assertEq(lo, 0);
        assertEq(hi, 1_500);
        assertEq(step, 100);
    }
}
