// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {SbtGovernor} from "../../src/governance/SbtGovernor.sol";
import {ISbtElectorate} from "../../src/governance/ISbtElectorate.sol";
import {PrivilegedSunset} from "../../src/governance/PrivilegedSunset.sol";
import {GovernedParameters, IClassGovernor} from "../../src/governance/GovernedParameters.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";
import {InitialAdmin} from "../../src/lib/InitialAdmin.sol";
import {FixtureElectorate, ballotHashOf} from "./SbtGovernor.t.sol";

/// @title GovernedParametersTest: TOK1B GOV-S1 G1-2, INV-P1..P4, BDD 04 F5
contract GovernedParametersTest is Test {
    FixtureElectorate sbt;
    SbtGovernor gov;
    GovernedParameters params;

    uint64 constant VOTING = 3 days;
    uint64 constant REVEAL = 2 days;
    uint64 constant TIMELOCK = 2 days;
    uint64 constant WINDOW = 7 days;
    uint256 constant STEP = 100; // test value; real steps are [open] and set at genesis
    address bob = address(0xB0B);
    uint256 constant K1 = 1;
    bytes32 FEE;

    function _skip(uint256 secs) internal {
        vm.warp(vm.getBlockTimestamp() + secs);
    }

    function _init(bytes32 id, uint256 v, uint256 lo, uint256 hi, uint256 step)
        internal
        pure
        returns (GovernedParameters.Init memory)
    {
        return GovernedParameters.Init({id: id, value: v, min: lo, max: hi, maxStep: step});
    }

    function _feeOnly() internal view returns (GovernedParameters.Init[] memory a) {
        a = new GovernedParameters.Init[](1);
        a[0] = _init(FEE, E.FEES_MARKETPLACE_FEE_BPS, 0, E.FEES_MARKETPLACE_FEE_MAX_BPS, STEP);
    }

    /// @dev Deploy through an external call: a constructor revert directly after
    ///      vm.expectRevert in the test frame ends the test early (only the first check ran).
    function deployParams(address g, GovernedParameters.Init[] memory a) external returns (GovernedParameters) {
        return new GovernedParameters(g, a, address(0));
    }

    function setUp() public {
        vm.warp(1_000_000);
        sbt = new FixtureElectorate();
        sbt.mint(K1, bob);
        gov = new SbtGovernor(ISbtElectorate(address(sbt)), VOTING, REVEAL, TIMELOCK, WINDOW, 1, address(0), PrivilegedSunset(address(0)));
        FEE = keccak256("fees.marketplace_fee_bps");
        params = new GovernedParameters(address(gov), _feeOnly(), address(0));
        _skip(30 days);
    }

    /// Runs a Parameter-class proposal through a sealed ballot to Queued; returns its id.
    function _passParameter(bytes memory data) internal returns (uint256 id) {
        vm.prank(bob);
        id = gov.propose(K1, uint8(SbtGovernor.ProposalClass.Parameter), address(params), 0, data);
        bytes32 salt = keccak256("s");
        bytes32 h = ballotHashOf(address(gov), id, K1, 1, salt);
        vm.prank(bob);
        gov.commitVote(id, K1, h);
        _skip(VOTING + 1);
        vm.prank(bob);
        gov.revealVote(id, K1, 1, salt, new uint256[](0));
        _skip(REVEAL);
        gov.queue(id);
    }

    // F5 "Parameters move only within bounds": 30% reverts because the bound is 15% (INV-P1).
    function test_feeAboveBoundReverts() public {
        uint256 id = _passParameter(abi.encodeCall(GovernedParameters.set, (FEE, 3_000)));
        _skip(TIMELOCK);
        bytes memory inner = abi.encodeWithSelector(GovernedParameters.OutOfBounds.selector, FEE, 3_000, 0, 1_500);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.CallFailed.selector, inner));
        gov.execute(id);
        assertEq(params.value(FEE), 1_000);
    }

    // ...and a valid change waits out the timelock and moves at most one step (INV-P2, INV-P3).
    function test_validChangeAfterTimelockOneStep() public {
        uint256 id = _passParameter(abi.encodeCall(GovernedParameters.set, (FEE, 1_100)));
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.WrongState.selector, id));
        gov.execute(id);
        _skip(TIMELOCK);
        gov.execute(id);
        assertEq(params.value(FEE), 1_100);
    }

    function test_stepTooLargeReverts() public {
        uint256 id = _passParameter(abi.encodeCall(GovernedParameters.set, (FEE, 1_500)));
        _skip(TIMELOCK);
        bytes memory inner =
            abi.encodeWithSelector(GovernedParameters.StepTooLarge.selector, FEE, 1_000, 1_500, STEP);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.CallFailed.selector, inner));
        gov.execute(id);
    }

    // Only a sealed Parameter-class proposal reaches `set`; a General proposal cannot.
    function test_generalProposalCannotSetParameters() public {
        vm.prank(bob);
        uint256 id = gov.propose(K1, uint8(SbtGovernor.ProposalClass.General), address(params), 0,
            abi.encodeCall(GovernedParameters.set, (FEE, 1_100)));
        vm.prank(bob);
        gov.castVote(id, K1, 1, new uint256[](0));
        _skip(VOTING + 1);
        gov.queue(id);
        _skip(TIMELOCK);
        bytes memory inner = abi.encodeWithSelector(GovernedParameters.NotParameterProposal.selector, address(gov));
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.CallFailed.selector, inner));
        gov.execute(id);
    }

    function test_directCallReverts() public {
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.NotParameterProposal.selector, bob));
        params.set(FEE, 1_100);
        vm.prank(address(gov)); // the governor address, but not executing a Parameter proposal
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.NotParameterProposal.selector, address(gov)));
        params.set(FEE, 1_100);
    }

    // F5 "Constants cannot be changed" (INV-P4).
    function test_immutableConstantsRefused() public {
        bytes32[3] memory fixedIds = [params.MAX_SUPPLY(), params.HALVING_PERIOD(), params.ALLOCATION()];
        for (uint256 i; i < 3; ++i) {
            GovernedParameters.Init[] memory a = new GovernedParameters.Init[](2);
            a[0] = _feeOnly()[0];
            a[1] = _init(fixedIds[i], 1, 0, 2, 1);
            vm.expectRevert(abi.encodeWithSelector(GovernedParameters.Immutable.selector, fixedIds[i]));
            this.deployParams(address(gov), a);
        }
        bytes32 maxSupply = params.MAX_SUPPLY();
        uint256 id = _passParameter(abi.encodeCall(GovernedParameters.set, (maxSupply, 1)));
        _skip(TIMELOCK);
        bytes memory inner = abi.encodeWithSelector(GovernedParameters.UnknownParameter.selector, maxSupply);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.CallFailed.selector, inner));
        gov.execute(id);
    }

    function test_constructorChecks() public {
        GovernedParameters.Init[] memory a = new GovernedParameters.Init[](1);
        a[0] = _init(FEE, 1_000, 0, 3_000, STEP); // bound above the paper's 15%
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.FixedValueMismatch.selector, FEE));
        this.deployParams(address(gov), a);
        a[0] = _init(FEE, 900, 0, 1_500, STEP); // start other than 10%
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.FixedValueMismatch.selector, FEE));
        this.deployParams(address(gov), a);
        a[0] = _init(FEE, 1_000, 0, 1_500, 0); // zero step
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.BadBounds.selector, FEE));
        this.deployParams(address(gov), a);
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.MissingRequired.selector, FEE));
        this.deployParams(address(gov), new GovernedParameters.Init[](0));
        GovernedParameters.Init[] memory d = new GovernedParameters.Init[](2);
        d[0] = _feeOnly()[0];
        d[1] = _feeOnly()[0];
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.Duplicate.selector, FEE));
        this.deployParams(address(gov), d);
        vm.expectRevert(InitialAdmin.InitialAdmin_Zero.selector);
        this.deployParams(address(0), _feeOnly());
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        this.deployParams(InitialAdmin.CREATE2_FACTORY, _feeOnly());
    }

    function testFuzz_setStaysInBoundsAndOneStep(uint256 to) public {
        uint256 id = _passParameter(abi.encodeCall(GovernedParameters.set, (FEE, to)));
        _skip(TIMELOCK);
        (bool ok,) = address(gov).call(abi.encodeCall(SbtGovernor.execute, (id)));
        uint256 v = params.value(FEE);
        assertLe(v, 1_500, "INV-P1 max");
        uint256 delta = v > 1_000 ? v - 1_000 : 1_000 - v;
        assertLe(delta, STEP, "INV-P3");
        if (ok) assertEq(v, to);
        else assertEq(v, 1_000);
    }

    // TOK-AUD A1-5 survivors: genesis-time refusals (INV-P1) and unknown ids.
    function test_constructorRefusesOutOfBoundsParameters() public {
        bytes32 other = keccak256("test.other");
        GovernedParameters.Init[] memory a = new GovernedParameters.Init[](2);
        a[0] = _feeOnly()[0];
        a[1] = _init(other, 5, 6, 10, 1); // value below min
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.BadBounds.selector, other));
        this.deployParams(address(gov), a);
        a[1] = _init(other, 11, 0, 10, 1); // value above max
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.BadBounds.selector, other));
        this.deployParams(address(gov), a);
        a[1] = _init(other, 5, 10, 4, 1); // min above max
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.BadBounds.selector, other));
        this.deployParams(address(gov), a);
        a[1] = _init(other, 5, 0, 10, 0); // zero step
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.BadBounds.selector, other));
        this.deployParams(address(gov), a);
    }

    function test_constructorRefusesDuplicateParameter() public {
        bytes32 other = keccak256("test.other");
        GovernedParameters.Init[] memory a = new GovernedParameters.Init[](3);
        a[0] = _feeOnly()[0];
        a[1] = _init(other, 5, 0, 10, 1);
        a[2] = _init(other, 6, 0, 10, 1);
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.Duplicate.selector, other));
        this.deployParams(address(gov), a);
    }

    function test_constructorRequiresFeeParameter() public {
        GovernedParameters.Init[] memory a = new GovernedParameters.Init[](1);
        a[0] = _init(keccak256("test.other"), 5, 0, 10, 1);
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.MissingRequired.selector, FEE));
        this.deployParams(address(gov), a);
    }

    function test_unknownIdViewsRevert() public {
        bytes32 nope = keccak256("nope");
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.UnknownParameter.selector, nope));
        params.value(nope);
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.UnknownParameter.selector, nope));
        params.bounds(nope);
        bytes32[] memory ids = params.ids();
        assertEq(ids.length, 1);
        assertEq(ids[0], FEE);
        (uint256 lo, uint256 hi, uint256 step) = params.bounds(FEE);
        assertEq(lo, 0);
        assertEq(hi, 1_500);
        assertEq(step, STEP);
    }

    function test_setUnknownOrNoChangeRefused() public {
        bytes32 nope = keccak256("nope");
        uint256 id = _passParameter(abi.encodeCall(GovernedParameters.set, (nope, 1)));
        _skip(TIMELOCK);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.CallFailed.selector,
            abi.encodeWithSelector(GovernedParameters.UnknownParameter.selector, nope)));
        gov.execute(id);
        uint256 id2 = _passParameter(abi.encodeCall(GovernedParameters.set, (FEE, 1_000)));
        _skip(TIMELOCK);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.CallFailed.selector,
            abi.encodeWithSelector(GovernedParameters.NoChange.selector, FEE)));
        gov.execute(id2);
    }
}
