// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {SbtGovernor} from "../../src/governance/SbtGovernor.sol";
import {ISbtElectorate} from "../../src/governance/ISbtElectorate.sol";
import {PrivilegedSunset} from "../../src/governance/PrivilegedSunset.sol";
import {GovernedParameters, IClassGovernor} from "../../src/governance/GovernedParameters.sol";
import {FixtureElectorate, Box} from "./SbtGovernor.t.sol";
import {InitialAdmin} from "../../src/lib/InitialAdmin.sol";

/// @title EmergencySunsetTest: TOK1B GOV-S1 G1-3, INV-P5, white paper G.7 privileged roles
contract EmergencySunsetTest is Test {
    FixtureElectorate sbt;
    PrivilegedSunset sunset;
    SbtGovernor gov;
    GovernedParameters params;
    Box box;

    uint64 constant VOTING = 3 days;
    uint64 constant REVEAL = 2 days;
    uint64 constant TIMELOCK = 2 days;
    uint64 constant WINDOW = 7 days;
    address bob = address(0xB0B);
    address guardian = address(0x6A12D);
    address emergency = address(0xE3E3);
    address activator = address(0xAC7);
    uint256 constant K1 = 1;
    uint256 constant BACKSTOP = 365 days; // test value; the real latest GM is an owner value
    bytes32 FEE;

    function _skip(uint256 secs) internal {
        vm.warp(vm.getBlockTimestamp() + secs);
    }

    function setUp() public {
        vm.warp(1_000_000);
        sbt = new FixtureElectorate();
        sbt.mint(K1, bob);
        sunset = new PrivilegedSunset(activator, uint64(block.timestamp + BACKSTOP));
        gov = new SbtGovernor(ISbtElectorate(address(sbt)), VOTING, REVEAL, TIMELOCK, WINDOW, 1, guardian, sunset);
        FEE = keccak256("fees.marketplace_fee_bps");
        GovernedParameters.Init[] memory a = new GovernedParameters.Init[](1);
        a[0] = GovernedParameters.Init({id: FEE, value: 1_000, min: 0, max: 1_500, maxStep: 100});
        params = new GovernedParameters(address(gov), a, emergency);
        box = new Box();
        _skip(30 days);
    }

    function _queuedGeneral() internal returns (uint256 id) {
        vm.prank(bob);
        id = gov.propose(K1, uint8(SbtGovernor.ProposalClass.General), address(box), 0, abi.encodeCall(Box.set, (9)));
        vm.prank(bob);
        gov.castVote(id, K1, 1, new uint256[](0));
        _skip(VOTING + 1);
        gov.queue(id);
    }

    function _changeFee(uint256 to) internal {
        vm.prank(bob);
        uint256 id = gov.propose(K1, uint8(SbtGovernor.ProposalClass.Parameter), address(params), 0,
            abi.encodeCall(GovernedParameters.set, (FEE, to)));
        bytes32 salt = keccak256(abi.encode(to));
        bytes32 h = gov.ballotHash(id, K1, 1, salt);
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

    // Guardian: only cancel a queued action.
    function test_guardianCancelsQueuedProposal() public {
        uint256 id = _queuedGeneral();
        vm.prank(guardian);
        gov.cancel(id);
        assertEq(uint8(gov.state(id)), uint8(SbtGovernor.ProposalState.Canceled));
        _skip(TIMELOCK);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.WrongState.selector, id));
        gov.execute(id);
        assertEq(box.value(), 0);
    }

    function test_onlyGuardianCancelsAndOnlyQueued() public {
        uint256 id = _queuedGeneral();
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotGuardian.selector, bob));
        gov.cancel(id);
        vm.prank(bob);
        uint256 active = gov.propose(K1, uint8(SbtGovernor.ProposalClass.General), address(box), 0, "");
        vm.prank(guardian);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.WrongState.selector, active));
        gov.cancel(active);
    }

    // Emergency multisig: only roll a parameter back, within its bounds.
    function test_emergencyRollsBackLastChange() public {
        _changeFee(1_100);
        assertEq(params.value(FEE), 1_100);
        vm.prank(emergency);
        params.rollback(FEE);
        assertEq(params.value(FEE), 1_000);
        vm.prank(emergency);
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.NothingToRollBack.selector, FEE));
        params.rollback(FEE);
    }

    function test_onlyEmergencyRollsBack() public {
        _changeFee(1_100);
        vm.prank(guardian);
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.NotEmergency.selector, guardian));
        params.rollback(FEE);
    }

    // INV-P5: both roles expire at GM + 12 months, fixed on chain once.
    function test_rolesExpireTwelveMonthsAfterGm() public {
        vm.prank(activator);
        sunset.recordMainnet();
        uint64 gm = sunset.gmAt();
        assertEq(sunset.expiresAt(), gm + 12 * 2_629_800);
        _changeFee(1_100);
        uint256 id = _queuedGeneral();
        vm.warp(sunset.expiresAt());
        assertFalse(sunset.privilegedActive());
        vm.prank(guardian);
        vm.expectRevert(SbtGovernor.GuardianExpired.selector);
        gov.cancel(id);
        vm.prank(emergency);
        vm.expectRevert(GovernedParameters.EmergencyExpired.selector);
        params.rollback(FEE);
    }

    function test_rolesActiveJustBeforeExpiry() public {
        vm.prank(activator);
        sunset.recordMainnet();
        vm.warp(sunset.expiresAt() - VOTING - 2);
        uint256 id = _queuedGeneral(); // queued at expiresAt - 1
        assertEq(vm.getBlockTimestamp(), sunset.expiresAt() - 1);
        vm.prank(guardian);
        gov.cancel(id);
    }

    function test_gmRecordedOnceByActivatorOnly() public {
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(PrivilegedSunset.NotActivator.selector, bob));
        sunset.recordMainnet();
        vm.prank(activator);
        sunset.recordMainnet();
        uint64 gm = sunset.gmAt();
        _skip(1);
        vm.prank(activator);
        vm.expectRevert(abi.encodeWithSelector(PrivilegedSunset.AlreadyRecorded.selector, gm));
        sunset.recordMainnet();
    }

    function test_configChecks() public {
        vm.expectRevert(InitialAdmin.InitialAdmin_Zero.selector);
        new PrivilegedSunset(address(0), uint64(block.timestamp + 1));
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        new PrivilegedSunset(InitialAdmin.CREATE2_FACTORY, uint64(block.timestamp + 1));
        vm.expectRevert(abi.encodeWithSelector(PrivilegedSunset.BadBackstop.selector, uint64(block.timestamp)));
        new PrivilegedSunset(activator, uint64(block.timestamp));
        vm.expectRevert(SbtGovernor.BadConfig.selector);
        new SbtGovernor(ISbtElectorate(address(sbt)), VOTING, REVEAL, TIMELOCK, WINDOW, 1, guardian,
            PrivilegedSunset(address(0)));
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        new SbtGovernor(ISbtElectorate(address(sbt)), VOTING, REVEAL, TIMELOCK, WINDOW, 1,
            InitialAdmin.CREATE2_FACTORY, sunset);
        GovernedParameters.Init[] memory a = new GovernedParameters.Init[](1);
        a[0] = GovernedParameters.Init({id: FEE, value: 1_000, min: 0, max: 1_500, maxStep: 100});
        SbtGovernor noRoles = new SbtGovernor(ISbtElectorate(address(sbt)), VOTING, REVEAL, TIMELOCK, WINDOW, 1,
            address(0), PrivilegedSunset(address(0)));
        vm.expectRevert(GovernedParameters.ZeroSunset.selector);
        new GovernedParameters(address(noRoles), a, emergency);
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        new GovernedParameters(address(gov), a, InitialAdmin.CREATE2_FACTORY);
    }

    // Review #519 finding 2: no role may be the account that records GM, and the two multisigs differ.
    function test_roleOverlapRefused() public {
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.RoleOverlap.selector, activator));
        new SbtGovernor(ISbtElectorate(address(sbt)), VOTING, REVEAL, TIMELOCK, WINDOW, 1, activator, sunset);
        GovernedParameters.Init[] memory a = new GovernedParameters.Init[](1);
        a[0] = GovernedParameters.Init({id: FEE, value: 1_000, min: 0, max: 1_500, maxStep: 100});
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.RoleOverlap.selector, activator));
        new GovernedParameters(address(gov), a, activator);
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.RoleOverlap.selector, guardian));
        new GovernedParameters(address(gov), a, guardian);
    }

    // Review #519 finding 1 (INV-P5): if GM is never recorded the roles still end at latestGm + 12 months.
    function test_rolesEndAtBackstopIfGmNeverRecorded() public {
        assertEq(sunset.expiresAt(), sunset.latestGm() + sunset.TERM());
        _changeFee(1_100);
        vm.warp(sunset.expiresAt());
        assertFalse(sunset.privilegedActive());
        vm.prank(emergency);
        vm.expectRevert(GovernedParameters.EmergencyExpired.selector);
        params.rollback(FEE);
    }

    function test_gmCannotBeRecordedAfterBackstop() public {
        uint64 latest = sunset.latestGm(); // read first: a call would consume the prank
        vm.warp(uint256(latest) + 1);
        vm.prank(activator);
        vm.expectRevert(abi.encodeWithSelector(PrivilegedSunset.PastBackstop.selector, latest));
        sunset.recordMainnet();
    }

    function testFuzz_expiryNeverAfterBackstopPlusTerm(uint64 delay) public {
        uint256 limit = uint256(sunset.latestGm()) + sunset.TERM();
        delay = uint64(bound(delay, 0, uint256(sunset.latestGm()) - vm.getBlockTimestamp() + 10 days));
        _skip(delay);
        vm.prank(activator);
        try sunset.recordMainnet() {} catch {}
        assertLe(uint256(sunset.expiresAt()), limit);
    }

    // Review #519 finding 3: the emergency rollback expires by the governor's sunset, the same one.
    function test_emergencyUsesGovernorsSunset() public view {
        assertEq(address(gov.sunset()), address(sunset));
    }

    function test_noGuardianMeansNoCancel() public {
        SbtGovernor g2 = new SbtGovernor(ISbtElectorate(address(sbt)), VOTING, REVEAL, TIMELOCK, WINDOW, 1,
            address(0), PrivilegedSunset(address(0)));
        vm.prank(address(0));
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotGuardian.selector, address(0)));
        g2.cancel(0);
    }
}
