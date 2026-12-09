// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {SbtGovernor} from "../../src/governance/SbtGovernor.sol";
import {ISbtElectorate} from "../../src/governance/ISbtElectorate.sol";
import {PrivilegedSunset} from "../../src/governance/PrivilegedSunset.sol";
import {GovernedParameters, IClassGovernor} from "../../src/governance/GovernedParameters.sol";
import {FixtureElectorate, Box, ballotHashOf} from "./SbtGovernor.t.sol";
import {InitialAdmin} from "../../src/lib/InitialAdmin.sol";
import {EmergencyPause} from "../../src/governance/EmergencyPause.sol";
import {GovernanceCeremony} from "./CeremonyBind.t.sol";

/// @title EmergencySunsetTest: TOK1B GOV-S1 G1-3, INV-P5, white paper G.7 privileged roles
contract EmergencySunsetTest is GovernanceCeremony {
    FixtureElectorate sbt;
    PrivilegedSunset sunset;
    SbtGovernor gov;
    GovernedParameters params;
    Box box;

    address bob = address(0xB0B);
    address guardian = address(0x6A12D);
    address emergency = address(0xE3E3);
    address activator; // the governor, bound on the sunset by the ceremony
    uint256 constant K1 = 1;
    uint256 constant BACKSTOP = 365 days; // test value; the real latest GM is an owner value
    bytes32 FEE;

    function _skip(uint256 secs) internal {
        vm.warp(vm.getBlockTimestamp() + secs);
    }

    // External deploy helpers: a constructor revert right after vm.expectRevert in the test frame
    // would end the test after its first case.
    function deploySunset(address a, uint64 latest) external returns (PrivilegedSunset) {
        return new PrivilegedSunset(a, latest);
    }

    function deployGov(address g, PrivilegedSunset s) external returns (SbtGovernor) {
        return new SbtGovernor(ISbtElectorate(address(sbt)), VOTING, REVEAL, TIMELOCK, WINDOW, 1, g, s);
    }

    function deployParams(address g, GovernedParameters.Init[] memory a, address e) external returns (GovernedParameters) {
        return new GovernedParameters(g, a, e);
    }

    function deployPause(address e, PrivilegedSunset s, address g, address[] memory t) external returns (EmergencyPause) {
        return new EmergencyPause(e, s, g, t);
    }

    function setUp() public {
        vm.warp(1_000_000);
        sbt = new FixtureElectorate();
        sbt.mint(K1, bob);
        // Block-0 ceremony path (owner Q8: the activator is the governor): CREATE2 factory,
        // real initcodes, bind, seal. This test contract is the ceremonyDeployer.
        sunset = PrivilegedSunset(_create2("PrivilegedSunset", _sunsetInit(address(this), uint64(block.timestamp + BACKSTOP))));
        gov = SbtGovernor(_create2("SbtGovernor", _govInit(ISbtElectorate(address(sbt)), guardian, sunset)));
        sunset.bindGovernor(address(gov));
        sunset.seal();
        activator = address(gov);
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
        this.deploySunset(address(0), uint64(block.timestamp + 1));
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        this.deploySunset(InitialAdmin.CREATE2_FACTORY, uint64(block.timestamp + 1));
        vm.expectRevert(abi.encodeWithSelector(PrivilegedSunset.BadBackstop.selector, uint64(block.timestamp)));
        this.deploySunset(address(this), uint64(block.timestamp));
        vm.expectRevert(SbtGovernor.BadConfig.selector);
        this.deployGov(guardian,
            PrivilegedSunset(address(0)));
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        this.deployGov(InitialAdmin.CREATE2_FACTORY, sunset);
        GovernedParameters.Init[] memory a = new GovernedParameters.Init[](1);
        a[0] = GovernedParameters.Init({id: FEE, value: 1_000, min: 0, max: 1_500, maxStep: 100});
        SbtGovernor noRoles = this.deployGov(address(0), PrivilegedSunset(address(0)));
        vm.expectRevert(GovernedParameters.ZeroSunset.selector);
        this.deployParams(address(noRoles), a, emergency);
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        this.deployParams(address(gov), a, InitialAdmin.CREATE2_FACTORY);
    }

    // Review #519 finding 2: no role may be the account that records GM or the ceremony deployer,
    // and the two multisigs differ.
    function test_roleOverlapRefused() public {
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.RoleOverlap.selector, address(this)));
        this.deployGov(address(this), sunset);
        GovernedParameters.Init[] memory a = new GovernedParameters.Init[](1);
        a[0] = GovernedParameters.Init({id: FEE, value: 1_000, min: 0, max: 1_500, maxStep: 100});
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.RoleOverlap.selector, activator));
        this.deployParams(address(gov), a, activator);
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.RoleOverlap.selector, guardian));
        this.deployParams(address(gov), a, guardian);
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

    // ---------------------------------------------------------------- owner 2026-11-30 05:20Z / 06:45Z

    uint64 constant OWNER_LATEST_GM = 1_830_297_599; // 2027-12-31T23:59:59Z, genesis-builder input (Q7)

    function test_ownerBackstopAcceptedAtGenesis() public {
        vm.warp(1_795_996_800); // 2026-11-30T00:00:00Z
        PrivilegedSunset s = this.deploySunset(address(this), OWNER_LATEST_GM);
        assertEq(s.latestGm(), OWNER_LATEST_GM);
        assertEq(uint256(s.expiresAt()), uint256(OWNER_LATEST_GM) + s.TERM());
    }

    // TOK-REV-5 on #519: the backstop is bounded and expiresAt cannot overflow.
    function test_backstopHundredYearsRefused() public {
        uint64 far = uint64(vm.getBlockTimestamp() + 100 * 365 days);
        vm.expectRevert(abi.encodeWithSelector(PrivilegedSunset.BadBackstop.selector, far));
        this.deploySunset(address(this), far);
    }

    function test_backstopUint64MaxRefused() public {
        vm.expectRevert(abi.encodeWithSelector(PrivilegedSunset.BadBackstop.selector, type(uint64).max));
        this.deploySunset(address(this), type(uint64).max);
    }

    function test_backstopAtFiveYearsAcceptedAndOneSecondMoreRefused() public {
        uint64 limit = uint64(vm.getBlockTimestamp()) + sunset.MAX_BACKSTOP_DELAY();
        PrivilegedSunset s = this.deploySunset(address(this), limit);
        assertGt(s.expiresAt(), limit);
        vm.expectRevert(abi.encodeWithSelector(PrivilegedSunset.BadBackstop.selector, limit + 1));
        this.deploySunset(address(this), limit + 1);
    }

    // Q8: mainnet is recorded by a timelocked governance proposal (activator = the governor).
    function test_mainnetRecordedByGovernanceProposal() public {
        PrivilegedSunset s = PrivilegedSunset(_create2("Sunset2", _sunsetInit(address(this), uint64(vm.getBlockTimestamp() + BACKSTOP))));
        SbtGovernor g = SbtGovernor(_create2("Governor2", _govInit(ISbtElectorate(address(sbt)), guardian, s)));
        s.bindGovernor(address(g));
        s.seal();
        assertEq(s.activator(), address(g));
        vm.prank(bob);
        uint256 id = g.propose(K1, uint8(SbtGovernor.ProposalClass.General), address(s), 0,
            abi.encodeCall(PrivilegedSunset.recordMainnet, ()));
        vm.prank(bob);
        g.castVote(id, K1, 1, new uint256[](0));
        _skip(VOTING + 1);
        g.queue(id);
        assertFalse(s.gmRecorded(), "not before the timelock");
        _skip(TIMELOCK);
        g.execute(id);
        assertTrue(s.gmRecorded());
        assertEq(s.gmAt(), uint64(vm.getBlockTimestamp()));
    }

    // Q9: emergency pause, named contracts only, at most 72 h, auto-expiry, no renewal without governance.
    function _pauseFor(address t) internal returns (EmergencyPause p) {
        address[] memory targets = new address[](1);
        targets[0] = t;
        p = this.deployPause(emergency, sunset, guardian, targets);
    }

    function test_pauseUnnamedRefused() public {
        EmergencyPause p = _pauseFor(address(box));
        vm.prank(emergency);
        vm.expectRevert(abi.encodeWithSelector(EmergencyPause.NotNamed.selector, address(params)));
        p.pause(address(params), 1 hours);
    }

    function test_pausePast72HoursRefused() public {
        EmergencyPause p = _pauseFor(address(box));
        assertEq(p.MAX_PAUSE(), 259_200);
        vm.prank(emergency);
        vm.expectRevert(abi.encodeWithSelector(EmergencyPause.PauseTooLong.selector, uint64(72 hours + 1)));
        p.pause(address(box), 72 hours + 1);
        vm.prank(emergency);
        vm.expectRevert(EmergencyPause.ZeroDuration.selector);
        p.pause(address(box), 0);
    }

    function test_pauseExpiresOnItsOwn() public {
        EmergencyPause p = _pauseFor(address(box));
        vm.prank(emergency);
        p.pause(address(box), 72 hours);
        assertTrue(p.isPaused(address(box)));
        _skip(72 hours - 1);
        assertTrue(p.isPaused(address(box)));
        _skip(1);
        assertFalse(p.isPaused(address(box)));
    }

    function test_noRenewalWithoutGovernance() public {
        EmergencyPause p = _pauseFor(address(box));
        vm.prank(emergency);
        p.pause(address(box), 1 hours);
        _skip(1 hours);
        vm.prank(emergency);
        vm.expectRevert(abi.encodeWithSelector(EmergencyPause.PauseUsed.selector, address(box)));
        p.pause(address(box), 1 hours);
        vm.prank(emergency);
        vm.expectRevert(abi.encodeWithSelector(EmergencyPause.NotGovernor.selector, emergency));
        p.rearm(address(box));
        // A passed, timelocked General proposal re-arms it.
        vm.prank(bob);
        uint256 id = gov.propose(K1, uint8(SbtGovernor.ProposalClass.General), address(p), 0,
            abi.encodeCall(EmergencyPause.rearm, (address(box))));
        vm.prank(bob);
        gov.castVote(id, K1, 1, new uint256[](0));
        _skip(VOTING + 1);
        gov.queue(id);
        _skip(TIMELOCK);
        gov.execute(id);
        vm.prank(emergency);
        p.pause(address(box), 1 hours);
        assertTrue(p.isPaused(address(box)));
    }

    function test_pauseOnlyEmergencyAndBeforeSunset() public {
        EmergencyPause p = _pauseFor(address(box));
        vm.prank(guardian);
        vm.expectRevert(abi.encodeWithSelector(EmergencyPause.NotEmergency.selector, guardian));
        p.pause(address(box), 1 hours);
        vm.warp(sunset.expiresAt());
        vm.prank(emergency);
        vm.expectRevert(EmergencyPause.EmergencyExpired.selector);
        p.pause(address(box), 1 hours);
    }

    function test_pauseConfigChecks() public {
        address[] memory dup = new address[](2);
        dup[0] = address(box);
        dup[1] = address(box);
        vm.expectRevert(abi.encodeWithSelector(EmergencyPause.DuplicateTarget.selector, address(box)));
        this.deployPause(emergency, sunset, guardian, dup);
        address[] memory none = new address[](0);
        vm.expectRevert(InitialAdmin.InitialAdmin_Zero.selector);
        this.deployPause(address(0), sunset, guardian, none);
        vm.expectRevert(InitialAdmin.InitialAdmin_Zero.selector);
        this.deployPause(emergency, PrivilegedSunset(address(0)), guardian, none);
        vm.expectRevert(abi.encodeWithSelector(EmergencyPause.RoleOverlap.selector, address(gov)));
        this.deployPause(address(gov), sunset, guardian, none);
        vm.expectRevert(abi.encodeWithSelector(EmergencyPause.RoleOverlap.selector, guardian));
        this.deployPause(guardian, sunset, guardian, none);
        EmergencyPause p = _pauseFor(address(box));
        vm.prank(address(gov));
        vm.expectRevert(abi.encodeWithSelector(EmergencyPause.NotNamed.selector, address(params)));
        p.rearm(address(params));
    }

    // Owner 06:45Z values as constructor inputs (generated constants once the values PR lands).
    function test_ownerGovernanceValues() public {
        SbtGovernor g = new SbtGovernor(ISbtElectorate(address(sbt)), 7 days, 2 days, 14 days, 14 days, 2_000,
            address(0), PrivilegedSunset(address(0)));
        assertEq(g.votingPeriod(), 7 days);
        assertEq(g.revealPeriod(), 2 days);
        assertEq(g.timelockDelay(), 1_209_600);
        assertEq(g.executionWindow(), 14 days);
        assertEq(g.quorumBps(), 2_000);
        GovernedParameters.Init[] memory a = new GovernedParameters.Init[](1);
        a[0] = GovernedParameters.Init({id: FEE, value: 1_000, min: 0, max: 1_500, maxStep: 100});
        GovernedParameters q = new GovernedParameters(address(g), a, address(0));
        (uint256 lo, uint256 hi, uint256 step) = q.bounds(FEE);
        assertEq(lo, 0);
        assertEq(hi, 1_500);
        assertEq(step, 100);
    }

    function test_rollbackUnknownIdRefused() public {
        bytes32 nope = keccak256("nope");
        vm.prank(emergency);
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.UnknownParameter.selector, nope));
        params.rollback(nope);
    }

    // TOK-REV-7 on #519, finding 1: a pause never outlives the sunset.
    function test_pauseClippedAtSunset() public {
        EmergencyPause p = _pauseFor(address(box));
        vm.warp(sunset.expiresAt() - 1);
        vm.prank(emergency);
        p.pause(address(box), 72 hours);
        assertEq(p.pausedUntil(address(box)), sunset.expiresAt());
        assertTrue(p.isPaused(address(box)));
        _skip(1);
        assertFalse(p.isPaused(address(box)));
    }

    // Finding 2: the sunset's activator must be the governor (bound only to a governor that
    // names this sunset; CeremonyBind.t.sol covers the rest of the bind).
    function test_activatorMustBeGovernor() public {
        PrivilegedSunset other = PrivilegedSunset(_create2("Other", _sunsetInit(address(this), uint64(vm.getBlockTimestamp() + BACKSTOP))));
        vm.expectRevert(PrivilegedSunset.GovernorMismatch.selector);
        other.bindGovernor(address(gov));
        assertEq(sunset.activator(), address(gov));
    }

    // Finding 3: only the governor (the sunset's activator) re-arms; the multisig cannot.
    function test_pauseGovernorIsTheSunsetActivator() public {
        EmergencyPause p = _pauseFor(address(box));
        assertEq(p.governor(), address(gov));
        vm.prank(emergency);
        p.pause(address(box), 1 hours);
        vm.prank(emergency);
        vm.expectRevert(abi.encodeWithSelector(EmergencyPause.NotGovernor.selector, emergency));
        p.rearm(address(box));
    }
}
