// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {SbtGovernor} from "../../src/governance/SbtGovernor.sol";
import {ISbtElectorate} from "../../src/governance/ISbtElectorate.sol";
import {PrivilegedSunset} from "../../src/governance/PrivilegedSunset.sol";
import {GovernedParameters} from "../../src/governance/GovernedParameters.sol";
import {EmergencyPause} from "../../src/governance/EmergencyPause.sol";
import {FixtureElectorate, Box} from "./SbtGovernor.t.sol";

/// @notice The block-0 ceremony path for the governance set (LEAD DECISION, owner-delegated,
///         2026-11-30 ~09:00Z, TOK1B_AGENT_COMMON "BLOCK-0 DEPLOY METHOD"): every contract is
///         created through the Arachnid CREATE2 factory from its real initcode; no constructor
///         takes a cyclic peer. The one cycle here (SbtGovernor needs the sunset; the sunset's
///         activator is the governor) is closed by PrivilegedSunset.bindGovernor, callable once and
///         only by the immutable ceremonyDeployer, then seal(); afterwards the deployer has no power.
abstract contract GovernanceCeremony is Test {
    address internal constant FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    // Arachnid deterministic-deployment-proxy runtime code.
    bytes internal constant FACTORY_RUNTIME =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";

    uint64 internal constant VOTING = 3 days;
    uint64 internal constant REVEAL = 2 days;
    uint64 internal constant TIMELOCK = 2 days;
    uint64 internal constant WINDOW = 7 days;

    function _factory() internal {
        if (FACTORY.code.length == 0) vm.etch(FACTORY, FACTORY_RUNTIME);
    }

    /// @dev Deploy `init` through the factory under `label`'s salt and check the CREATE2 address.
    function _create2(string memory label, bytes memory init) internal returns (address a) {
        _factory();
        bytes32 salt = keccak256(abi.encodePacked("citrate.tok1b.governance.", label));
        (bool ok, bytes memory ret) = FACTORY.call(abi.encodePacked(salt, init));
        require(ok && ret.length == 20, "factory deploy failed");
        a = address(bytes20(ret));
        assertEq(a, vm.computeCreate2Address(salt, keccak256(init), FACTORY), "CREATE2 address");
        assertGt(a.code.length, 0, "deployed");
    }

    function _sunsetInit(address deployer, uint64 latestGm) internal pure returns (bytes memory) {
        return abi.encodePacked(type(PrivilegedSunset).creationCode, abi.encode(deployer, latestGm));
    }

    function _govInit(ISbtElectorate e, address guardian, PrivilegedSunset s) internal pure returns (bytes memory) {
        return abi.encodePacked(
            type(SbtGovernor).creationCode, abi.encode(e, VOTING, REVEAL, TIMELOCK, WINDOW, uint16(1), guardian, s)
        );
    }
}

contract CeremonyBindTest is GovernanceCeremony {
    FixtureElectorate sbt;
    PrivilegedSunset sunset;
    SbtGovernor gov;
    address guardian = address(0x6A12D);
    address emergency = address(0xE3E3);
    address stranger = address(0x5757);
    address bob = address(0xB0B);
    uint64 latest;
    bytes32 FEE = keccak256("fees.marketplace_fee_bps");

    function setUp() public {
        vm.warp(1_000_000);
        sbt = new FixtureElectorate();
        sbt.mint(1, bob);
        latest = uint64(block.timestamp + 365 days);
        // Ceremony order: sunset, governor, bind, seal. No address is predicted.
        sunset = PrivilegedSunset(_create2("PrivilegedSunset", _sunsetInit(address(this), latest)));
        gov = SbtGovernor(_create2("SbtGovernor", _govInit(ISbtElectorate(address(sbt)), guardian, sunset)));
    }

    function _bindAndSeal() internal {
        sunset.bindGovernor(address(gov));
        sunset.seal();
    }

    function _fee() internal view returns (GovernedParameters.Init[] memory a) {
        a = new GovernedParameters.Init[](1);
        a[0] = GovernedParameters.Init({id: FEE, value: 1_000, min: 0, max: 1_500, maxStep: 100});
    }

    function deployParams(GovernedParameters.Init[] memory a, address e) external returns (GovernedParameters) {
        return new GovernedParameters(address(gov), a, e);
    }

    function deployPause(address e, address[] memory t) external returns (EmergencyPause) {
        return new EmergencyPause(e, sunset, guardian, t);
    }

    function test_ceremonyBindsAndSeals() public {
        assertEq(sunset.ceremonyDeployer(), address(this));
        assertEq(sunset.activator(), address(0), "unbound after create");
        assertFalse(sunset.isSealed());
        _bindAndSeal();
        assertEq(sunset.activator(), address(gov));
        assertTrue(sunset.isSealed());
        assertEq(address(gov.sunset()), address(sunset));
        // The rest of the set builds on the sealed sunset, also through the factory.
        GovernedParameters params = GovernedParameters(_create2(
            "GovernedParameters",
            abi.encodePacked(type(GovernedParameters).creationCode, abi.encode(address(gov), _fee(), emergency))
        ));
        assertEq(params.emergency(), emergency);
        address[] memory targets = new address[](1);
        targets[0] = address(0xBEEF);
        EmergencyPause pause = EmergencyPause(_create2(
            "EmergencyPause",
            abi.encodePacked(type(EmergencyPause).creationCode, abi.encode(emergency, sunset, guardian, targets))
        ));
        assertEq(pause.governor(), address(gov));
    }

    function test_secondBindReverts() public {
        sunset.bindGovernor(address(gov));
        vm.expectRevert(PrivilegedSunset.AlreadyBound.selector);
        sunset.bindGovernor(address(gov));
    }

    function test_nonDeployerBindAndSealRevert() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(PrivilegedSunset.NotCeremonyDeployer.selector, stranger));
        sunset.bindGovernor(address(gov));
        sunset.bindGovernor(address(gov));
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(PrivilegedSunset.NotCeremonyDeployer.selector, stranger));
        sunset.seal();
        // The governor itself cannot bind or seal either.
        vm.prank(address(gov));
        vm.expectRevert(abi.encodeWithSelector(PrivilegedSunset.NotCeremonyDeployer.selector, address(gov)));
        sunset.seal();
    }

    function test_bindNeedsTheGovernorThatNamesThisSunset() public {
        PrivilegedSunset other = PrivilegedSunset(_create2("Other", _sunsetInit(address(this), latest)));
        vm.expectRevert(PrivilegedSunset.GovernorMismatch.selector);
        other.bindGovernor(address(gov));
        vm.expectRevert(abi.encodeWithSelector(PrivilegedSunset.RoleOverlap.selector, address(this)));
        sunset.bindGovernor(address(this));
    }

    /// Before bind and seal: GM cannot be recorded, the transitional roles are inactive (guardian
    /// cancel, emergency rollback and pause all refuse), and nothing that reads the activator can
    /// be built on the sunset.
    function test_failClosedBeforeBindAndSeal() public {
        assertFalse(sunset.privilegedActive(), "roles inactive until sealed");
        vm.prank(address(gov));
        vm.expectRevert(PrivilegedSunset.NotSealed.selector);
        sunset.recordMainnet();
        vm.expectRevert(PrivilegedSunset.BindMissing.selector);
        sunset.seal();
        vm.expectRevert(EmergencyPause.SunsetNotSealed.selector);
        this.deployPause(emergency, new address[](0));
        vm.expectRevert(GovernedParameters.SunsetNotSealed.selector);
        this.deployParams(_fee(), emergency);
        vm.prank(guardian);
        vm.expectRevert(SbtGovernor.GuardianExpired.selector);
        gov.cancel(0);
        // Bound but not sealed: still closed.
        sunset.bindGovernor(address(gov));
        assertFalse(sunset.privilegedActive());
        vm.prank(address(gov));
        vm.expectRevert(PrivilegedSunset.NotSealed.selector);
        sunset.recordMainnet();
        vm.expectRevert(EmergencyPause.SunsetNotSealed.selector);
        this.deployPause(emergency, new address[](0));
    }

    function test_nothingChangesAfterSeal() public {
        _bindAndSeal();
        vm.expectRevert(PrivilegedSunset.Sealed.selector);
        sunset.bindGovernor(address(gov));
        vm.expectRevert(PrivilegedSunset.Sealed.selector);
        sunset.seal();
        // The deployer holds no role: it cannot record GM.
        vm.expectRevert(abi.encodeWithSelector(PrivilegedSunset.NotActivator.selector, address(this)));
        sunset.recordMainnet();
        assertEq(sunset.activator(), address(gov));
        assertTrue(sunset.privilegedActive());
        // Only the governor records GM, once.
        vm.prank(address(gov));
        sunset.recordMainnet();
        assertTrue(sunset.gmRecorded());
    }

    /// GenesisCheck reads: no transitional role may be held by the ceremony deployer.
    function test_deployerCannotHoldARole() public {
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.RoleOverlap.selector, address(this)));
        this.deployGovWithGuardian(address(this));
        _bindAndSeal();
        vm.expectRevert(abi.encodeWithSelector(GovernedParameters.RoleOverlap.selector, address(this)));
        this.deployParams(_fee(), address(this));
        vm.expectRevert(abi.encodeWithSelector(EmergencyPause.RoleOverlap.selector, address(this)));
        this.deployPause(address(this), new address[](0));
    }

    function deployGovWithGuardian(address g) external returns (SbtGovernor) {
        return new SbtGovernor(ISbtElectorate(address(sbt)), VOTING, REVEAL, TIMELOCK, WINDOW, 1, g, sunset);
    }
}
