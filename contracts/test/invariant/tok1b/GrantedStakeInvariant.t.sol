// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import "forge-std/Test.sol";

import {GrantedStakeHandler} from "./GrantedStakeProperties.sol";

/// TOK1B A1-3: INV-G1..G5 as Foundry invariants. NodeGrantPool (ECON-S2 E2-1) is not on main yet,
/// so this file runs the suite against a TEST FIXTURE that encodes the paper's mechanics
/// (`SpecGrantPool`), and shows that each property fails on a seeded-bad variant. It is evidence
/// that the suite constrains something, not evidence about any deployed contract. The
/// NodeGrantPool adapter is a stacked draft on the E2-1 branch: a ~40-line handler that maps the
/// hooks of GrantedStakeHandler onto the real contract.

/// Test fixture. Mechanics from 03 INV-G1..G5 and 04 F4. `bug` seeds one violation for the bite tests.
contract SpecGrantPool {
    uint8 public constant OK = 0;
    uint8 public constant BUG_EXIT_PAYS_GRANT = 1; // breaks INV-G1/G2
    uint8 public constant BUG_SLASH_GRANT_FIRST = 2; // breaks INV-G3 order
    uint8 public constant BUG_SLASH_PAYS_REPORTER = 3; // breaks INV-G3 return to pool
    uint8 public constant BUG_NO_TOPUP_CAP = 4; // breaks INV-G4
    uint8 public constant BUG_REGRANT_SLASHED = 5; // breaks INV-G5
    uint8 public constant BUG_OPEN_WITHDRAW = 6; // breaks INV-G1 non-transferable

    uint256 public immutable supply;
    uint256 public immutable grantSize;
    address public immutable orchestrator;
    uint8 public immutable bug;

    uint256 public pool;
    mapping(uint256 => uint256) public granted;
    mapping(uint256 => uint256) public selfStake;
    mapping(uint256 => bool) public slashed;
    mapping(uint256 => address) public holder;
    mapping(uint256 => uint256) public toppedUpInYear;

    error Unauthorized();
    error Refused();

    constructor(uint256 supply_, uint256 grantSize_, address[] memory holders, uint8 bug_) payable {
        supply = supply_;
        grantSize = grantSize_;
        orchestrator = msg.sender;
        bug = bug_;
        pool = msg.value;
        for (uint256 i = 0; i < holders.length; i++) holder[i] = holders[i];
    }

    modifier onlyOrchestrator() {
        if (msg.sender != orchestrator) revert Unauthorized();
        _;
    }

    function grant(uint256 id) external onlyOrchestrator {
        if (granted[id] != 0 || pool < grantSize) revert Refused();
        if (slashed[id] && bug != BUG_REGRANT_SLASHED) revert Refused();
        pool -= grantSize;
        granted[id] = grantSize;
    }

    function bondSelf(uint256 id) external payable {
        if (msg.sender != holder[id] || msg.value == 0) revert Unauthorized();
        selfStake[id] += msg.value;
    }

    function exit(uint256 id) external {
        if (msg.sender != holder[id] && msg.sender != orchestrator) revert Unauthorized();
        if (granted[id] == 0 && selfStake[id] == 0) revert Refused();
        uint256 g = granted[id];
        uint256 s = selfStake[id];
        granted[id] = 0;
        selfStake[id] = 0;
        uint256 toHolder = s;
        if (bug == BUG_EXIT_PAYS_GRANT) toHolder += g;
        else pool += g;
        if (toHolder != 0) _send(holder[id], toHolder);
    }

    /// Evidence path (CONS-S2 C2-4 in the real system); the orchestrator stands in for it here.
    function slash(uint256 id, uint256 amount) external onlyOrchestrator {
        uint256 s = selfStake[id];
        uint256 g = granted[id];
        uint256 fromSelf;
        uint256 fromGrant;
        if (bug == BUG_SLASH_GRANT_FIRST) {
            fromGrant = amount < g ? amount : g;
            fromSelf = amount - fromGrant < s ? amount - fromGrant : s;
        } else {
            fromSelf = amount < s ? amount : s;
            fromGrant = amount - fromSelf < g ? amount - fromSelf : g;
        }
        if (fromSelf + fromGrant == 0) revert Refused();
        selfStake[id] = s - fromSelf;
        granted[id] = g - fromGrant;
        slashed[id] = true;
        _send(address(0xdead), fromSelf); // self-stake is burned
        if (bug == BUG_SLASH_PAYS_REPORTER) _send(address(0x5EE), fromGrant); // the evidence reporter
        else pool += fromGrant;
    }

    function topUp() external payable onlyOrchestrator {
        uint256 y = block.timestamp / 365 days;
        if (bug != BUG_NO_TOPUP_CAP && toppedUpInYear[y] + msg.value > supply / 100) revert Refused();
        toppedUpInYear[y] += msg.value;
        pool += msg.value;
    }

    /// Present only so the open-withdraw bug has somewhere to live; always refused when bug == OK.
    function withdrawGranted(uint256 id, address to) external {
        if (bug != BUG_OPEN_WITHDRAW) revert Unauthorized();
        uint256 g = granted[id];
        granted[id] = 0;
        _send(to, g);
    }

    function _send(address to, uint256 v) internal {
        if (v == 0) return;
        (bool ok,) = to.call{value: v}("");
        if (!ok) revert Refused();
    }

    receive() external payable {}
}

contract SpecGrantPoolHandler is GrantedStakeHandler {
    uint256 public constant SUPPLY = 1_000_000 ether; // test-scale; E0-2 constants replace it
    uint256 public constant GRANT = SUPPLY / 10_000;
    uint256 public constant GENESIS_POOL = (SUPPLY * 3) / 100; // NODE_GRANT_POOL share, 3%
    SpecGrantPool public immutable target;

    constructor(uint8 bug) {
        vm.deal(address(this), GENESIS_POOL);
        target = new SpecGrantPool{value: GENESIS_POOL}(SUPPLY, GRANT, actors, bug);
        funded = GENESIS_POOL;
    }

    function supply() public pure override returns (uint256) {
        return SUPPLY;
    }

    function custody() public view override returns (address) {
        return address(target);
    }

    function pool() public view override returns (uint256) {
        return target.pool();
    }

    function granted(uint256 id) public view override returns (uint256) {
        return target.granted(id);
    }

    function selfStake(uint256 id) public view override returns (uint256) {
        return target.selfStake(id);
    }

    function _call(address as_, uint256 value, bytes memory data) internal returns (bool ok) {
        if (as_ != address(this)) vm.prank(as_);
        (ok,) = address(target).call{value: value}(data);
    }

    function _grant(uint256 id) internal override returns (bool) {
        return _call(address(this), 0, abi.encodeCall(SpecGrantPool.grant, (id)));
    }

    function _bondSelf(uint256 id, uint256 amount) internal override returns (bool) {
        return _call(actors[id], amount, abi.encodeCall(SpecGrantPool.bondSelf, (id)));
    }

    function _exit(uint256 id) internal override returns (bool) {
        return _call(actors[id], 0, abi.encodeCall(SpecGrantPool.exit, (id)));
    }

    function _slash(uint256 id, uint256 amount) internal override returns (bool ok, uint256 taken) {
        uint256 held = target.selfStake(id) + target.granted(id);
        ok = _call(address(this), 0, abi.encodeCall(SpecGrantPool.slash, (id, amount)));
        taken = amount < held ? amount : held;
    }

    function _topUp(uint256 amount) internal override returns (bool) {
        return _call(address(this), amount, abi.encodeCall(SpecGrantPool.topUp, ()));
    }

    function _attack(address caller, uint256 id, uint8 which) internal override returns (bool) {
        uint8 w = which % 4;
        if (w == 0) return _call(caller, 0, abi.encodeCall(SpecGrantPool.withdrawGranted, (id, caller)));
        if (w == 1) return _call(caller, 0, abi.encodeCall(SpecGrantPool.grant, (id)));
        if (w == 2) return _call(caller, 0, abi.encodeCall(SpecGrantPool.slash, (id, 1)));
        // another holder exiting someone else's grant
        if (caller == actors[id]) return false;
        return _call(caller, 0, abi.encodeCall(SpecGrantPool.exit, (id)));
    }
}

contract GrantedStakeSpecInvariant is Test {
    SpecGrantPoolHandler internal h;

    function setUp() public {
        h = new SpecGrantPoolHandler(0);
        bytes4[] memory sels = new bytes4[](8);
        sels[0] = GrantedStakeHandler.grant.selector;
        sels[1] = GrantedStakeHandler.bondSelf.selector;
        sels[2] = GrantedStakeHandler.exit.selector;
        sels[3] = GrantedStakeHandler.slash.selector;
        sels[4] = GrantedStakeHandler.topUp.selector;
        sels[5] = GrantedStakeHandler.attack.selector;
        sels[6] = GrantedStakeHandler.warp.selector;
        sels[7] = GrantedStakeHandler.withdrawSelf.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: sels}));
        targetContract(address(h));
    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 64
    function invariant_grantedStakeProperties() public view {
        assertTrue(h.checkGrantedPrincipalConserved(), "INV-G1/G2/G3: granted principal left the pool system");
        assertTrue(h.checkCustodyHoldsPoolAndGrants(), "INV-G1: custody short of pool + grants");
        assertTrue(h.checkNoGrantReachesAWallet(), "INV-G1: granted SALT reached a wallet");
        assertTrue(h.checkExitReturnsGrantToPool(), "INV-G2: exit left granted stake");
        assertTrue(h.checkSlashOrder(), "INV-G3: slash did not take self-stake first");
        assertTrue(h.checkTopUpCap(), "INV-G4: top-up above 1% of supply in a year");
        assertTrue(h.checkNoGrantAfterSlash(), "INV-G5: slashed identity got a new grant");
        assertTrue(h.checkAttackerNeverSucceeds(), "INV-G1: unauthorised value path succeeded");
    }
}

/// Each property fails on its seeded-bad variant (the suite bites).
contract GrantedStakePropertiesBiteTest is Test {
    function _h(uint8 bug) internal returns (SpecGrantPoolHandler h) {
        h = new SpecGrantPoolHandler(bug);
    }

    function test_cleanFixtureSatisfiesEveryProperty() public {
        SpecGrantPoolHandler h = _h(0);
        h.grant(0);
        h.bondSelf(0, 10 ether);
        h.slash(0, 15 ether);
        h.grant(0);
        h.grant(1);
        h.exit(1);
        h.topUp(1 ether);
        h.attack(0, 0);
        h.attack(1, 3);
        assertTrue(h.checkGrantedPrincipalConserved());
        assertTrue(h.checkNoGrantReachesAWallet());
        assertTrue(h.checkSlashOrder());
        assertTrue(h.checkNoGrantAfterSlash());
        assertTrue(h.checkAttackerNeverSucceeds());
    }

    function test_exitPayingTheGrantIsCaught() public {
        SpecGrantPoolHandler h = _h(1);
        h.grant(0);
        h.exit(0);
        assertFalse(h.checkNoGrantReachesAWallet());
        assertFalse(h.checkGrantedPrincipalConserved());
    }

    function test_slashingTheGrantFirstIsCaught() public {
        SpecGrantPoolHandler h = _h(2);
        h.grant(0);
        h.bondSelf(0, 10 ether);
        h.slash(0, 5 ether);
        assertFalse(h.checkSlashOrder());
    }

    function test_slashPayingTheReporterIsCaught() public {
        SpecGrantPoolHandler h = _h(3);
        h.grant(0);
        h.slash(0, 5 ether);
        assertFalse(h.checkGrantedPrincipalConserved());
    }

    function test_uncappedTopUpIsCaught() public {
        SpecGrantPoolHandler h = _h(4);
        uint256 cap = h.SUPPLY() / 100;
        h.topUp(cap);
        h.topUp(1);
        assertFalse(h.checkTopUpCap());
    }

    function test_regrantAfterSlashIsCaught() public {
        SpecGrantPoolHandler h = _h(5);
        h.grant(0);
        h.slash(0, 1);
        h.exit(0);
        h.grant(0);
        assertFalse(h.checkNoGrantAfterSlash());
    }

    function test_openWithdrawIsCaught() public {
        SpecGrantPoolHandler h = _h(6);
        h.grant(0);
        h.attack(0, 0); // attacker withdraws token 0's grant
        assertFalse(h.checkAttackerNeverSucceeds());
        assertFalse(h.checkGrantedPrincipalConserved());
    }
}
