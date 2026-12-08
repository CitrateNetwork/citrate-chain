// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {SaltEconomics as E} from "../lib/SaltEconomics.sol";
import {ReentrancyGuard} from "../lib/ReentrancyGuard.sol";
import {InitialAdmin} from "../lib/InitialAdmin.sol";
import {IPausable} from "../governance/IPausable.sol";

/// @notice PrivilegedSunset (TOK1B GOV-S1 G1-3, chain#519): the guardian's on-chain end.
interface IPrivilegedSunset {
    function privilegedActive() external view returns (bool);
}

/// @title Treasury: the timelocked treasury contract (TOK1B ECON-S2 E2-5)
/// @notice White paper v0.4 G.5 and G.7 (treasury controller through a timelocked contract,
///         spending under the treasury policy); INV-T2 (treasury SALT sits in a timelocked
///         contract, no EOA holds it) and INV-T1 (outflows follow the published policy
///         categories; recorded per category and capped per category per year); crosswalk X9.
///         Replaces the treasury EOA at the TOK1B genesis; block 0 credits the TREASURY bucket
///         here (GEN-S1 N1-3).
///
///         The controller IS the governance timelock (TOK1B lead ruling, internal audit A2C-04):
///         the constructor refuses any other controller, so every spend starts as a passed
///         SbtGovernor proposal and then waits `delay` more seconds here, during which
///         governance, or the guardian until its sunset (INV-P5), may cancel it. Execution
///         after the delay is permissionless.
///
///         Categories are ids that governance registers, each with an optional fixed target
///         and selector (for example NodeGrantPool.topUp, where the pool enforces the INV-G4
///         cap) and a per-year cap in grains. Every change to a category starts a new
///         generation: spends queued under an earlier generation can never execute, so
///         disabling and re-enabling a category, or retargeting it, cannot revive or redirect a
///         queued spend (A2C-20). Years are 365.25-day windows from deployment. The contract
///         names no category purpose and holds no strategy.
///
///         Ceremony (canonical TOK1B BIND/SEAL INTERFACE, codex LOG 08:41Z): EmergencyPause is
///         deployed after this contract, so the immutable `ceremonyDeployer` binds it once with
///         `bindPause`, then `seal()` (reverts BindMissing without it). Nothing works before seal
///         (NotSealed) except deposits. `execute` is the named pause function (owner Q9: at most
///         72 h, named contracts only); queueing and cancelling are never paused.
///
///         Native SALT only. Not upgradeable.
contract Treasury is ReentrancyGuard {
    enum State {
        None,
        Queued,
        Executed,
        Cancelled
    }

    struct Category {
        address target;
        bytes4 selector;
        bool enabled;
        uint32 generation;
        uint256 capPerYear;
    }

    struct Spend {
        bytes32 category;
        address to;
        bytes4 selector;
        uint32 generation;
        uint64 eta;
        State state;
        uint256 amount;
    }

    address public immutable governance;
    /// @notice Equal to `governance` by construction (A2C-04).
    address public immutable controller;
    address public immutable guardian;
    IPrivilegedSunset public immutable sunset;
    /// @notice Delay after a passed proposal, seconds: the governance timelock, 1,209,600 s
    ///         (14 d) per the owner 2026-11-30 06:45Z. Genesis-builder input until the generated
    ///         constants carry `governance.timelock_seconds`.
    uint64 public immutable delay;
    uint64 public immutable deployedAt;
    /// @notice The ceremony account that binds the pause and seals; powerless once sealed.
    address public immutable ceremonyDeployer;
    IPausable public pause;
    bool public isSealed;

    mapping(bytes32 => Category) public categories;
    mapping(bytes32 => uint256) public spentIn;
    mapping(bytes32 => mapping(uint256 => uint256)) public spentInYear;
    uint256 public spendCount;
    mapping(uint256 => Spend) internal _spends;

    event Deposited(address indexed from, uint256 amount);
    event CategorySet(
        bytes32 indexed id, address target, bytes4 selector, uint256 capPerYear, bool enabled, uint32 generation
    );
    event SpendQueued(uint256 indexed id, bytes32 indexed category, address to, uint256 amount, uint64 eta);
    event SpendExecuted(uint256 indexed id, bytes32 indexed category, address to, uint256 amount);
    event SpendCancelled(uint256 indexed id, address indexed by);
    event PauseBound(address indexed pause);
    event CeremonySealed();

    error ZeroAddress();
    error ZeroAmount();
    error ZeroDelay();
    error ZeroCategory();
    error ZeroCap();
    error ControllerNotTimelock(address controller, address governance);
    error SelectorNeedsTarget();
    error Unauthorized(address caller);
    error CategoryDisabled(bytes32 id);
    error StaleCategory(bytes32 id, uint32 spendGeneration, uint32 categoryGeneration);
    error CategoryCapExceeded(bytes32 id, uint256 year, uint256 spent, uint256 amount, uint256 cap);
    error BadState(uint256 id, State state);
    error TooEarly(uint64 eta);
    error Insufficient(uint256 balance, uint256 amount);
    error PaymentFailed();
    error NotCeremonyDeployer(address caller);
    error AlreadyBound();
    error BindMissing();
    error Sealed();
    error NotSealed();
    error RoleOverlap(address account);

    modifier only(address who) {
        if (msg.sender != who) revert Unauthorized(msg.sender);
        _;
    }

    modifier whenSealed() {
        if (!isSealed) revert NotSealed();
        _;
    }

    constructor(
        address governance_,
        address controller_,
        address guardian_,
        IPrivilegedSunset sunset_,
        uint64 delay_,
        address ceremonyDeployer_
    ) {
        if (
            governance_ == address(0) || controller_ == address(0) || guardian_ == address(0)
                || address(sunset_) == address(0)
        ) revert ZeroAddress();
        if (controller_ != governance_) revert ControllerNotTimelock(controller_, governance_);
        if (delay_ == 0) revert ZeroDelay();
        // Block 0 deploys through the CREATE2 ceremony: refuse the factory as any role.
        governance = InitialAdmin.check(governance_);
        controller = governance;
        guardian = InitialAdmin.check(guardian_);
        sunset = sunset_;
        delay = delay_;
        deployedAt = uint64(block.timestamp);
        // An explicit argument: under the CREATE2 factory msg.sender is the factory.
        ceremonyDeployer = InitialAdmin.check(ceremonyDeployer_);
        if (ceremonyDeployer_ == governance_ || ceremonyDeployer_ == guardian_) revert RoleOverlap(ceremonyDeployer_);
    }

    // ------------------------------------------------------------------ ceremony

    /// @notice Bind EmergencyPause. Ceremony only, once, before seal.
    function bindPause(IPausable pause_) external {
        if (msg.sender != ceremonyDeployer) revert NotCeremonyDeployer(msg.sender);
        if (isSealed) revert Sealed();
        if (address(pause) != address(0)) revert AlreadyBound();
        pause = IPausable(InitialAdmin.check(address(pause_)));
        emit PauseBound(address(pause_));
    }

    /// @notice End the ceremony; the deployer has no power afterwards.
    function seal() external {
        if (msg.sender != ceremonyDeployer) revert NotCeremonyDeployer(msg.sender);
        if (isSealed) revert Sealed();
        if (address(pause) == address(0)) revert BindMissing();
        isSealed = true;
        emit CeremonySealed();
    }

    // ------------------------------------------------------------------ intake

    function deposit() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    receive() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    // ------------------------------------------------------------------ governance

    /// @notice Register, change or disable a category. `target` zero means any recipient
    ///         (plain transfer); a non-zero `selector` needs a target; an enabled category
    ///         needs a non-zero yearly cap. Every call starts a new generation.
    function setCategory(bytes32 id, address target, bytes4 selector, uint256 capPerYear, bool enabled)
        external
        whenSealed
        only(governance)
    {
        if (id == bytes32(0)) revert ZeroCategory();
        if (selector != bytes4(0) && target == address(0)) revert SelectorNeedsTarget();
        if (enabled && capPerYear == 0) revert ZeroCap();
        uint32 gen = categories[id].generation + 1;
        categories[id] =
            Category({target: target, selector: selector, enabled: enabled, generation: gen, capPerYear: capPerYear});
        emit CategorySet(id, target, selector, capPerYear, enabled, gen);
    }

    // ------------------------------------------------------------------ spending

    /// @notice Queue a spend; only the controller, which is the governance timelock.
    function propose(bytes32 category, address to, uint256 amount)
        external
        whenSealed
        only(controller)
        returns (uint256 id)
    {
        Category memory c = categories[category];
        if (!c.enabled) revert CategoryDisabled(category);
        if (amount == 0) revert ZeroAmount();
        if (c.target != address(0)) to = c.target;
        if (to == address(0)) revert ZeroAddress();
        id = ++spendCount;
        uint64 eta = uint64(block.timestamp) + delay;
        _spends[id] = Spend({
            category: category,
            to: to,
            selector: c.selector,
            generation: c.generation,
            eta: eta,
            state: State.Queued,
            amount: amount
        });
        emit SpendQueued(id, category, to, amount, eta);
    }

    /// @notice Execute a queued spend after its delay. Permissionless.
    function execute(uint256 id) external whenSealed nonReentrant {
        if (pause.isPaused(address(this))) revert IPausable.ContractPaused(address(this));
        Spend storage s = _spends[id];
        if (s.state != State.Queued) revert BadState(id, s.state);
        if (block.timestamp < s.eta) revert TooEarly(s.eta);
        Category storage c = categories[s.category];
        if (!c.enabled) revert CategoryDisabled(s.category);
        if (s.generation != c.generation) revert StaleCategory(s.category, s.generation, c.generation);
        uint256 year = currentYear();
        uint256 spent = spentInYear[s.category][year];
        if (spent + s.amount > c.capPerYear) {
            revert CategoryCapExceeded(s.category, year, spent, s.amount, c.capPerYear);
        }
        if (address(this).balance < s.amount) revert Insufficient(address(this).balance, s.amount);
        s.state = State.Executed;
        spentInYear[s.category][year] = spent + s.amount;
        spentIn[s.category] += s.amount;
        emit SpendExecuted(id, s.category, s.to, s.amount);
        if (s.selector == bytes4(0)) {
            (bool ok,) = s.to.call{value: s.amount}("");
            if (!ok) revert PaymentFailed();
        } else {
            (bool ok, bytes memory ret) = s.to.call{value: s.amount}(abi.encodePacked(s.selector));
            if (!ok) {
                // Bubble the target's reason (for example the grant pool's INV-G4 cap).
                assembly ("memory-safe") {
                    revert(add(ret, 0x20), mload(ret))
                }
            }
        }
    }

    /// @notice Cancel a queued spend: governance, or the guardian until its sunset (INV-P5).
    function cancel(uint256 id) external whenSealed {
        if (msg.sender != governance && !(msg.sender == guardian && sunset.privilegedActive())) {
            revert Unauthorized(msg.sender);
        }
        Spend storage s = _spends[id];
        if (s.state != State.Queued) revert BadState(id, s.state);
        s.state = State.Cancelled;
        emit SpendCancelled(id, msg.sender);
    }

    // ------------------------------------------------------------------ views

    function currentYear() public view returns (uint256) {
        return (block.timestamp - deployedAt) / E.UNITS_SECONDS_PER_YEAR;
    }

    function spendOf(uint256 id)
        external
        view
        returns (bytes32 category, address to, uint256 amount, uint64 eta, State state)
    {
        Spend storage s = _spends[id];
        return (s.category, s.to, s.amount, s.eta, s.state);
    }
}
