// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ReentrancyGuard} from "../lib/ReentrancyGuard.sol";
import {InitialAdmin} from "../lib/InitialAdmin.sol";

/// @title Treasury: the timelocked treasury contract (TOK1B ECON-S2 E2-5)
/// @notice White paper v0.4 G.5 and G.7 (privileged roles: "Treasury controller ... through a
///         timelocked contract; spend under the treasury policy"); INV-T2 (treasury SALT sits in
///         a timelocked contract, no EOA holds it) and INV-T1 (outflows follow the published
///         policy categories; this contract records them per category); crosswalk X9. Replaces
///         the treasury EOA at the TOK1B genesis; block 0 credits the TREASURY bucket here
///         (GEN-S1 N1-3).
///
///         Mechanism only. `governance` (the SbtGovernor executor, GOV-S1) registers spending
///         categories by id, may rotate the controller and may cancel a queued spend. The
///         `controller` proposes a spend in an enabled category; it executes no earlier than
///         `delay` seconds later. A category may fix its target and a call selector (for
///         example NodeGrantPool.topUp, where the pool enforces the INV-G4 cap); then the
///         proposal's `to` is ignored. The target and selector are copied into the spend at
///         proposal, so re-registering a category cannot redirect a queued spend; disabling it
///         stops every queued spend in it. The contract names no category purpose.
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
    }

    struct Spend {
        bytes32 category;
        address to;
        bytes4 selector;
        uint64 eta;
        State state;
        uint256 amount;
    }

    address public immutable governance;
    /// @notice Timelock, seconds. Genesis-builder input (salt-economics.toml
    ///         `governance.timelock_seconds` is [open]).
    uint64 public immutable delay;

    address public controller;
    mapping(bytes32 => Category) public categories;
    mapping(bytes32 => uint256) public spentIn;
    uint256 public spendCount;
    mapping(uint256 => Spend) internal _spends;

    event Deposited(address indexed from, uint256 amount);
    event CategorySet(bytes32 indexed id, address target, bytes4 selector, bool enabled);
    event ControllerSet(address indexed previous, address indexed next);
    event SpendQueued(uint256 indexed id, bytes32 indexed category, address to, uint256 amount, uint64 eta);
    event SpendExecuted(uint256 indexed id, bytes32 indexed category, address to, uint256 amount);
    event SpendCancelled(uint256 indexed id, address indexed by);

    error ZeroAddress();
    error ZeroAmount();
    error ZeroDelay();
    error ZeroCategory();
    error SelectorNeedsTarget();
    error Unauthorized(address caller);
    error CategoryDisabled(bytes32 id);
    error BadState(uint256 id, State state);
    error TooEarly(uint64 eta);
    error Insufficient(uint256 balance, uint256 amount);
    error PaymentFailed();

    modifier only(address who) {
        if (msg.sender != who) revert Unauthorized(msg.sender);
        _;
    }

    constructor(address governance_, address controller_, uint64 delay_) {
        if (governance_ == address(0) || controller_ == address(0)) revert ZeroAddress();
        if (delay_ == 0) revert ZeroDelay();
        // Block 0 deploys through the CREATE2 ceremony: refuse the factory as either role.
        InitialAdmin.check(governance_);
        InitialAdmin.check(controller_);
        governance = governance_;
        controller = controller_;
        delay = delay_;
        emit ControllerSet(address(0), controller_);
    }

    // ------------------------------------------------------------------ intake

    function deposit() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    receive() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    // ------------------------------------------------------------------ governance

    /// @notice Register, change or disable a spending category. `target` zero means any
    ///         recipient (plain transfer); a non-zero `selector` needs a target.
    function setCategory(bytes32 id, address target, bytes4 selector, bool enabled) external only(governance) {
        if (id == bytes32(0)) revert ZeroCategory();
        if (selector != bytes4(0) && target == address(0)) revert SelectorNeedsTarget();
        categories[id] = Category({target: target, selector: selector, enabled: enabled});
        emit CategorySet(id, target, selector, enabled);
    }

    function setController(address next) external only(governance) {
        if (next == address(0)) revert ZeroAddress();
        InitialAdmin.check(next);
        emit ControllerSet(controller, next);
        controller = next;
    }

    // ------------------------------------------------------------------ spending

    function propose(bytes32 category, address to, uint256 amount) external returns (uint256 id) {
        if (msg.sender != controller) revert Unauthorized(msg.sender);
        Category memory c = categories[category];
        if (!c.enabled) revert CategoryDisabled(category);
        if (amount == 0) revert ZeroAmount();
        if (c.target != address(0)) to = c.target;
        if (to == address(0)) revert ZeroAddress();
        id = ++spendCount;
        uint64 eta = uint64(block.timestamp) + delay;
        _spends[id] =
            Spend({category: category, to: to, selector: c.selector, eta: eta, state: State.Queued, amount: amount});
        emit SpendQueued(id, category, to, amount, eta);
    }

    function execute(uint256 id) external nonReentrant {
        if (msg.sender != controller) revert Unauthorized(msg.sender);
        Spend storage s = _spends[id];
        if (s.state != State.Queued) revert BadState(id, s.state);
        if (block.timestamp < s.eta) revert TooEarly(s.eta);
        if (!categories[s.category].enabled) revert CategoryDisabled(s.category);
        if (address(this).balance < s.amount) revert Insufficient(address(this).balance, s.amount);
        s.state = State.Executed;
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

    function cancel(uint256 id) external {
        if (msg.sender != controller && msg.sender != governance) revert Unauthorized(msg.sender);
        Spend storage s = _spends[id];
        if (s.state != State.Queued) revert BadState(id, s.state);
        s.state = State.Cancelled;
        emit SpendCancelled(id, msg.sender);
    }

    // ------------------------------------------------------------------ views

    function spendOf(uint256 id)
        external
        view
        returns (bytes32 category, address to, uint256 amount, uint64 eta, State state)
    {
        Spend storage s = _spends[id];
        return (s.category, s.to, s.amount, s.eta, s.state);
    }
}
