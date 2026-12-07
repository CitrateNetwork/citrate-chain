// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {SaltEconomics as E} from "../lib/SaltEconomics.sol";
import {InitialAdmin} from "../lib/InitialAdmin.sol";
import {PrivilegedSunset} from "./PrivilegedSunset.sol";

/// @notice The SbtGovernor surface this contract reads.
interface IClassGovernor {
    /// @dev ProposalClass.Parameter = 1 in SbtGovernor.
    function isExecuting(uint8 class_) external view returns (bool);
    /// @dev The one PrivilegedSunset both transitional roles expire by (INV-P5).
    function sunset() external view returns (PrivilegedSunset);
    function guardian() external view returns (address);
}

/// @title GovernedParameters: bounded, timelocked, step-limited protocol parameters
/// @notice TOK1B GOV-S1 G1-2. White paper G.7; INV-P1 (every governable parameter stays within
///         [min, max]), INV-P2 (changes take effect only after the timelock), INV-P3 (each change
///         moves at most one step), INV-P4 (maximum supply, halving period and allocation table
///         are not governable); TLA+ `SbtGovernance` T1-5 (`ParamWithinBounds`,
///         `ChangeAfterTimelock`, `ChangeOneStep`, `SupplyImmutable`); BDD 04 F5.
///
///         The parameter set and every bound and step are fixed at construction by the genesis
///         builder and can never change afterwards; only values move. A value moves only through
///         `set`, callable only by the governor while it executes a passed Parameter-class
///         proposal, which has gone through a sealed ballot and the governor's timelock (INV-P2).
///         Bounds the sources fix are enforced here: the marketplace fee starts at
///         SaltEconomics.FEES_MARKETPLACE_FEE_BPS and its bound is
///         SaltEconomics.FEES_MARKETPLACE_FEE_MAX_BPS. Other bounds and steps are [open] in
///         salt-economics.toml and are constructor arguments, never guessed here.
///
///         Not governable, ever (INV-P4): the ids below are refused at construction, and no
///         function can add an id later.
///
///         Emergency multisig (G1-3, INV-P5): may only roll a parameter back to its value before
///         the last governed change (always within bounds), and only while PrivilegedSunset says
///         the transitional roles are active (until GM + 12 months). It cannot set a new value.
///         Rollback is multi-level (A2C-16): every governed change is kept, and each rollback
///         undoes the most recent one still standing, so the multisig can walk back a run of
///         changes one at a time, but never past the genesis value and never to a value
///         governance did not set.
///
///         Marketplace fee bounds are fixed (owner 2026-11-30 06:45Z; salt-economics.toml
///         fees.marketplace_fee_{bps,min_bps,max_bps,step_bps}): start 1,000, range [0, 1,500],
///         step 100. The min and step become generated SaltEconomics constants when the Solidity
///         emitter re-runs over chain#550.
contract GovernedParameters {
    struct Param {
        uint256 value;
        uint256 min;
        uint256 max;
        uint256 maxStep;
        bool exists;
        /// @dev Values before each governed change still standing, oldest first (A2C-16).
        uint256[] history;
    }

    struct Init {
        bytes32 id;
        uint256 value;
        uint256 min;
        uint256 max;
        uint256 maxStep;
    }

    uint8 internal constant PARAMETER_CLASS = 1;
    /// @notice salt-economics.toml fees.marketplace_fee_min_bps (generated SaltEconomics).
    uint256 public constant MARKETPLACE_FEE_MIN_BPS = E.FEES_MARKETPLACE_FEE_MIN_BPS;
    /// @notice salt-economics.toml fees.marketplace_fee_step_bps (generated SaltEconomics).
    uint256 public constant MARKETPLACE_FEE_STEP_BPS = E.FEES_MARKETPLACE_FEE_STEP_BPS;

    bytes32 public constant MARKETPLACE_FEE_BPS = keccak256("fees.marketplace_fee_bps");
    bytes32 public constant MAX_SUPPLY = keccak256("supply.max_supply_salt");
    bytes32 public constant HALVING_PERIOD = keccak256("emission.halving_period_months");
    bytes32 public constant ALLOCATION = keccak256("allocation");

    IClassGovernor public immutable governor;
    /// @notice The emergency multisig (3 of 5); address(0) for none.
    address public immutable emergency;
    mapping(bytes32 => Param) internal _params;
    bytes32[] internal _ids;

    event ParameterSet(bytes32 indexed id, uint256 from, uint256 to);
    event ParameterRolledBack(bytes32 indexed id, uint256 from, uint256 to);

    error Immutable(bytes32 id);
    error Duplicate(bytes32 id);
    error BadBounds(bytes32 id);
    error FixedValueMismatch(bytes32 id);
    error MissingRequired(bytes32 id);
    error UnknownParameter(bytes32 id);
    error NotParameterProposal(address caller);
    error OutOfBounds(bytes32 id, uint256 value, uint256 min, uint256 max);
    error StepTooLarge(bytes32 id, uint256 from, uint256 to, uint256 maxStep);
    error NoChange(bytes32 id);
    error NotEmergency(address caller);
    error EmergencyExpired();
    error NothingToRollBack(bytes32 id);
    error ZeroSunset();
    error RoleOverlap(address account);
    error SunsetNotSealed();

    constructor(address governor_, Init[] memory params, address emergency_) {
        // PBA-L2-002: refuses zero and the CREATE2 factory.
        governor = IClassGovernor(InitialAdmin.check(governor_));
        // The emergency multisig expires with the guardian: one sunset, read from the governor.
        emergency = emergency_ == address(0) ? address(0) : InitialAdmin.check(emergency_);
        if (emergency_ != address(0)) {
            PrivilegedSunset s = governor.sunset();
            if (address(s) == address(0)) revert ZeroSunset();
            if (!s.isSealed()) revert SunsetNotSealed();
            if (emergency_ == s.activator() || emergency_ == governor.guardian() || emergency_ == s.ceremonyDeployer()) {
                revert RoleOverlap(emergency_);
            }
        }
        bool sawFee = false;
        for (uint256 i; i < params.length; ++i) {
            Init memory q = params[i];
            if (q.id == MAX_SUPPLY || q.id == HALVING_PERIOD || q.id == ALLOCATION) revert Immutable(q.id);
            if (_params[q.id].exists) revert Duplicate(q.id);
            if (q.min > q.max || q.value < q.min || q.value > q.max || q.maxStep == 0) revert BadBounds(q.id);
            if (q.id == MARKETPLACE_FEE_BPS) {
                if (
                    q.value != E.FEES_MARKETPLACE_FEE_BPS || q.max != E.FEES_MARKETPLACE_FEE_MAX_BPS
                        || q.min != MARKETPLACE_FEE_MIN_BPS || q.maxStep != MARKETPLACE_FEE_STEP_BPS
                ) {
                    revert FixedValueMismatch(q.id);
                }
                sawFee = true;
            }
            Param storage n = _params[q.id];
            n.value = q.value;
            n.min = q.min;
            n.max = q.max;
            n.maxStep = q.maxStep;
            n.exists = true;
            _ids.push(q.id);
        }
        if (!sawFee) revert MissingRequired(MARKETPLACE_FEE_BPS);
    }

    /// @notice Move parameter `id` to `to`. Only the governor, only while it executes a passed
    ///         Parameter-class proposal; within [min, max] and at most one step.
    function set(bytes32 id, uint256 to) external {
        if (msg.sender != address(governor) || !governor.isExecuting(PARAMETER_CLASS)) {
            revert NotParameterProposal(msg.sender);
        }
        Param storage q = _params[id];
        if (!q.exists) revert UnknownParameter(id);
        if (to < q.min || to > q.max) revert OutOfBounds(id, to, q.min, q.max);
        uint256 from = q.value;
        if (to == from) revert NoChange(id);
        uint256 delta = to > from ? to - from : from - to;
        if (delta > q.maxStep) revert StepTooLarge(id, from, to, q.maxStep);
        q.value = to;
        q.history.push(from);
        emit ParameterSet(id, from, to);
    }

    /// @notice Emergency rollback of `id` to its value before the most recent governed change still
    ///         standing (multi-level: call again to undo the change before that).
    function rollback(bytes32 id) external {
        if (emergency == address(0) || msg.sender != emergency) revert NotEmergency(msg.sender);
        if (!governor.sunset().privilegedActive()) revert EmergencyExpired();
        Param storage q = _params[id];
        if (!q.exists) revert UnknownParameter(id);
        uint256 n = q.history.length;
        if (n == 0) revert NothingToRollBack(id);
        uint256 from = q.value;
        q.value = q.history[n - 1];
        q.history.pop();
        emit ParameterRolledBack(id, from, q.value);
    }

    /// @notice How many governed changes of `id` the emergency rollback can still undo.
    function rollbackDepth(bytes32 id) external view returns (uint256) {
        Param storage q = _params[id];
        if (!q.exists) revert UnknownParameter(id);
        return q.history.length;
    }

    function value(bytes32 id) external view returns (uint256) {
        Param storage q = _params[id];
        if (!q.exists) revert UnknownParameter(id);
        return q.value;
    }

    function bounds(bytes32 id) external view returns (uint256 min, uint256 max, uint256 maxStep) {
        Param storage q = _params[id];
        if (!q.exists) revert UnknownParameter(id);
        return (q.min, q.max, q.maxStep);
    }

    function ids() external view returns (bytes32[] memory) {
        return _ids;
    }
}
