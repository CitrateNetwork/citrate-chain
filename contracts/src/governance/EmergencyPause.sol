// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {InitialAdmin} from "../lib/InitialAdmin.sol";
import {PrivilegedSunset} from "./PrivilegedSunset.sol";

/// @title EmergencyPause: the emergency multisig's bounded pause
/// @notice TOK1B GOV-S1 G1-3. White paper G.7 (emergency multisig may pause); INV-P5. Owner
///         2026-11-30 05:20Z and 06:45Z: a pause covers NAMED contracts only (fixed at genesis),
///         lasts at most 72 hours (259,200 s), expires on its own, and a contract that has been
///         paused cannot be paused again by the multisig until governance re-arms it through a
///         passed proposal (the SbtGovernor, the sunset's activator, is the only account that can
///         call `rearm`; a re-arm during an active pause lets the multisig pause again at once,
///         which is renewal by governance). No pause starts or lasts at or after the sunset. Paused contracts read `isPaused(address(this))`;
///         wiring each named contract to it is part of that contract's own WP.
contract EmergencyPause {
    uint64 public constant MAX_PAUSE = 72 hours;

    address public immutable emergency;
    address public immutable governor;
    PrivilegedSunset public immutable sunset;

    mapping(address => bool) public named;
    mapping(address => uint64) public pausedUntil;
    /// @notice True once the multisig has used its one pause on `target` (until governance re-arms).
    mapping(address => bool) public used;

    event Paused(address indexed target, uint64 until);
    event Rearmed(address indexed target);

    error NotEmergency(address caller);
    error NotGovernor(address caller);
    error NotNamed(address target);
    error PauseTooLong(uint64 duration);
    error ZeroDuration();
    error PauseUsed(address target);
    error EmergencyExpired();
    error DuplicateTarget(address target);
    error RoleOverlap(address account);
    error SunsetNotSealed();

    /// @param sunset_ the governance sunset; the governor is its activator (bound in SbtGovernor's
    ///        constructor), so only a passed SbtGovernor proposal can re-arm.
    constructor(address emergency_, PrivilegedSunset sunset_, address guardian_, address[] memory targets) {
        sunset = PrivilegedSunset(InitialAdmin.check(address(sunset_)));
        // Built only on a sealed sunset, whose activator is the bound governor (block-0 method).
        if (!sunset_.isSealed()) revert SunsetNotSealed();
        governor = sunset_.activator();
        emergency = InitialAdmin.check(emergency_);
        if (emergency_ == governor || emergency_ == guardian_ || emergency_ == sunset_.ceremonyDeployer()) {
            revert RoleOverlap(emergency_);
        }
        for (uint256 i; i < targets.length; ++i) {
            address t = InitialAdmin.check(targets[i]);
            if (named[t]) revert DuplicateTarget(t);
            named[t] = true;
        }
    }

    /// @notice Pause a named contract for `duration` seconds (at most 72 hours).
    function pause(address target, uint64 duration) external {
        if (msg.sender != emergency) revert NotEmergency(msg.sender);
        if (!sunset.privilegedActive()) revert EmergencyExpired();
        if (!named[target]) revert NotNamed(target);
        if (duration < 1) revert ZeroDuration();
        if (duration > MAX_PAUSE) revert PauseTooLong(duration);
        if (used[target]) revert PauseUsed(target);
        used[target] = true;
        // A pause never outlives the transitional roles (INV-P5).
        uint64 until = uint64(block.timestamp) + duration;
        uint64 end = sunset.expiresAt();
        if (until > end) until = end;
        pausedUntil[target] = until;
        emit Paused(target, until);
    }

    /// @notice Let the multisig pause `target` once more. Only by a passed governance proposal.
    function rearm(address target) external {
        if (msg.sender != governor) revert NotGovernor(msg.sender);
        if (!named[target]) revert NotNamed(target);
        used[target] = false;
        emit Rearmed(target);
    }

    /// @notice True while `target` is paused. Expires on its own.
    function isPaused(address target) external view returns (bool) {
        return block.timestamp < pausedUntil[target] && sunset.privilegedActive();
    }
}
