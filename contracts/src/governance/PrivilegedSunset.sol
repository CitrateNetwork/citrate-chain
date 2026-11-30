// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {SaltEconomics as E} from "../lib/SaltEconomics.sol";
import {InitialAdmin} from "../lib/InitialAdmin.sol";
import {IClassGovernor} from "./GovernedParameters.sol";

/// @title PrivilegedSunset: the on-chain end of the transitional emergency roles
/// @notice TOK1B GOV-S1 G1-3. White paper G.7 (privileged roles table): the emergency multisig
///         and the guardian expire 12 months after mainnet. INV-P5; TLA+ `SbtGovernance` T1-5
///         (`EmergencySunset`). GM (mainnet) is recorded on chain once, by the activator, which
///         at genesis is the SbtGovernor itself, so GM is recorded by a passed, timelocked
///         governance proposal (owner 2026-11-30 05:20Z). It can be recorded no later than
///         `latestGm`, an immutable backstop the genesis builder sets (owner value
///         2027-12-31T23:59:59Z; at most 5 years after deployment). The roles end at
///         min(GM, latestGm) + 12 months (SaltEconomics.GOVERNANCE_PRIVILEGED_EXPIRY_MONTHS_AFTER_GM)
///         whatever the activator does or fails to do; nothing can move that time later.
///
///         Block-0 deploy method (LEAD DECISION, owner-delegated, 2026-11-30 ~09:00Z): the governor
///         needs this contract's address and this contract's activator is the governor, so the
///         constructor takes neither. The immutable `ceremonyDeployer` calls `bindGovernor` once
///         (the governor must name this sunset) and then `seal()`; after that it has no power.
///         Until sealed everything fails closed: GM cannot be recorded and `privilegedActive` is
///         false, so the guardian, the emergency rollback and the pause cannot act, and
///         EmergencyPause / GovernedParameters refuse to be built on an unsealed sunset.
contract PrivilegedSunset {
    uint64 public constant TERM =
        uint64(E.GOVERNANCE_PRIVILEGED_EXPIRY_MONTHS_AFTER_GM * E.UNITS_SECONDS_PER_MONTH);
    /// @notice The backstop may lie at most 5 years after deployment.
    uint64 public constant MAX_BACKSTOP_DELAY = uint64(5 * E.UNITS_SECONDS_PER_YEAR);

    /// @notice The ceremony account that binds and seals; powerless once sealed.
    address public immutable ceremonyDeployer;
    /// @notice The SbtGovernor (bound once by the ceremony); address(0) until bound.
    address public activator;
    /// @notice True once the ceremony has bound the governor and sealed this contract.
    bool public isSealed;
    /// @notice The latest time GM may be recorded; the roles end by latestGm + TERM.
    uint64 public immutable latestGm;
    uint64 public gmAt;
    bool public gmRecorded;

    event MainnetRecorded(uint64 gmAt, uint64 expiresAt);
    event GovernorBound(address indexed governor);
    event CeremonySealed();

    error NotActivator(address caller);
    error AlreadyRecorded(uint64 gmAt);
    error BadBackstop(uint64 latestGm);
    error PastBackstop(uint64 latestGm);
    error NotCeremonyDeployer(address caller);
    error AlreadyBound();
    error NotBound();
    error Sealed();
    error NotSealed();
    error GovernorMismatch();
    error RoleOverlap(address account);

    constructor(address ceremonyDeployer_, uint64 latestGm_) {
        // An explicit argument: under the CREATE2 factory msg.sender is the factory (PBA-L2-002).
        ceremonyDeployer = InitialAdmin.check(ceremonyDeployer_);
        if (latestGm_ <= block.timestamp || uint256(latestGm_) > block.timestamp + MAX_BACKSTOP_DELAY) {
            revert BadBackstop(latestGm_);
        }
        latestGm = latestGm_;
    }

    /// @notice Bind the governor as the activator. Ceremony only, once, before seal; the governor
    ///         must already name this sunset (the link is mutual).
    function bindGovernor(address governor_) external {
        if (msg.sender != ceremonyDeployer) revert NotCeremonyDeployer(msg.sender);
        if (isSealed) revert Sealed();
        if (activator != address(0)) revert AlreadyBound();
        InitialAdmin.check(governor_);
        if (governor_ == ceremonyDeployer) revert RoleOverlap(governor_);
        if (address(IClassGovernor(governor_).sunset()) != address(this)) revert GovernorMismatch();
        activator = governor_;
        emit GovernorBound(governor_);
    }

    /// @notice End the ceremony: nothing can be bound after this, and the deployer has no power.
    function seal() external {
        if (msg.sender != ceremonyDeployer) revert NotCeremonyDeployer(msg.sender);
        if (isSealed) revert Sealed();
        if (activator == address(0)) revert NotBound();
        isSealed = true;
        emit CeremonySealed();
    }

    /// @notice Record mainnet (GM) as now. Once only, and not after the backstop.
    function recordMainnet() external {
        if (!isSealed) revert NotSealed();
        if (msg.sender != activator) revert NotActivator(msg.sender);
        if (gmRecorded) revert AlreadyRecorded(gmAt);
        if (block.timestamp > latestGm) revert PastBackstop(latestGm);
        gmRecorded = true;
        gmAt = uint64(block.timestamp);
        emit MainnetRecorded(gmAt, gmAt + TERM);
    }

    /// @notice When the roles end: GM + 12 months, or latestGm + 12 months while GM is unrecorded.
    ///         latestGm is bounded at construction, so the sum always fits in uint64.
    function expiresAt() public view returns (uint64) {
        return (gmRecorded ? gmAt : latestGm) + TERM;
    }

    /// @notice True while the emergency multisig and the guardian may still act (never before the
    ///         ceremony seals this contract).
    function privilegedActive() external view returns (bool) {
        return isSealed && block.timestamp < expiresAt();
    }
}
