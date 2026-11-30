// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {SaltEconomics as E} from "../lib/SaltEconomics.sol";
import {InitialAdmin} from "../lib/InitialAdmin.sol";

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
contract PrivilegedSunset {
    uint64 public constant TERM =
        uint64(E.GOVERNANCE_PRIVILEGED_EXPIRY_MONTHS_AFTER_GM * E.UNITS_SECONDS_PER_MONTH);
    /// @notice The backstop may lie at most 5 years after deployment.
    uint64 public constant MAX_BACKSTOP_DELAY = uint64(5 * E.UNITS_SECONDS_PER_YEAR);

    address public immutable activator;
    /// @notice The latest time GM may be recorded; the roles end by latestGm + TERM.
    uint64 public immutable latestGm;
    uint64 public gmAt;
    bool public gmRecorded;

    event MainnetRecorded(uint64 gmAt, uint64 expiresAt);

    error NotActivator(address caller);
    error AlreadyRecorded(uint64 gmAt);
    error BadBackstop(uint64 latestGm);
    error PastBackstop(uint64 latestGm);

    constructor(address activator_, uint64 latestGm_) {
        // PBA-L2-002: an activator equal to zero or the CREATE2 factory could never record GM.
        activator = InitialAdmin.check(activator_);
        if (latestGm_ <= block.timestamp || uint256(latestGm_) > block.timestamp + MAX_BACKSTOP_DELAY) {
            revert BadBackstop(latestGm_);
        }
        latestGm = latestGm_;
    }

    /// @notice Record mainnet (GM) as now. Once only, and not after the backstop.
    function recordMainnet() external {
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

    /// @notice True while the emergency multisig and the guardian may still act.
    function privilegedActive() external view returns (bool) {
        return block.timestamp < expiresAt();
    }
}
