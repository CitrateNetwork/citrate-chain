// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {SaltEconomics as E} from "../lib/SaltEconomics.sol";

/// @title PrivilegedSunset: the on-chain end of the transitional emergency roles
/// @notice TOK1B GOV-S1 G1-3. White paper G.7 (privileged roles table): the emergency multisig
///         and the guardian expire 12 months after mainnet. INV-P5; TLA+ `SbtGovernance` T1-5
///         (`EmergencySunset`). The mainnet time (GM) is recorded on chain once, by the
///         activator the genesis builder names; from then the expiry is GM + 12 months
///         (SaltEconomics.GOVERNANCE_PRIVILEGED_EXPIRY_MONTHS_AFTER_GM) and nothing can move it.
///         Before GM is recorded the roles are active (the paper fixes no earlier end).
contract PrivilegedSunset {
    uint64 public constant TERM =
        uint64(E.GOVERNANCE_PRIVILEGED_EXPIRY_MONTHS_AFTER_GM * E.UNITS_SECONDS_PER_MONTH);

    address public immutable activator;
    uint64 public gmAt;

    event MainnetRecorded(uint64 gmAt, uint64 expiresAt);

    error ZeroActivator();
    error NotActivator(address caller);
    error AlreadyRecorded(uint64 gmAt);

    constructor(address activator_) {
        if (activator_ == address(0)) revert ZeroActivator();
        activator = activator_;
    }

    /// @notice Record mainnet (GM) as now. Once only.
    function recordMainnet() external {
        if (msg.sender != activator) revert NotActivator(msg.sender);
        if (gmAt != 0) revert AlreadyRecorded(gmAt);
        gmAt = uint64(block.timestamp);
        emit MainnetRecorded(gmAt, gmAt + TERM);
    }

    /// @notice GM + 12 months, or 0 while GM is not recorded.
    function expiresAt() public view returns (uint64) {
        return gmAt == 0 ? 0 : gmAt + TERM;
    }

    /// @notice True while the emergency multisig and the guardian may still act.
    function privilegedActive() external view returns (bool) {
        return gmAt == 0 || block.timestamp < expiresAt();
    }
}
