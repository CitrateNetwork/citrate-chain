// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {TeamVestingWallet} from "./TeamVestingWallet.sol";
import {SaltEconomics as E} from "../lib/SaltEconomics.sol";

/// @title Tok1bTeamVesting: the block-0 holder of the TEAM_VESTING bucket (TOK1B, owner round 6 item 5)
/// @notice The reviewed `TeamVestingWallet` (OZ v5 `VestingWalletCliff`) with the schedule fixed in code
///         and the beneficiary locked:
///         - duration and cliff are the generated `TEAM_VESTING_VEST_MONTHS` and
///           `TEAM_VESTING_CLIFF_MONTHS` of `economics/salt-economics.toml` (INV-V1), in
///           `UNITS_SECONDS_PER_MONTH`; they are not constructor inputs, so the code pin fixes them;
///         - the beneficiary (`owner()`) must be a contract (the hybrid PQAccount the ceremony places
///           before this one) and can never change: `transferOwnership` and `renounceOwnership`
///           revert. A PQAccount rotates its keys through its own guardian recovery, so the address
///           never needs to move, and a renounce would send every later release to address(0).
///         `release()` stays permissionless and pays native SALT to the beneficiary, OZ unchanged.
contract Tok1bTeamVesting is TeamVestingWallet {
    /// The vesting duration in seconds (48 generated months).
    uint64 public constant VEST_SECONDS = uint64(E.TEAM_VESTING_VEST_MONTHS * E.UNITS_SECONDS_PER_MONTH);
    /// The cliff in seconds after `start` (12 generated months).
    uint64 public constant CLIFF_SECONDS = uint64(E.TEAM_VESTING_CLIFF_MONTHS * E.UNITS_SECONDS_PER_MONTH);

    error BeneficiaryNotAContract();
    error BeneficiaryLocked();

    constructor(address beneficiary, uint64 startTimestamp)
        TeamVestingWallet(beneficiary, startTimestamp, VEST_SECONDS, CLIFF_SECONDS)
    {
        if (beneficiary.code.length == 0) revert BeneficiaryNotAContract();
    }

    /// @dev The beneficiary is fixed for the life of the wallet.
    function transferOwnership(address) public pure override {
        revert BeneficiaryLocked();
    }

    /// @dev The beneficiary is fixed for the life of the wallet.
    function renounceOwnership() public pure override {
        revert BeneficiaryLocked();
    }
}
