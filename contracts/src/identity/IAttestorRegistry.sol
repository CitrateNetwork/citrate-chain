// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {IMembershipRootSource} from "./zk/IMembershipRootSource.sol";

/// @title IAttestorRegistry: what a membership minter (MemberSBT v2, ID-S3 I3-3) uses
/// @notice TOK1B ID-S2 I2-2. Spec: specs/tla/tok1b/AttestorRegistry.tla (T2-3), invariants
///         INV-I2..INV-I5. The registry holds no identity data: only hiding commitments, roots,
///         nullifiers and counters (INV-I1, tripwire I3-7). The root reads the membership
///         verifier needs are IMembershipRootSource (AIR_MEMBERSHIP_V2 model, ADR G7).
interface IAttestorRegistry is IMembershipRootSource {
    /// @notice Records one mint for `attestor` in `scope` and burns `nullifier` forever.
    ///         Only the minter governance set for `scope` may call it. Reverts unless the
    ///         attestor is active and scoped for `scope`, the nullifier was never used in
    ///         `scope`, and the attestor is under its mint cap for the current epoch.
    /// @dev The caller verifies the membership proof (root, scope, message) first.
    function consumeMint(uint8 scope, address attestor, bytes calldata nullifierDigest) external;

    /// @notice The attestor's governance cap, in basis points of the live electorate, for
    ///         attestor-governance votes (INV-I8).
    function govCapBps(address attestor) external view returns (uint16);

    /// @notice The attestor's governance cap as of time `t` (every change with time <= t applied;
    ///         0 before it was first added), for SbtGovernor's snapshot tally (#567).
    function govCapBpsAt(address attestor, uint64 t) external view returns (uint16);
}
