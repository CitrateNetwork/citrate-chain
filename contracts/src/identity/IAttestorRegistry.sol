// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

/// @title IAttestorRegistry: what a membership minter (MemberSBT v2, ID-S3 I3-3) uses
/// @notice TOK1B ID-S2 I2-2. Spec: specs/tla/tok1b/AttestorRegistry.tla (T2-3), invariants
///         INV-I2..INV-I5. The registry holds no identity data: only hiding commitments, roots,
///         nullifiers and counters (INV-I1, tripwire I3-7).
interface IAttestorRegistry {
    /// @notice Records one mint for `attestor` in `scope` and burns `nullifier` forever.
    ///         Only the minter governance set for `scope` may call it. Reverts unless the
    ///         attestor is active and scoped for `scope`, `commitmentRoot` is a root that
    ///         attestor posted for `scope`, `revocationRoot` is its CURRENT revocation root
    ///         for `scope`, the nullifier was never used in `scope`, and the attestor is
    ///         under its mint cap for the current epoch.
    /// @dev The caller verifies the zero-knowledge proof over the same values first.
    function consumeMint(
        uint8 scope,
        address attestor,
        uint256 commitmentRoot,
        uint256 revocationRoot,
        uint256 nullifier
    ) external;

    /// @notice True while `attestor` is governed in and holds `scope`.
    function hasScope(address attestor, uint8 scope) external view returns (bool);

    /// @notice The attestor's governance cap, in basis points of the live electorate, for
    ///         attestor-governance votes (INV-I8).
    function govCapBps(address attestor) external view returns (uint16);

    /// @notice The attestor's current revocation root for `scope`.
    function revocationRoot(address attestor, uint8 scope) external view returns (uint256);

    /// @notice True iff `attestor` posted `root` as a commitment root for `scope`.
    function isKnownRoot(address attestor, uint8 scope, uint256 root) external view returns (bool);
}
