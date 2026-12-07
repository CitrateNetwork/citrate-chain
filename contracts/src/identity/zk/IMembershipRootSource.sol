// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

/// @title IMembershipRootSource: what the membership verifier reads from the attestor registry
/// @notice TOK1B ID-S3 I3-1 / I3-8. Implemented by AttestorRegistry (ID-S2 I2-2). Posted as
///         `TOK1B INTERFACE X6` in codex/LOG.md before any code against it.
///
///         Revocation model (AIR_MEMBERSHIP_V1 via precompile 0x0131, no non-membership
///         circuit): an attestor revokes a commitment by setting its leaf to zero in its depth-20
///         Poseidon2-KoalaBear Merkle tree and posting the new root. A proof of membership against a root is
///         therefore also a proof of non-revocation as of the moment that root stopped being
///         current. Every root the attestor replaces (by an add batch or by a revocation) gets a
///         superseded timestamp; the verifier accepts a replaced root only for a short grace
///         window and dates the attestation at the superseded time, so a revocation reaches
///         weight within the revocation time limit d (INV-W1, INV-I7).
interface IMembershipRootSource {
    /// @notice Status of `root` in `attestor`'s tree for credential scope `credScope`.
    /// @return known True iff the attestor ever posted `root` for `credScope`.
    /// @return supersededAt 0 while `root` is the attestor's current root for `credScope`;
    ///         otherwise the block timestamp at which a later root replaced it.
    function rootStatus(address attestor, uint8 credScope, uint256 root)
        external
        view
        returns (bool known, uint64 supersededAt);

    /// @notice True while `attestor` is governed in and holds `credScope` (INV-I4).
    function hasScope(address attestor, uint8 credScope) external view returns (bool);

    /// @notice Block timestamp of `attestor`'s latest revocation in `credScope` (0 if none).
    ///         Payout consumers require an attestation dated at or after it (INV-I5, I3-8).
    function lastRevocationAt(address attestor, uint8 credScope) external view returns (uint64);
}
