// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

/// @title ICitrateMembershipVerifier: what MemberSBT v2 calls on the membership verifier
/// @notice TOK1B ID-S3 I3-3. ABI-compatible with CitrateMembershipVerifier (I3-1, TOK-ZK,
///         chain#525): the audited Semaphore v4 Groth16 verifier reused unchanged, behind a
///         wrapper that checks the tree depth, the per-chain scope, the attestor's scope and the
///         root's status in AttestorRegistry (IMembershipRootSource), and binds a consumer-built
///         message. MemberSBT v2 depends only on this interface; no circuit lives here.
interface ICitrateMembershipVerifier {
    /// @notice A Semaphore v4 proof as produced by @semaphore-protocol/proof `generateProof`.
    struct MembershipProof {
        uint256 merkleTreeDepth;
        uint256 merkleTreeRoot;
        uint256 nullifier;
        uint256 scope;
        uint256[8] points;
    }

    /// @notice Reverts unless `p` proves membership in `attestor`'s tree for `credScope` with
    ///         `message`. Never consumes the nullifier.
    /// @return asOf the time membership (hence non-revocation) is proven
    function verify(address attestor, uint8 credScope, MembershipProof calldata p, uint256 message)
        external
        view
        returns (uint64 asOf);

    /// @notice The message a mint proof must carry (binds consumer, chain and recipient).
    function mintMessage(address consumer, address to) external view returns (uint256);
}
