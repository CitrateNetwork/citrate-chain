// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

/// @title IMembershipVerifier: the Groth16 verifier MemberSBT v2 calls (TOK1B I3-1 / I3-3)
/// @notice The shape of the snarkjs Groth16 Solidity verifier, so the audited Semaphore-style
///         membership circuit's generated verifier (I3-1, ADR fed#718: Groth16 on BN254 over
///         precompiles 0x06-0x08) is deployed unchanged. No circuit lives in this repository yet;
///         MemberSBT v2 depends only on this interface.
///
///         Public signals, in order (posted in codex/LOG.md, X5 chain side):
///         [0] commitmentRoot  root of the attestor's commitment tree for SCOPE_KYC_INDIVIDUAL
///         [1] revocationRoot  the attestor's CURRENT revocation root for that scope
///         [2] nullifier       N = Poseidon(scope, secret)
///         [3] recipientHash   uint256(keccak256(abi.encodePacked(holder))) >> 8 (binds the wallet)
///         [4] scope           uint256(keccak256("citrate-sbt")) >> 8 (the nullifier domain)
///         [5] validAt         unix seconds; the circuit proves the credential's expiry >= validAt
interface IMembershipVerifier {
    function verifyProof(
        uint256[2] calldata pA,
        uint256[2][2] calldata pB,
        uint256[2] calldata pC,
        uint256[6] calldata pubSignals
    ) external view returns (bool);
}
