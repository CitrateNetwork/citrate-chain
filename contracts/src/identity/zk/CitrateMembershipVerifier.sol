// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISemaphoreVerifier} from "./vendor/semaphore-4.14.5/interfaces/ISemaphoreVerifier.sol";
import {IMembershipRootSource} from "./IMembershipRootSource.sol";

/// @title CitrateMembershipVerifier: Semaphore v4 membership proofs for MemberSBT v2
/// @notice TOK1B ID-S3 I3-1. Wraps the audited Semaphore v4 Groth16 verifier (vendored unchanged
///         from semaphore-protocol v4.14.5, circuit v4.13.0+ with the BinaryMerkleRoot fix,
///         production keys from the PSE "Semaphore Binary Merkle Root Fix" phase-2 ceremony).
///         Provenance, hashes and the audit record: docs/tok1b/I3-1_MEMBERSHIP_CIRCUIT.md.
///
///         Statement proven (Semaphore v4, unchanged): the prover knows `secret` such that
///         commitment C = Poseidon(Ax, Ay) of the Baby Jubjub public key of `secret` is a leaf of
///         the tree with root `merkleTreeRoot`, and nullifier = Poseidon(hash(scope), secret).
///         Public inputs: [merkleTreeRoot, nullifier, hash(message), hash(scope)], where
///         hash(x) = uint256(keccak256(abi.encodePacked(x))) >> 8 (as Semaphore.sol does).
///
///         Citrate bindings, checked here:
///         - scope is fixed per deployment to `sbtScope` = keccak256(abi.encode("citrate-sbt/v1",
///           chainid)), so one secret yields exactly one nullifier on this chain (INV-I2, INV-I3;
///           the nullifier itself is consumed by the caller, never here);
///         - the root must be nonzero (audit A2K-05: an out-of-range merkleProofLength proves
///           root 0 for any secret) and known to the attestor registry for (attestor, credScope), and the
///           attestor must hold credScope (INV-I4); a replaced root is accepted only for
///           `rootGrace` seconds after it was replaced;
///         - the message is built by the consumer from its own address, the chain id and the
///           action (mint recipient, or token id and nonce for a re-proof), so a proof cannot be
///           redirected to another wallet or token (ProVerif T2-5 front-running query).
///
///         Stateless and not upgradeable. Gas: about 4 pairings plus 4 ecMul on 0x06-0x08.
contract CitrateMembershipVerifier {
    /// @notice A Semaphore v4 proof as produced by @semaphore-protocol/proof `generateProof`
    ///         (points in its packed order). The message is not carried: the consumer derives it.
    struct MembershipProof {
        uint256 merkleTreeDepth;
        uint256 merkleTreeRoot;
        uint256 nullifier;
        uint256 scope;
        uint256[8] points;
    }

    /// @notice Tree depths with production artifacts (Semaphore Constants.sol MIN_DEPTH/MAX_DEPTH).
    uint256 public constant MIN_DEPTH = 1;
    uint256 public constant MAX_DEPTH = 32;
    /// @notice Upper bound on the grace window for replaced roots.
    uint64 public constant MAX_ROOT_GRACE = 1 days;

    bytes32 public constant MINT_TAG = keccak256("citrate-sbt/v1/mint");
    bytes32 public constant REPROOF_TAG = keccak256("citrate-sbt/v1/reproof");

    ISemaphoreVerifier public immutable semaphoreVerifier;
    IMembershipRootSource public immutable rootSource;
    /// @notice The one Semaphore scope every Citrate SBT proof uses on this chain.
    uint256 public immutable sbtScope;
    /// @notice Seconds a replaced root stays acceptable (Semaphore's merkleTreeDuration).
    uint64 public immutable rootGrace;

    error ZeroAddress();
    error RootGraceTooLong(uint64 rootGrace);
    error DepthNotSupported(uint256 depth);
    error WrongScope(uint256 scope);
    error AttestorNotInScope(address attestor, uint8 credScope);
    error UnknownRoot(uint256 root);
    error RootExpired(uint256 root, uint64 supersededAt);
    error InvalidProof();

    constructor(ISemaphoreVerifier semaphoreVerifier_, IMembershipRootSource rootSource_, uint64 rootGrace_) {
        if (address(semaphoreVerifier_) == address(0) || address(rootSource_) == address(0)) revert ZeroAddress();
        if (rootGrace_ > MAX_ROOT_GRACE) revert RootGraceTooLong(rootGrace_);
        semaphoreVerifier = semaphoreVerifier_;
        rootSource = rootSource_;
        rootGrace = rootGrace_;
        sbtScope = uint256(keccak256(abi.encode("citrate-sbt/v1", block.chainid)));
    }

    /// @notice Verifies `p` for `attestor`'s tree in `credScope` with the consumer-derived
    ///         `message`. Reverts on any failure; never consumes the nullifier.
    /// @return asOf The time at which membership (hence non-revocation) is proven: now if the
    ///         root is current, else the time the root was replaced.
    function verify(address attestor, uint8 credScope, MembershipProof calldata p, uint256 message)
        external
        view
        returns (uint64 asOf)
    {
        if (p.merkleTreeDepth < MIN_DEPTH || p.merkleTreeDepth > MAX_DEPTH) revert DepthNotSupported(p.merkleTreeDepth);
        // Audit fed#753 A2K-05: Semaphore 4.14.5 does not range-check merkleProofLength, so a
        // length above the circuit depth yields a VALID proof of root 0 for any secret. No real
        // tree has root 0; refuse it here, independent of what the root source reports.
        if (p.merkleTreeRoot == 0) revert UnknownRoot(0);
        if (p.scope != sbtScope) revert WrongScope(p.scope);
        if (!rootSource.hasScope(attestor, credScope)) revert AttestorNotInScope(attestor, credScope);

        (bool known, uint64 supersededAt) = rootSource.rootStatus(attestor, credScope, p.merkleTreeRoot);
        if (!known) revert UnknownRoot(p.merkleTreeRoot);
        if (supersededAt == 0) {
            asOf = uint64(block.timestamp);
        } else {
            // supersededAt is never in the future; the window end is exclusive (as Semaphore.sol).
            if (block.timestamp - supersededAt >= rootGrace) revert RootExpired(p.merkleTreeRoot, supersededAt);
            asOf = supersededAt;
        }

        bool ok = semaphoreVerifier.verifyProof(
            [p.points[0], p.points[1]],
            [[p.points[2], p.points[3]], [p.points[4], p.points[5]]],
            [p.points[6], p.points[7]],
            [p.merkleTreeRoot, p.nullifier, _hash(message), _hash(p.scope)],
            p.merkleTreeDepth
        );
        if (!ok) revert InvalidProof();
    }

    /// @notice Message a mint proof must carry: binds the consumer, the chain and the recipient.
    function mintMessage(address consumer, address to) public view returns (uint256) {
        return uint256(keccak256(abi.encode(MINT_TAG, block.chainid, consumer, to)));
    }

    /// @notice Message a non-revocation re-proof must carry: binds the consumer, the chain, the
    ///         token and the consumer's per-token nonce.
    function reproofMessage(address consumer, uint256 tokenId, uint256 nonce) public view returns (uint256) {
        return uint256(keccak256(abi.encode(REPROOF_TAG, block.chainid, consumer, tokenId, nonce)));
    }

    /// @dev Semaphore.sol `_hash`: keccak256 reduced below the BN254 scalar field.
    function _hash(uint256 x) private pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(x))) >> 8;
    }
}
