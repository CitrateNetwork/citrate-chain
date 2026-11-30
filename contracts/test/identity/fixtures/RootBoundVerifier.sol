// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ICitrateMembershipVerifier} from "../../../src/identity/ICitrateMembershipVerifier.sol";
import {IMembershipRootSource} from "../../../src/identity/zk/IMembershipRootSource.sol";

/// @notice TEST FIXTURE ONLY (never deployed; lives under test/). Follows the root, scope and
///         message rules of CitrateMembershipVerifier (chain#525) but replaces the Groth16 check
///         with "points[0] equals a hash of the exact public values", so a test fails whenever
///         MemberSBT v2 passes a wrong recipient, nullifier, root or attestor. The real pairing
///         check and its proof fixtures are TOK-ZK's (#525).
contract RootBoundVerifier is ICitrateMembershipVerifier {
    IMembershipRootSource public immutable rootSource;
    uint256 public immutable sbtScope;
    uint64 public immutable rootGrace;

    error WrongScope(uint256 scope);
    error AttestorNotInScope(address attestor, uint8 credScope);
    error UnknownRoot(uint256 root);
    error RootExpired(uint256 root, uint64 supersededAt);
    error InvalidProof();

    constructor(IMembershipRootSource rootSource_, uint64 rootGrace_) {
        rootSource = rootSource_;
        rootGrace = rootGrace_;
        sbtScope = uint256(keccak256(abi.encode("citrate-sbt/v1", block.chainid)));
    }

    function expected(uint256 root, uint256 nullifier, uint256 message) public view returns (uint256) {
        return uint256(keccak256(abi.encode("root-bound", root, nullifier, message, sbtScope))) >> 8;
    }

    function verify(address attestor, uint8 credScope, MembershipProof calldata p, uint256 message)
        external
        view
        returns (uint64 asOf)
    {
        if (p.scope != sbtScope) revert WrongScope(p.scope);
        if (!rootSource.hasScope(attestor, credScope)) revert AttestorNotInScope(attestor, credScope);
        (bool known, uint64 supersededAt) = rootSource.rootStatus(attestor, credScope, p.merkleTreeRoot);
        if (!known) revert UnknownRoot(p.merkleTreeRoot);
        if (supersededAt == 0) {
            asOf = uint64(block.timestamp);
        } else {
            if (block.timestamp - supersededAt >= rootGrace) revert RootExpired(p.merkleTreeRoot, supersededAt);
            asOf = supersededAt;
        }
        if (p.points[0] != expected(p.merkleTreeRoot, p.nullifier, message)) revert InvalidProof();
    }

    function mintMessage(address consumer, address to) public view returns (uint256) {
        return uint256(keccak256(abi.encode(keccak256("citrate-sbt/v1/mint"), block.chainid, consumer, to)));
    }
}
