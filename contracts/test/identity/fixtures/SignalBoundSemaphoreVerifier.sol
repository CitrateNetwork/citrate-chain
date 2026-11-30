// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISemaphoreVerifier} from "../../../src/identity/zk/vendor/semaphore-4.14.5/interfaces/ISemaphoreVerifier.sol";

/// @notice TEST FIXTURE ONLY (never deployed; lives under test/). Stands in for the vendored
///         Semaphore Groth16 verifier underneath the REAL CitrateMembershipVerifier (chain#525):
///         accepts iff pA[0] equals a hash of the exact four public signals and the depth, so the
///         wrapper's scope, root, message and depth handling runs unchanged and any wrong signal
///         fails. Real pairing checks on real proofs are TOK-ZK's tests (#525).
contract SignalBoundSemaphoreVerifier is ISemaphoreVerifier {
    function expected(uint256[4] memory pub, uint256 depth) public pure returns (uint256) {
        return uint256(keccak256(abi.encode("signal-bound", pub, depth))) >> 8;
    }

    function verifyProof(
        uint256[2] calldata pA,
        uint256[2][2] calldata,
        uint256[2] calldata,
        uint256[4] calldata pub,
        uint256 depth
    ) external pure returns (bool) {
        return pA[0] == expected(pub, depth);
    }
}
