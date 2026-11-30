// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {IMembershipVerifier} from "../../../src/identity/IMembershipVerifier.sol";

/// @notice TEST FIXTURE ONLY (never deployed; lives under test/). Accepts a "proof" iff pA[0]
///         equals a hash of the exact public signals and the other words equal fixed markers, so
///         a test fails whenever MemberSBT v2 passes a wrong root, nullifier, recipient hash,
///         domain or time. Soundness of the real proof is the audited circuit's job (I3-1).
contract SignalBoundVerifier is IMembershipVerifier {
    uint256 internal constant FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    function expected(uint256[6] memory pub) public pure returns (uint256) {
        return uint256(keccak256(abi.encode("signal-bound", pub))) % FIELD;
    }

    function verifyProof(
        uint256[2] calldata pA,
        uint256[2][2] calldata pB,
        uint256[2] calldata pC,
        uint256[6] calldata pub
    ) external pure returns (bool) {
        return pA[0] == expected(pub) && pA[1] == 1 && pB[0][0] == 2 && pB[0][1] == 3 && pB[1][0] == 4
            && pB[1][1] == 5 && pC[0] == 6 && pC[1] == 7;
    }
}
