// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {CitrateMembershipVerifierV2} from "../../../../src/identity/zk/CitrateMembershipVerifierV2.sol";

/// Test fixture only (never deployed): a stand-in for the node's 0x0131 STARK_VERIFY precompile.
/// It models a BINDING prover: a "proof" is valid iff it equals TestStarkProver.proofFor over the
/// exact AIR id and 43 public limbs (root, nullifier, scope, message) the verifier submits, so a
/// change to any public value (another message, token, nonce, root or nullifier) is refused, as
/// the real STARK refuses it. Membership itself (secret in tree) is the test's choice of which
/// proofs to make. The real verifier is exercised by chain#624's precompile tests and the dry run.
contract StarkMembershipOracle {
    uint256 internal constant HEAD = 4 + 4 * 43;

    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length < HEAD || bytes4(input[0:4]) != bytes4(uint32(2))) return abi.encode(uint256(0));
        bytes32 want = keccak256(abi.encodePacked("citrate-test-stark/v1", input[0:HEAD]));
        bool ok = input.length == HEAD + 32 && bytes32(input[HEAD:HEAD + 32]) == want;
        return abi.encode(ok ? uint256(1) : uint256(0));
    }
}

library TestStarkProver {
    address internal constant STARK = address(0x0131);

    /// Installs the oracle at 0x0131 (call from a Test with vm.etch available via the caller).
    function oracleCode() internal returns (bytes memory) {
        return address(new StarkMembershipOracle()).code;
    }

    /// A 48-byte digest (12 canonical u32 limbs) derived from `label`.
    function digest(string memory label) internal pure returns (bytes memory d) {
        bytes32 h = keccak256(bytes(label));
        for (uint256 i = 0; i < 12; i++) {
            d = bytes.concat(d, bytes4(uint32(uint256(keccak256(abi.encode(h, i))) % 0x7f000001)));
        }
    }

    /// The proof the oracle accepts for (root, nullifier, message) under `v`'s scope.
    function prove(CitrateMembershipVerifierV2 v, bytes memory root, bytes memory nullifier, uint256 message)
        internal
        view
        returns (CitrateMembershipVerifierV2.MembershipProofV2 memory p)
    {
        p = CitrateMembershipVerifierV2.MembershipProofV2(root, nullifier, "");
        bytes memory head = v.precompileInput(p, message);
        p.proof = abi.encodePacked(keccak256(abi.encodePacked("citrate-test-stark/v1", head)));
    }
}
