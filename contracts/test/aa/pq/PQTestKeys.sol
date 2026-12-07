// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

/// @title Test fixture: a keyed stand-in for precompile 0x0123 (tests only)
/// @notice Forge has no ML-DSA-65 precompile, so the account LOGIC tests etch
///         this contract at 0x0123. It keeps the precompile's exact byte layout
///         (`pk 1952 || sig 3309 || ctx_len || ctx || msg`, 32-byte 0/1 word,
///         false on malformed input) and is unforgeable without the secret:
///           pk  = expand(keccak256(secret))            (1952 bytes)
///           sig = secret || keccak256(TAG, secret, ctx, msg) || zeros
///         A signer that only knows `pk` cannot produce a valid signature, and a
///         signature binds pk, ctx and msg. The real ML-DSA-65 path is proven by
///         the Rust REVM end-to-end test against the real precompile
///         (core/execution/tests/pq_account_e2e.rs).
contract MLDSA65TestOracle {
    bytes32 internal constant TAG = keccak256("citrate.test.mldsa65-oracle.v1");
    uint256 internal constant PK = 1952;
    uint256 internal constant SIG = 3309;

    fallback(bytes calldata input) external returns (bytes memory) {
        return abi.encode(_ok(input) ? uint256(1) : uint256(0));
    }

    function _ok(bytes calldata input) internal pure returns (bool) {
        if (input.length < PK + SIG + 1) return false;
        bytes calldata pk = input[0:PK];
        bytes calldata sig = input[PK:PK + SIG];
        uint256 ctxLen = uint8(input[PK + SIG]);
        uint256 off = PK + SIG + 1;
        if (input.length < off + ctxLen) return false;
        bytes calldata ctx = input[off:off + ctxLen];
        bytes calldata msg_ = input[off + ctxLen:];
        if (msg_.length > 8192) return false;
        bytes32 secret = bytes32(sig[0:32]);
        if (keccak256(pk) != keccak256(PQTestKeys.expand(secret))) return false;
        return bytes32(sig[32:64]) == keccak256(abi.encodePacked(TAG, secret, ctx, msg_));
    }
}

library PQTestKeys {
    bytes32 internal constant TAG = keccak256("citrate.test.mldsa65-oracle.v1");

    function secretOf(uint256 seed) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("pq-test-secret", seed));
    }

    function expand(bytes32 secret) internal pure returns (bytes memory out) {
        out = new bytes(1952);
        bytes32 k = keccak256(abi.encodePacked(secret));
        for (uint256 i = 0; i < 61; ++i) {
            bytes32 w = keccak256(abi.encodePacked(k, i));
            for (uint256 j = 0; j < 32; ++j) {
                out[i * 32 + j] = w[j];
            }
        }
    }

    function pk(uint256 seed) internal pure returns (bytes memory) {
        return expand(secretOf(seed));
    }

    function pkHash(uint256 seed) internal pure returns (bytes32) {
        return keccak256(pk(seed));
    }

    function sign(uint256 seed, bytes memory ctx, bytes32 digest) internal pure returns (bytes memory sig) {
        bytes32 secret = secretOf(seed);
        sig = new bytes(3309);
        bytes32 tag = keccak256(abi.encodePacked(TAG, secret, ctx, digest));
        for (uint256 j = 0; j < 32; ++j) {
            sig[j] = secret[j];
            sig[32 + j] = tag[j];
        }
    }
}
