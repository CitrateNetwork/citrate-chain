// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

/// @title MLDSA65 - ML-DSA-65 (FIPS 204) signature check through precompile 0x0123
/// @notice Wraps the Citrate ML-DSA-65 verify precompile (ADR_PQ_ACCOUNTS_2026-12-07,
///         spec `docs/precompiles/MLDSA65_VERIFY.md`). Input layout:
///         `pk (1952) || sig (3309) || ctx_len (1) || ctx || msg`; output is a
///         32-byte word, 1 valid / 0 invalid.
/// @dev Fail closed: a wrong-length key or signature, an over-long context, a
///      frame that fails (out of gas, reserved address) and a call that returns
///      anything but exactly the word 1 (for example an empty account on a chain
///      without the precompile) are all `false`. Never reverts.
library MLDSA65 {
    /// The precompile address (crypto page 0x0120-0x012F).
    address internal constant PRECOMPILE = address(0x0123);
    /// FIPS 204 Table 2.
    uint256 internal constant PUBLIC_KEY_LEN = 1952;
    uint256 internal constant SIGNATURE_LEN = 3309;
    /// FIPS 204 bounds the context string to 255 bytes.
    uint256 internal constant MAX_CONTEXT_LEN = 255;

    /// @notice ML-DSA.Verify(pk, digest, sig, ctx) through 0x0123.
    function verify(bytes memory pk, bytes memory sig, bytes memory ctx, bytes32 digest) internal view returns (bool) {
        if (pk.length != PUBLIC_KEY_LEN || sig.length != SIGNATURE_LEN || ctx.length > MAX_CONTEXT_LEN) {
            return false;
        }
        bytes memory input = abi.encodePacked(pk, sig, uint8(ctx.length), ctx, digest);
        (bool ok, bytes memory ret) = PRECOMPILE.staticcall(input);
        if (!ok || ret.length != 32) return false;
        return abi.decode(ret, (uint256)) == 1;
    }
}
