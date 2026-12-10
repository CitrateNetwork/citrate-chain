// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Vm} from "forge-std/Vm.sol";

/// @title Signature oracles for the ValidatorRegistryV2 adversarial suite (test fixture only)
/// @notice The registry calls three verifiers: Ed25519 at 0x0120, ML-DSA-65 at 0x0123 and the
///         P-256 verifier at 0xc2b7...4De4. Foundry has none of them, and the unit tests mock
///         them to "valid". These oracles are etched at those addresses instead, so a signature
///         verifies ONLY if the holder of the secret produced it: a secret-key model (EUF-CMA
///         by construction), with the same input framing and the same fail-closed output as
///         the real precompiles (one 32-byte word, 1 valid / 0 invalid, never a revert on a
///         malformed input). A key belongs to the address that generated it; only that address
///         can sign with it, so an attacker actor can forge nothing it does not own.
/// @dev Not a cryptographic scheme: signatures are keccak tags under a per-key secret. What the
///      suite needs is that forgery, key substitution and cross-domain replay FAIL; that holds
///      because every tag binds (secret, domain/ctx, exact message bytes).
abstract contract OracleBase {
    /// The code is etched at the verifier address, so state starts empty there.
    uint256 internal _nonce;

    error NotKeyOwner();

    function _fresh(string memory tag, address owner) internal returns (bytes32) {
        return keccak256(abi.encode(tag, owner, ++_nonce, address(this)));
    }
}

/// Ed25519 at 0x0120: input pubkey(32) || sig(64) || message.
contract Ed25519Oracle is OracleBase {
    mapping(bytes32 => bytes32) internal _sk; // pk -> secret
    mapping(bytes32 => address) public ownerOf;

    function edKeygen() external returns (bytes32 pk) {
        bytes32 sk = _fresh("ed-sk", msg.sender);
        pk = keccak256(abi.encode("ed-pk", sk));
        _sk[pk] = sk;
        ownerOf[pk] = msg.sender;
    }

    function edSign(bytes32 pk, bytes calldata message) external view returns (bytes memory) {
        if (ownerOf[pk] != msg.sender || msg.sender == address(0)) revert NotKeyOwner();
        return _sig(_sk[pk], message);
    }

    function _sig(bytes32 sk, bytes memory message) internal pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encode("ed-sig-0", sk, message)), keccak256(abi.encode("ed-sig-1", sk, message)));
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length < 96) return abi.encode(uint256(0));
        bytes32 pk = bytes32(input[0:32]);
        bytes32 sk = _sk[pk];
        if (sk == bytes32(0)) return abi.encode(uint256(0));
        bool ok = keccak256(input[32:96]) == keccak256(_sig(sk, input[96:]));
        return abi.encode(uint256(ok ? 1 : 0));
    }
}

/// ML-DSA-65 at 0x0123: input pk(1952) || sig(3309) || ctx_len(1) || ctx || msg (msg <= 8 KiB).
contract MLDSA65Oracle is OracleBase {
    uint256 internal constant PK_LEN = 1952;
    uint256 internal constant SIG_LEN = 3309;
    uint256 internal constant MSG_CAP = 8192;

    mapping(bytes32 => bytes32) internal _sk; // keccak256(pk) -> secret
    mapping(bytes32 => address) public ownerOfHash;

    function pqKeygen() external returns (bytes memory pk) {
        bytes32 sk = _fresh("mldsa-sk", msg.sender);
        pk = new bytes(PK_LEN);
        // The whole key is derived from the secret, so any changed byte is a different key.
        for (uint256 i; i < PK_LEN / 32; ++i) {
            bytes32 w = keccak256(abi.encode("mldsa-pk", sk, i));
            assembly ("memory-safe") {
                mstore(add(add(pk, 32), mul(i, 32)), w)
            }
        }
        bytes32 tail = keccak256(abi.encode("mldsa-pk-tail", sk));
        for (uint256 j = (PK_LEN / 32) * 32; j < PK_LEN; ++j) {
            pk[j] = tail[j % 32];
        }
        bytes32 h = keccak256(pk);
        _sk[h] = sk;
        ownerOfHash[h] = msg.sender;
    }

    function pqSign(bytes calldata pk, bytes calldata ctx, bytes calldata message) external view returns (bytes memory) {
        bytes32 h = keccak256(pk);
        if (ownerOfHash[h] != msg.sender || msg.sender == address(0)) revert NotKeyOwner();
        return _sig(_sk[h], ctx, message);
    }

    function _sig(bytes32 sk, bytes memory ctx, bytes memory message) internal pure returns (bytes memory s) {
        s = new bytes(SIG_LEN);
        bytes32 t = keccak256(abi.encode("mldsa-sig", sk, ctx, message));
        assembly ("memory-safe") {
            mstore(add(s, 32), t)
        }
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        uint256 hdr = PK_LEN + SIG_LEN;
        if (input.length < hdr + 1) return abi.encode(uint256(0));
        uint256 ctxLen = uint8(input[hdr]);
        if (input.length < hdr + 1 + ctxLen) return abi.encode(uint256(0));
        if (input.length - (hdr + 1 + ctxLen) > MSG_CAP) return abi.encode(uint256(0));
        bytes32 sk = _sk[keccak256(input[0:PK_LEN])];
        if (sk == bytes32(0)) return abi.encode(uint256(0));
        bytes memory want = _sig(sk, input[hdr + 1:hdr + 1 + ctxLen], input[hdr + 1 + ctxLen:]);
        bool ok = keccak256(input[PK_LEN:hdr]) == keccak256(want);
        return abi.encode(uint256(ok ? 1 : 0));
    }
}

/// P-256 (RIP-7212 style daimo verifier): input abi.encode(hash, r, s, x, y).
contract P256Oracle is OracleBase {
    uint256 internal constant N_DIV_2 =
        57896044605178124381348723474703786764998477612067880171211129530534256022184;

    mapping(bytes32 => bytes32) internal _sk; // keccak(x, y) -> secret
    mapping(bytes32 => address) public ownerOfHash;

    function vrfKeygen() external returns (uint256 x, uint256 y) {
        bytes32 sk = _fresh("p256-sk", msg.sender);
        x = uint256(keccak256(abi.encode("p256-x", sk)));
        y = uint256(keccak256(abi.encode("p256-y", sk)));
        bytes32 h = keccak256(abi.encode(x, y));
        _sk[h] = sk;
        ownerOfHash[h] = msg.sender;
    }

    function vrfSign(uint256 x, uint256 y, bytes32 hash) external view returns (uint256 r, uint256 s) {
        bytes32 h = keccak256(abi.encode(x, y));
        if (ownerOfHash[h] != msg.sender || msg.sender == address(0)) revert NotKeyOwner();
        return _sig(_sk[h], hash);
    }

    function _sig(bytes32 sk, bytes32 hash) internal pure returns (uint256 r, uint256 s) {
        r = uint256(keccak256(abi.encode("p256-r", sk, hash)));
        s = uint256(keccak256(abi.encode("p256-s", sk, hash))) % N_DIV_2;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length != 160) return abi.encode(uint256(0));
        (bytes32 hash, uint256 r, uint256 s, uint256 x, uint256 y) =
            abi.decode(input, (bytes32, uint256, uint256, uint256, uint256));
        bytes32 sk = _sk[keccak256(abi.encode(x, y))];
        if (sk == bytes32(0)) return abi.encode(uint256(0));
        (uint256 wr, uint256 ws) = _sig(sk, hash);
        return abi.encode(uint256(r == wr && s == ws ? 1 : 0));
    }
}

/// Installs the three oracles at the verifier addresses the registry calls.
library SigOracles {
    address internal constant ED25519 = address(0x0120);
    address internal constant MLDSA65 = address(0x0123);
    address internal constant P256_VERIFIER = 0xc2b78104907F722DABAc4C69f826a522B2754De4;

    function install(Vm vm) internal {
        vm.clearMockedCalls();
        vm.etch(ED25519, address(new Ed25519Oracle()).code);
        vm.etch(MLDSA65, address(new MLDSA65Oracle()).code);
        vm.etch(P256_VERIFIER, address(new P256Oracle()).code);
    }

    function ed() internal pure returns (Ed25519Oracle) {
        return Ed25519Oracle(ED25519);
    }

    function pq() internal pure returns (MLDSA65Oracle) {
        return MLDSA65Oracle(MLDSA65);
    }

    function p256() internal pure returns (P256Oracle) {
        return P256Oracle(P256_VERIFIER);
    }
}
