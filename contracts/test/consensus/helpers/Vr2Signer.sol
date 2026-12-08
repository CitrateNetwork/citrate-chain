// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ValidatorRegistryV2} from "../../../src/consensus/ValidatorRegistryV2.sol";
import {SaltEconomics as E} from "../../../src/lib/SaltEconomics.sol";
import {SigOracles} from "./SigOracles.sol";

/// @title Vr2Signer: one key holder for the ValidatorRegistryV2 suites (test fixture only)
/// @notice Owns its Ed25519, P-256 and ML-DSA-65 keys in the signature oracles (SigOracles), so it
///         can sign only with keys it generated. Honest validators, the equivocator and the
///         attacker are separate Vr2Signer instances: none can sign for another.
contract Vr2Signer {
    bytes internal constant POP_CTX = "citrate-validator-pq-pop/v1";
    bytes internal constant VOTE_CTX = "citrate-consensus/v1/vote";

    struct Keys {
        bytes32 ed;
        uint256 vx;
        uint256 vy;
        bytes pk;
        bytes bls;
        bytes blsPop;
    }

    struct BindSigs {
        bytes edSig;
        uint256[4] vrf;
        bytes pop;
    }

    uint256 internal _seq;

    function newKeys() public returns (Keys memory k) {
        k.ed = SigOracles.ed().edKeygen();
        (k.vx, k.vy) = SigOracles.p256().vrfKeygen();
        k.pk = SigOracles.pq().pqKeygen();
        k.bls = abi.encodePacked(keccak256(abi.encode("bls", address(this), ++_seq)), bytes16(0));
        k.blsPop = new bytes(96);
    }

    function nodeKey() external returns (bytes32) {
        return SigOracles.ed().edKeygen();
    }

    function signNode(ValidatorRegistryV2 reg, bytes32 nk, uint256 tokenId, bytes32 instId, uint8 cls)
        external
        view
        returns (bytes memory)
    {
        return SigOracles.ed().edSign(nk, abi.encodePacked(reg.registerNodeDigest(tokenId, instId, nk, cls)));
    }

    /// Signs `digest` with all three keys: Ed25519, P-256 and ML-DSA-65 (PoP context).
    function signDigest(Keys memory k, bytes32 digest) public view returns (BindSigs memory s) {
        s.edSig = SigOracles.ed().edSign(k.ed, abi.encodePacked(digest));
        (uint256 r, uint256 ss) = SigOracles.p256().vrfSign(k.vx, k.vy, digest);
        s.vrf = [k.vx, k.vy, r, ss];
        s.pop = SigOracles.pq().pqSign(k.pk, POP_CTX, abi.encodePacked(digest));
    }

    function tokenDigest(ValidatorRegistryV2 reg, uint256 tokenId, bytes32 nodeId, Keys memory k)
        public
        view
        returns (bytes32)
    {
        return reg.bindKeysDigest(
            tokenId,
            nodeId,
            k.ed,
            keccak256(abi.encode(k.vx, k.vy)),
            keccak256(k.bls),
            keccak256(k.pk),
            reg.bindNonce(tokenId)
        );
    }

    function instDigest(ValidatorRegistryV2 reg, bytes32 group, bytes32 nodeId, Keys memory k)
        public
        view
        returns (bytes32)
    {
        return reg.bindInstitutionKeysDigest(
            group,
            nodeId,
            k.ed,
            keccak256(abi.encode(k.vx, k.vy)),
            keccak256(k.bls),
            keccak256(k.pk),
            reg.institutionBindNonce(group)
        );
    }

    function signVote(Keys memory k, bytes memory vote) public view returns (bytes memory edSig, bytes memory pqSig) {
        edSig = SigOracles.ed().edSign(k.ed, vote);
        pqSig = SigOracles.pq().pqSign(k.pk, VOTE_CTX, vote);
    }

    function signPq(bytes memory pk, bytes memory ctx, bytes memory message) external view returns (bytes memory) {
        return SigOracles.pq().pqSign(pk, ctx, message);
    }

    function signEd(bytes32 ed, bytes memory message) external view returns (bytes memory) {
        return SigOracles.ed().edSign(ed, message);
    }

    function signVrf(uint256 x, uint256 y, bytes32 digest) external view returns (uint256 r, uint256 s) {
        return SigOracles.p256().vrfSign(x, y, digest);
    }
}

/// Vote framing shared by the suites: the v2 173-byte canonical vote message.
library Vr2Votes {
    function le64(uint64 x) internal pure returns (bytes8 out) {
        bytes memory b = new bytes(8);
        for (uint256 i; i < 8; ++i) b[i] = bytes1(uint8(x >> (8 * i)));
        out = bytes8(b);
    }

    function vote(uint64 chainId, bytes32 genesis, uint64 epoch, uint64 height, bytes32 blockHash)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(
            bytes21("CITRATE-CHECKPOINT-V2"),
            le64(chainId),
            genesis,
            le64(epoch),
            le64(height),
            blockHash,
            bytes32(uint256(1)),
            bytes32(uint256(2))
        );
    }

    function epochAt(uint256 t) internal pure returns (uint64) {
        return uint64(t / E.COMMITTEE_EPOCH_SECONDS);
    }
}
