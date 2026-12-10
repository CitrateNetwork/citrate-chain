// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {IMembershipRootSource} from "./IMembershipRootSource.sol";

/// @title CitrateMembershipVerifierV2: STARK membership proofs for MemberSBT v2 (0x0131)
/// @notice B21 item 5 / ADR G2: replaces the Semaphore v4 (BN254 Groth16) verifier, which the
///         TOK1B block 0 does not carry (owner policy: no BN254, Groth16 or KZG; hash-based
///         STARKs replace them). Verification is the node's 0x0131 STARK_VERIFY precompile with
///         AIR id 2 (AIR_MEMBERSHIP_V2: Poseidon2-24 sponge over KoalaBear, 12-limb digests;
///         docs/precompiles/STARK_VERIFY.md, chain#624). No elliptic curve or pairing anywhere.
///
///         Statement (citrate-stark member API, chain#619): the prover knows `secret` whose
///         commitment is a leaf of the tree with root `root`, and `nullifier` is derived from
///         `secret` and the scope; the message is bound into the proof.
///
///         Input this contract builds for 0x0131 (member::precompile_input, byte for byte):
///         `uint32(2) || root (12 x u32 BE) || nullifier (12 x u32 BE) || scope (11 x u32 BE)
///         || message (8 x u32 BE) || proof`, where scope = member::scope_from_bytes32(sbtScope)
///         (all 256 bits in 30-bit limbs, most significant first, zero-padded) and message =
///         member::message_from_bytes32(message) (its top 240 bits in 8 limbs).
///
///         Citrate bindings, checked here (unchanged from V1):
///         - scope is fixed per deployment to `sbtScope` = keccak256(abi.encode("citrate-sbt/v1",
///           chainid)), so one secret yields exactly one nullifier on this chain (INV-I2, INV-I3;
///           the caller consumes the nullifier, never this contract);
///         - the root (its raw 48 bytes; the registry keys digests by their own bytes, chain#622)
///           must be known to the attestor registry for (attestor, credScope), and the attestor
///           must hold credScope (INV-I4); a replaced root is accepted for `rootGrace` seconds;
///         - the message is built by the consumer from its own address, the chain id and the
///           action, so a proof cannot be redirected to another wallet or token.
///
///         The message is bound by its top 240 bits (8 limbs; member API): consumers derive it
///         as a keccak256 output, so the binding is 240-bit.
///         Root and nullifier must be exactly 48 bytes; a non-canonical limb makes 0x0131 return
///         false. A chain without 0x0131 returns no data, which is refused (fail closed).
///         Stateless and not upgradeable.
contract CitrateMembershipVerifierV2 {
    /// @notice A membership proof: the 48-byte root and nullifier digests and the postcard
    ///         proof bytes only (this contract prepends the AIR id and the public values).
    struct MembershipProofV2 {
        bytes root;
        bytes nullifier;
        bytes proof;
    }

    /// @notice The 0x0131 STARK_VERIFY precompile (TOK1B genesis, from block 0).
    address public constant STARK_VERIFY = address(0x0131);
    /// @notice AIR_MEMBERSHIP_V2 (the only membership AIR 0x0131 registers).
    uint32 public constant AIR_MEMBERSHIP_V2 = 2;
    uint256 public constant DIGEST_BYTES = 48;
    uint256 public constant SCOPE_LIMBS = 11;
    uint256 public constant MESSAGE_LIMBS = 8;
    /// @notice Upper bound on the grace window for replaced roots.
    uint64 public constant MAX_ROOT_GRACE = 1 days;

    bytes32 public constant MINT_TAG = keccak256("citrate-sbt/v1/mint");
    bytes32 public constant REPROOF_TAG = keccak256("citrate-sbt/v1/reproof");

    IMembershipRootSource public immutable rootSource;
    /// @notice The one scope every Citrate SBT proof uses on this chain.
    uint256 public immutable sbtScope;
    /// @notice Seconds a replaced root stays acceptable.
    uint64 public immutable rootGrace;

    error ZeroAddress();
    error RootGraceTooLong(uint64 rootGrace);
    error BadDigestLength(uint256 length);
    error AttestorNotInScope(address attestor, uint8 credScope);
    error UnknownRoot();
    error RootExpired(uint64 supersededAt);
    error InvalidProof();

    constructor(IMembershipRootSource rootSource_, uint64 rootGrace_) {
        if (address(rootSource_) == address(0)) revert ZeroAddress();
        if (rootGrace_ > MAX_ROOT_GRACE) revert RootGraceTooLong(rootGrace_);
        rootSource = rootSource_;
        rootGrace = rootGrace_;
        sbtScope = uint256(keccak256(abi.encode("citrate-sbt/v1", block.chainid)));
    }

    /// @notice Verifies `p` for `attestor`'s tree in `credScope` with the consumer-derived
    ///         `message`. Reverts on any failure; never consumes the nullifier.
    /// @return asOf The time at which membership (hence non-revocation) is proven: now if the
    ///         root is current, else the time the root was replaced.
    function verify(address attestor, uint8 credScope, MembershipProofV2 calldata p, uint256 message)
        external
        view
        returns (uint64 asOf)
    {
        if (p.root.length != DIGEST_BYTES) revert BadDigestLength(p.root.length);
        if (p.nullifier.length != DIGEST_BYTES) revert BadDigestLength(p.nullifier.length);
        if (!rootSource.hasScope(attestor, credScope)) revert AttestorNotInScope(attestor, credScope);

        (bool known, uint64 supersededAt) = rootSource.rootStatus(attestor, credScope, p.root);
        if (!known) revert UnknownRoot();
        if (supersededAt == 0) {
            asOf = uint64(block.timestamp);
        } else {
            // supersededAt is never in the future; the window end is exclusive.
            if (block.timestamp - supersededAt >= rootGrace) revert RootExpired(supersededAt);
            asOf = supersededAt;
        }

        (bool ok, bytes memory out) = STARK_VERIFY.staticcall(_input(p.root, p.nullifier, p.proof, message));
        if (!ok || out.length != 32 || abi.decode(out, (uint256)) != 1) revert InvalidProof();
    }

    /// @notice The exact 0x0131 input `verify` submits for `p` and `message` (tooling, tests).
    function precompileInput(MembershipProofV2 calldata p, uint256 message) external view returns (bytes memory) {
        if (p.root.length != DIGEST_BYTES) revert BadDigestLength(p.root.length);
        if (p.nullifier.length != DIGEST_BYTES) revert BadDigestLength(p.nullifier.length);
        return _input(p.root, p.nullifier, p.proof, message);
    }

    /// @notice member::scope_from_bytes32: 11 limbs of 30 bits, most significant first.
    function scopeLimbs(uint256 x) public pure returns (uint32[] memory) {
        return _limbs30(x, SCOPE_LIMBS);
    }

    /// @notice member::message_from_bytes32: the top 240 bits as 8 limbs of 30 bits.
    function messageLimbs(uint256 x) public pure returns (uint32[] memory) {
        return _limbs30(x, MESSAGE_LIMBS);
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

    function _input(bytes calldata root, bytes calldata nullifier, bytes calldata proof, uint256 message)
        private
        view
        returns (bytes memory)
    {
        bytes memory pv = new bytes(4 * (SCOPE_LIMBS + MESSAGE_LIMBS));
        _put(pv, 0, sbtScope, SCOPE_LIMBS);
        _put(pv, 4 * SCOPE_LIMBS, message, MESSAGE_LIMBS);
        return bytes.concat(bytes4(AIR_MEMBERSHIP_V2), root, nullifier, pv, proof);
    }

    /// @dev Writes the first `n` 30-bit limbs of `x` (big-endian u32 each) at `pv[at..]`.
    function _put(bytes memory pv, uint256 at, uint256 x, uint256 n) private pure {
        for (uint256 i = 0; i < n; i++) {
            uint32 w = _limb(x, i);
            uint256 o = at + 4 * i;
            pv[o] = bytes1(uint8(w >> 24));
            pv[o + 1] = bytes1(uint8(w >> 16));
            pv[o + 2] = bytes1(uint8(w >> 8));
            pv[o + 3] = bytes1(uint8(w));
        }
    }

    /// @dev Bits [30i, 30i + 30) of the 256-bit value, most significant first; bits past 256
    ///      read as zero (a shift by 256 or more is zero in the EVM).
    function _limb(uint256 x, uint256 i) private pure returns (uint32) {
        return uint32((x << (30 * i)) >> 226);
    }

    function _limbs30(uint256 x, uint256 n) private pure returns (uint32[] memory out) {
        out = new uint32[](n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = _limb(x, i);
        }
    }
}
