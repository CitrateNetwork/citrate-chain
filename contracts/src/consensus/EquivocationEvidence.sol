// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

/// @title EquivocationEvidence
/// @notice TOK1B CONS-S2 C2-4: verification of checkpoint-vote equivocation evidence.
/// @dev    Spec: specs/tla/tok1b/EquivocationSlashing.tla (SubmitEvidence, `Valid`), which
///         refines CommitteeFinality's SubmitEvidence (T2-4). Evidence is two ed25519 checkpoint
///         votes by ONE consensus key at ONE height for two DIFFERENT blocks, both in the v2
///         canonical vote message the node signs (core/consensus checkpoint::canonical_vote_message):
///
///           "CITRATE-CHECKPOINT-V2" (21) || chainId u64 LE || genesis (32) || epoch u64 LE
///           || height u64 LE || blockHash (32) || stateRoot (32) || acceptedRoot (32)   = 173 bytes
///
///         Two votes for the SAME block with different roots are not evidence: an honest node's
///         durable signed-vote record is keyed by (height, hash), so a restart across an upgrade
///         may re-sign one hash with a new accepted root. Signatures are checked by the 0x0120
///         ed25519 precompile (the same one ValidatorRegistry v1 uses). The caller resolves the key
///         to its token (bound-ever map, INV-C5), refuses a token already slashed and slashes it
///         (INV-C3, INV-G3, INV-G5 in NodeGrantPool). This library holds no state.
library EquivocationEvidence {
    bytes21 internal constant DOMAIN = "CITRATE-CHECKPOINT-V2";
    uint256 internal constant VOTE_LEN = 173;
    address internal constant ED25519_VERIFY = address(0x0120);
    /// @notice The ML-DSA-65 verify precompile (chain#616, ADR_PQ_ACCOUNTS 3.1): input
    ///         pk (1952) || sig (3309) || ctx_len (1) || ctx || msg, output one word, 1 valid.
    address internal constant MLDSA65_VERIFY = address(0x0123);
    uint256 internal constant MLDSA_PUBKEY_LEN = 1952;
    uint256 internal constant MLDSA_SIG_LEN = 3309;
    /// @notice FIPS 204 context of the ML-DSA-65 vote signature (ADR_CONSENSUS_PQ 4.3): it signs the
    ///         same unchanged 173-byte vote message as Ed25519.
    bytes internal constant VOTE_PQ_CONTEXT = "citrate-consensus/v1/vote";

    struct Vote {
        uint64 chainId;
        bytes32 genesis;
        uint64 epoch;
        uint64 height;
        bytes32 blockHash;
        bytes32 stateRoot;
        bytes32 acceptedRoot;
    }

    error BadVoteLength(uint256 length);
    error BadDomain();
    error WrongChain(uint64 chainId);
    error WrongGenesis(bytes32 genesis);
    error HeightMismatch(uint64 heightA, uint64 heightB);
    error SameBlock(bytes32 blockHash);
    error BadSignature();

    /// @notice Decode one 173-byte v2 vote message.
    function parse(bytes calldata v) internal pure returns (Vote memory out) {
        if (v.length != VOTE_LEN) revert BadVoteLength(v.length);
        if (bytes21(v[0:21]) != DOMAIN) revert BadDomain();
        out.chainId = _le64(v[21:29]);
        out.genesis = bytes32(v[29:61]);
        out.epoch = _le64(v[61:69]);
        out.height = _le64(v[69:77]);
        out.blockHash = bytes32(v[77:109]);
        out.stateRoot = bytes32(v[109:141]);
        out.acceptedRoot = bytes32(v[141:173]);
    }

    /// @notice Verify equivocation evidence by `edKey` on the chain (`chainId`, `genesis`).
    /// @return height the height at which `edKey` signed two blocks
    /// @return evidenceId keccak256(edKey, height, lower hash, higher hash): one id per conflict,
    ///         independent of the order the two votes are submitted in
    function verify(
        bytes32 edKey,
        bytes calldata voteA,
        bytes calldata sigA,
        bytes calldata voteB,
        bytes calldata sigB,
        uint256 chainId,
        bytes32 genesis
    ) internal view returns (uint64 height, bytes32 evidenceId) {
        Vote memory a = parse(voteA);
        Vote memory b = parse(voteB);
        if (a.chainId != chainId) revert WrongChain(a.chainId);
        if (b.chainId != chainId) revert WrongChain(b.chainId);
        if (a.genesis != genesis) revert WrongGenesis(a.genesis);
        if (b.genesis != genesis) revert WrongGenesis(b.genesis);
        if (a.height != b.height) revert HeightMismatch(a.height, b.height);
        if (a.blockHash == b.blockHash) revert SameBlock(a.blockHash);
        if (!_ed25519Verify(edKey, sigA, voteA)) revert BadSignature();
        if (!_ed25519Verify(edKey, sigB, voteB)) revert BadSignature();
        (bytes32 lo, bytes32 hi) = a.blockHash < b.blockHash ? (a.blockHash, b.blockHash) : (b.blockHash, a.blockHash);
        return (a.height, keccak256(abi.encode(edKey, a.height, lo, hi)));
    }

    /// @notice TOK1B dual evidence (owner round 3 R3-2, ADR_CONSENSUS_PQ 4.2): `verify` (Ed25519 over
    ///         both votes) AND an ML-DSA-65 signature by `mldsaPk` over each unchanged 173-byte vote
    ///         (ctx VOTE_PQ_CONTEXT). A forger of one scheme alone can never frame a validator.
    ///         Same height and evidence id as `verify`, so a replay with other PQ signatures is the
    ///         same evidence.
    function verifyDual(
        bytes32 edKey,
        bytes memory mldsaPk,
        bytes calldata voteA,
        bytes calldata sigA,
        bytes calldata pqSigA,
        bytes calldata voteB,
        bytes calldata sigB,
        bytes calldata pqSigB,
        uint256 chainId,
        bytes32 genesis
    ) internal view returns (uint64 height, bytes32 evidenceId) {
        (height, evidenceId) = verify(edKey, voteA, sigA, voteB, sigB, chainId, genesis);
        if (!mldsaVerify(mldsaPk, pqSigA, VOTE_PQ_CONTEXT, voteA)) revert BadSignature();
        if (!mldsaVerify(mldsaPk, pqSigB, VOTE_PQ_CONTEXT, voteB)) revert BadSignature();
    }

    /// @notice ML-DSA.Verify(pk, msg, sig, ctx) through 0x0123. Fail closed: a wrong-length key or
    ///         signature, a context over 255 bytes, a failed frame and any output other than exactly
    ///         the word 1 (an empty account where the precompile is absent) are all false.
    function mldsaVerify(bytes memory pk, bytes calldata sig, bytes memory ctx, bytes memory message)
        internal
        view
        returns (bool)
    {
        if (pk.length != MLDSA_PUBKEY_LEN || sig.length != MLDSA_SIG_LEN || ctx.length > 255) return false;
        (bool ok, bytes memory out) =
            MLDSA65_VERIFY.staticcall(abi.encodePacked(pk, sig, uint8(ctx.length), ctx, message));
        return ok && out.length == 32 && abi.decode(out, (uint256)) == 1;
    }

    function _le64(bytes calldata b) private pure returns (uint64 x) {
        for (uint256 i = 0; i < 8; ++i) {
            x |= uint64(uint8(b[i])) << uint64(8 * i);
        }
    }

    function _ed25519Verify(bytes32 key, bytes calldata sig, bytes calldata message) private view returns (bool) {
        if (sig.length != 64) return false;
        (bool ok, bytes memory out) = ED25519_VERIFY.staticcall(abi.encodePacked(key, sig, message));
        return ok && out.length == 32 && abi.decode(out, (uint256)) == 1;
    }
}
