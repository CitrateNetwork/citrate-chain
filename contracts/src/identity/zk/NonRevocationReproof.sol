// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {CitrateMembershipVerifierV2} from "./CitrateMembershipVerifierV2.sol";
import {IMembershipRootSource} from "./IMembershipRootSource.sol";

/// @title NonRevocationReproof: the 30-day non-revocation re-proof for MemberSBT v2
/// @notice TOK1B ID-S3 I3-8. MemberSBT v2 (I3-3) inherits this, calls `_bindAttestation` at mint
///         with the values its mint proof returned, and implements `_isTokenLive`.
///
///         Each token carries one attestation: the nullifier it was minted with, the attestor
///         whose tree proved it, and `asOf`, the time membership (hence non-revocation) was last
///         proven (CitrateMembershipVerifierV2 dates a replaced root at its replacement time).
///         The nullifier is a 48-byte STARK digest (B21, AIR_MEMBERSHIP_V2); the token keeps its
///         identity key `identityKey(nullifier) = keccak256(IDENTITY_TAG || nullifier48)`
///         (lead decision 2026-12-08: a 48-byte digest does not fit bytes32; the domain tag keeps
///         it apart from every other keccak use in the SBT stack).
///         - INV-W1: weight > 0 only while `isAttested` (now < asOf + d). On lapse the token is
///           Quarantined: consensus weight 0 and no fees, grants or beta releases until a
///           re-proof lands. Registry v2 and payout contracts read the views; none of them is
///           paid or weighted from this contract.
///         - INV-I7: a root that still holds a revoked commitment was replaced no later than the
///           revocation, so any attestation drawn from it has asOf <= revocation time and lapses
///           by revocation + d.
///         - INV-I5 (payout half): `isPayoutEligible` additionally requires asOf strictly after
///           the attestor's latest revocation, so every payout follows a proof against a root
///           posted after the latest revocation, without linking the token to a person.
///         - The re-proof must carry the SAME nullifier (same holder secret) and a message bound
///           to (this contract, chain, tokenId, nonce); anyone may relay it (node duty, I3-9).
///         - The nullifier does not depend on the attestor, so a re-proof is PINNED to the bound
///           attestor; otherwise a revoked member could escape to an attestor that never revokes
///           (review of chain#529). Moving to another attestor is `migrateAttestor`, allowed only
///           while the token's latest attestation is dated strictly after the bound attestor's
///           latest revocation, so a member revoked by its bound attestor can never move.
abstract contract NonRevocationReproof {
    enum AttestationStatus {
        None, // no attestation bound (not minted, or not live)
        Active, // attested: now < attestedUntil
        Quarantined // lapsed: weight 0, payouts blocked until a re-proof
    }

    struct Attestation {
        bytes32 identity; // identityKey(nullifier48); zero = no attestation bound
        address attestor;
        uint64 asOf;
        uint64 nonce;
    }

    /// @notice Upper and lower bounds on the revocation time limit d accepted at deploy.
    uint64 public constant MIN_REVOCATION_LIMIT = 1 days;
    uint64 public constant MAX_REVOCATION_LIMIT = 365 days;
    /// @notice Domain tag of the identity key (see the contract doc).
    bytes32 public constant IDENTITY_TAG = keccak256("citrate-sbt/v1/identity");
    uint256 public constant NULLIFIER_BYTES = 48;

    CitrateMembershipVerifierV2 public immutable membershipVerifier;
    IMembershipRootSource public immutable attestationRoots;
    /// @notice Credential scope every member attestation uses (SCOPE_KYC_INDIVIDUAL).
    uint8 public immutable credScope;
    /// @notice d in seconds: salt-economics.toml [identity] revocation_time_limit_days x 1 day
    ///         (genesis builder input; 30 days).
    uint64 public immutable revocationLimit;

    mapping(uint256 tokenId => Attestation) private _attestations;

    event Attested(uint256 indexed tokenId, address indexed attestor, uint64 asOf, uint64 attestedUntil, uint64 nonce);
    event AttestorMigrated(uint256 indexed tokenId, address indexed from, address indexed to);

    error RevocationLimitOutOfBounds(uint64 limit);
    error AlreadyBound(uint256 tokenId);
    error NotLive(uint256 tokenId);
    error NullifierMismatch(uint256 tokenId);
    error StaleReproof(uint256 tokenId, uint64 asOf, uint64 current);
    error Quarantined(uint256 tokenId);
    error ReproofRequired(uint256 tokenId);
    error SameAttestor(uint256 tokenId);
    error RevokedSinceAttestation(uint256 tokenId, address attestor);
    error BadNullifierLength(uint256 length);
    error ProofPathOff();

    constructor(CitrateMembershipVerifierV2 verifier_, uint8 credScope_, uint64 revocationLimit_) {
        if (revocationLimit_ < MIN_REVOCATION_LIMIT || revocationLimit_ > MAX_REVOCATION_LIMIT) {
            revert RevocationLimitOutOfBounds(revocationLimit_);
        }
        membershipVerifier = verifier_;
        attestationRoots = verifier_.rootSource();
        credScope = credScope_;
        revocationLimit = revocationLimit_;
    }

    /// @notice The identity key of a 48-byte nullifier: keccak256(IDENTITY_TAG || nullifier48).
    ///         Injective on 48-byte inputs up to keccak256 collisions (fixed-length preimage).
    function identityKey(bytes memory nullifier) public pure returns (bytes32) {
        if (nullifier.length != NULLIFIER_BYTES) revert BadNullifierLength(nullifier.length);
        // The input is the STARK nullifier (12 KoalaBear limbs, a keyed PRF output the circuit
        // proves), never an identifier, so its hash is not a hash of personal data (INV-I1).
        // nosemgrep: tok1b-i3-7-identity-no-hash-of-input -- nullifier, not an identifier
        return keccak256(abi.encodePacked(IDENTITY_TAG, nullifier));
    }

    // ── hooks for MemberSBT v2 ─────────────────────────────────────────

    /// @dev True while `tokenId` exists and is not revoked, burned or migrated away.
    function _isTokenLive(uint256 tokenId) internal view virtual returns (bool);

    /// @dev Called once by the mint path after the mint proof verified and the nullifier was
    ///      consumed; `asOf` is the value CitrateMembershipVerifierV2.verify returned.
    function _bindAttestation(uint256 tokenId, bytes32 identity, address attestor, uint64 asOf) internal {
        Attestation storage a = _attestations[tokenId];
        if (a.identity != bytes32(0)) revert AlreadyBound(tokenId);
        a.identity = identity;
        a.attestor = attestor;
        a.asOf = asOf;
        emit Attested(tokenId, attestor, asOf, asOf + revocationLimit, 0);
        _onAttested(tokenId, asOf);
    }

    /// @dev Called after every accepted attestation (mint bind and each re-proof). MemberSBT v2
    ///      records its attestation history here and rejoins a lapsed token (A2C-15). Default: none.
    function _onAttested(uint256 tokenId, uint64 asOf) internal virtual {}

    /// @dev Whether the STARK proof paths (reprove, migrateAttestor) are on. MemberSBT v2 turns
    ///      them off in its AttestorRegistry fallback mode (owner round 7 item 5). Default on.
    function _proofPathAllowed() internal view virtual returns (bool) {
        return true;
    }

    /// @dev The attestor-path refresh (fallback mode): the token's BOUND attestor re-attests it
    ///      now. Same pinning as a re-proof (never another attestor, never backwards); a revoked
    ///      member is simply never re-attested and lapses after d (INV-I7).
    function _reattest(uint256 tokenId, address attestor) internal {
        Attestation storage a = _attestations[tokenId];
        if (a.identity == bytes32(0) || !_isTokenLive(tokenId)) revert NotLive(tokenId);
        if (a.attestor != attestor) revert SameAttestor(tokenId);
        uint64 asOf = uint64(block.timestamp);
        uint64 nonce = a.nonce;
        a.asOf = asOf;
        a.nonce = nonce + 1;
        emit Attested(tokenId, attestor, asOf, asOf + revocationLimit, nonce + 1);
        _onAttested(tokenId, asOf);
    }

    // ── re-proof ───────────────────────────────────────────────────────

    /// @notice Refreshes `tokenId`'s attestation with a membership proof against its BOUND
    ///         attestor's tree. Permissionless: the proof's message binds the token and its nonce.
    function reprove(uint256 tokenId, CitrateMembershipVerifierV2.MembershipProofV2 calldata p) external {
        if (!_proofPathAllowed()) revert ProofPathOff();
        Attestation storage a = _requireLive(tokenId, p);
        _refresh(tokenId, a, a.attestor, p);
    }

    /// @notice Moves `tokenId` to `newAttestor` with a membership proof against its tree (e.g. the
    ///         bound attestor is being removed, or the member changed provider). Refused unless
    ///         the token's latest attestation is dated strictly after the bound attestor's latest
    ///         revocation (re-prove with the bound attestor first if it revoked anyone since).
    function migrateAttestor(
        uint256 tokenId,
        address newAttestor,
        CitrateMembershipVerifierV2.MembershipProofV2 calldata p
    ) external {
        if (!_proofPathAllowed()) revert ProofPathOff();
        Attestation storage a = _requireLive(tokenId, p);
        address old = a.attestor;
        if (newAttestor == old) revert SameAttestor(tokenId);
        if (a.asOf <= attestationRoots.lastRevocationAt(old, credScope)) revert RevokedSinceAttestation(tokenId, old);
        _refresh(tokenId, a, newAttestor, p);
        emit AttestorMigrated(tokenId, old, newAttestor);
    }

    function _requireLive(uint256 tokenId, CitrateMembershipVerifierV2.MembershipProofV2 calldata p)
        private
        view
        returns (Attestation storage a)
    {
        a = _attestations[tokenId];
        if (a.identity == bytes32(0) || !_isTokenLive(tokenId)) revert NotLive(tokenId);
        if (identityKey(p.nullifier) != a.identity) revert NullifierMismatch(tokenId);
    }

    function _refresh(
        uint256 tokenId,
        Attestation storage a,
        address attestor,
        CitrateMembershipVerifierV2.MembershipProofV2 calldata p
    ) private {
        uint64 nonce = a.nonce;
        uint64 asOf = membershipVerifier.verify(
            attestor, credScope, p, membershipVerifier.reproofMessage(address(this), tokenId, nonce)
        );
        // Never move an attestation backwards (a late relay of an old-root proof).
        if (asOf < a.asOf) revert StaleReproof(tokenId, asOf, a.asOf);
        a.attestor = attestor;
        a.asOf = asOf;
        a.nonce = nonce + 1;
        emit Attested(tokenId, attestor, asOf, asOf + revocationLimit, nonce + 1);
        _onAttested(tokenId, asOf);
    }

    // ── views (X5 / X7 / payout consumers) ─────────────────────────────

    /// @notice asOf + d, or 0 if no attestation is bound.
    function attestedUntil(uint256 tokenId) public view returns (uint64) {
        Attestation storage a = _attestations[tokenId];
        return a.identity == bytes32(0) ? 0 : a.asOf + revocationLimit;
    }

    function attestationStatus(uint256 tokenId) public view returns (AttestationStatus) {
        if (_attestations[tokenId].identity == bytes32(0) || !_isTokenLive(tokenId)) return AttestationStatus.None;
        return block.timestamp < attestedUntil(tokenId) ? AttestationStatus.Active : AttestationStatus.Quarantined;
    }

    /// @notice INV-W1: the only condition under which registry v2 may give the token weight.
    function isAttested(uint256 tokenId) public view returns (bool) {
        return attestationStatus(tokenId) == AttestationStatus.Active;
    }

    /// @notice INV-I5: attested AND proven against a root posted after the attestor's latest
    ///         revocation. Fee, grant and beta payouts check this at claim time.
    function isPayoutEligible(uint256 tokenId) public view returns (bool) {
        if (!isAttested(tokenId)) return false;
        Attestation storage a = _attestations[tokenId];
        return a.asOf > attestationRoots.lastRevocationAt(a.attestor, credScope);
    }

    /// @notice Reverting form of `isPayoutEligible` for payout contracts.
    function requirePayoutEligible(uint256 tokenId) external view {
        if (!isAttested(tokenId)) revert Quarantined(tokenId);
        if (!isPayoutEligible(tokenId)) revert ReproofRequired(tokenId);
    }

    function reproofNonce(uint256 tokenId) external view returns (uint64) {
        return _attestations[tokenId].nonce;
    }

    function attestorOf(uint256 tokenId) external view returns (address) {
        return _attestations[tokenId].attestor;
    }

    function attestedAt(uint256 tokenId) external view returns (uint64) {
        return _attestations[tokenId].asOf;
    }
}
