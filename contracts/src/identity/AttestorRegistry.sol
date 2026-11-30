// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Governable} from "../lib/Governable.sol";
import {IAttestorRegistry} from "./IAttestorRegistry.sol";

/// @title AttestorRegistry: governed attestors, their commitment and revocation roots, nullifiers
/// @notice TOK1B ID-S2 I2-2. Spec: specs/tla/tok1b/AttestorRegistry.tla (SPEC-S2 T2-3); planset
///         02 section 2.2; BDD 04 F2. Invariants enforced here:
///         - INV-I1: storage holds only hiding commitments, roots, nullifiers, counters and
///           attestor parameters. No identity attribute, document, biometric or hash of one is
///           ever written (tripwire I3-7). A commitment is C = H(secret, attrs, attestor,
///           expiry) with >= 128 bits of holder randomness; the registry never sees its opening.
///         - INV-I2 / INV-I3: a nullifier, once consumed in a scope, is never accepted again.
///         - INV-I4: an attestor commits only while governed in and only within its scope
///           bitmap; removing it (or withdrawing a scope) stops new commitments and new mints.
///         - INV-I5 (mint half): mints per attestor per epoch <= its cap. The payout half
///           (non-revocation at claim time) is the consumer's check against `revocationRoot`.
///
///         Trust model. Each attestor maintains, off chain, an incremental Merkle tree of its
///         commitments per scope and posts the new root with each batch. The registry cannot
///         recompute a Poseidon root, so it keeps an append-only keccak log of every commitment
///         in posting order (`commitmentLog`); anyone can rebuild the tree from the
///         `CommitmentsAdded` events and check each posted root. A wrong root only harms the
///         attestor's own members, and nullifier uniqueness is enforced here regardless of roots.
///         The revocation tree works the same way; only the CURRENT revocation root is accepted
///         for a mint, so a credential revoked before the mint lands cannot mint.
///
///         Governance (SbtGovernor's executor, via `Governable`) adds and removes attestors,
///         sets scopes, mint caps and governance caps, and names the one minter per scope
///         (MemberSBT v2 for SCOPE_KYC_INDIVIDUAL).
contract AttestorRegistry is Governable, IAttestorRegistry {
    // ── scopes (single bits of the scope bitmap) ───────────────────────

    uint8 public constant SCOPE_KYC_INDIVIDUAL = 1;
    uint8 public constant SCOPE_KYB_ORG = 2;
    uint8 public constant SCOPE_DEVICE = 4;
    uint8 internal constant ALL_SCOPES = 7;

    /// @notice BN254 scalar field order; every commitment, root and nullifier is a field element.
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    uint16 internal constant BPS = 10_000;

    // ── storage (INV-I1: no identity data) ─────────────────────────────

    struct Attestor {
        bool active;
        uint8 scopes;
        uint32 mintCap; // mints per epoch
        uint16 govCapBps; // INV-I8 cap for attestor-governance votes
        bool known; // ever added (keeps parameters readable after removal)
    }

    struct Tree {
        uint256 root; // latest posted commitment root
        uint256 count; // commitments posted
        bytes32 log; // keccak chain over every commitment, in order
        uint256 revRoot; // current revocation root (0 = the empty tree root)
        uint64 revUpdatedAt;
    }

    struct Commitment {
        address attestor;
        uint8 scope;
        bool revoked;
    }

    /// @notice Length of a mint-cap epoch in seconds (set at deploy by the genesis builder).
    uint64 public immutable mintEpochSeconds;
    /// @notice Root of the empty revocation tree of the membership circuit (I3-1).
    uint256 public immutable emptyRevocationRoot;

    mapping(address => Attestor) private _attestors;
    mapping(address => mapping(uint8 => Tree)) private _trees;
    mapping(address => mapping(uint8 => mapping(uint256 => bool))) private _knownRoot;
    mapping(uint256 => Commitment) private _commitments;
    mapping(uint8 => mapping(uint256 => bool)) private _nullifierUsed;
    mapping(address => mapping(uint256 => uint32)) private _mintsInEpoch;

    /// @notice The contract allowed to consume mints in each scope.
    mapping(uint8 => address) public minterOf;

    // ── errors ─────────────────────────────────────────────────────────

    error ZeroAddress();
    error InvalidScope();
    error InvalidMintCap();
    error InvalidGovCap();
    error InvalidEpoch();
    error InvalidFieldElement();
    error EmptyBatch();
    error AttestorActive(address attestor);
    error UnknownAttestor(address attestor);
    error NotActiveAttestor(address attestor);
    error OutOfScope(address attestor, uint8 scope);
    error AlreadyCommitted(uint256 commitment);
    error NotCommitter(uint256 commitment);
    error ScopeMismatch(uint256 commitment);
    error AlreadyRevoked(uint256 commitment);
    error NotMinter(address caller);
    error UnknownRoot(uint256 root);
    error StaleRevocationRoot(uint256 root);
    error NullifierUsed(uint256 nullifier);
    error MintCapReached(address attestor);

    // ── events (public log; no identity data) ──────────────────────────

    event AttestorAdded(address indexed attestor, uint8 scopes, uint32 mintCap, uint16 govCapBps);
    event AttestorRemoved(address indexed attestor);
    event ScopesSet(address indexed attestor, uint8 scopes);
    event MintCapSet(address indexed attestor, uint32 mintCap);
    event GovCapSet(address indexed attestor, uint16 govCapBps);
    event MinterSet(uint8 indexed scope, address indexed minter);
    event CommitmentsAdded(
        address indexed attestor,
        uint8 indexed scope,
        uint256 firstIndex,
        uint256[] commitments,
        uint256 newRoot,
        bytes32 log
    );
    event CommitmentsRevoked(address indexed attestor, uint8 indexed scope, uint256[] commitments, uint256 newRevocationRoot);
    event MintConsumed(address indexed attestor, uint8 indexed scope, uint256 indexed nullifier, uint256 epoch);

    // ── construction ───────────────────────────────────────────────────

    /// @param governance_          SbtGovernor's executor (timelocked, bounded)
    /// @param mintEpochSeconds_    epoch length for mint caps
    /// @param emptyRevocationRoot_ the membership circuit's empty revocation tree root
    constructor(address governance_, uint64 mintEpochSeconds_, uint256 emptyRevocationRoot_)
        Governable(governance_)
    {
        if (mintEpochSeconds_ == 0) revert InvalidEpoch();
        _requireField(emptyRevocationRoot_);
        mintEpochSeconds = mintEpochSeconds_;
        emptyRevocationRoot = emptyRevocationRoot_;
    }

    // ── governance ─────────────────────────────────────────────────────

    /// @notice Governs in a new attestor, or re-adds a removed one with fresh parameters.
    function addAttestor(address attestor, uint8 scopes, uint32 cap, uint16 govCap) external onlyGovernance {
        if (attestor == address(0)) revert ZeroAddress();
        _requireScopes(scopes);
        if (cap == 0) revert InvalidMintCap();
        if (govCap > BPS) revert InvalidGovCap();
        Attestor storage a = _attestors[attestor];
        if (a.active) revert AttestorActive(attestor);
        a.active = true;
        a.known = true;
        a.scopes = scopes;
        a.mintCap = cap;
        a.govCapBps = govCap;
        emit AttestorAdded(attestor, scopes, cap, govCap);
    }

    /// @notice Removes an attestor: no new commitments and no new mints from its trees. It may
    ///         still revoke its own commitments, which only ever increases safety.
    function removeAttestor(address attestor) external onlyGovernance {
        Attestor storage a = _attestors[attestor];
        if (!a.active) revert NotActiveAttestor(attestor);
        a.active = false;
        emit AttestorRemoved(attestor);
    }

    function setScopes(address attestor, uint8 scopes) external onlyGovernance {
        _requireScopes(scopes);
        _requireKnown(attestor).scopes = scopes;
        emit ScopesSet(attestor, scopes);
    }

    function setMintCap(address attestor, uint32 cap) external onlyGovernance {
        if (cap == 0) revert InvalidMintCap();
        _requireKnown(attestor).mintCap = cap;
        emit MintCapSet(attestor, cap);
    }

    function setGovCapBps(address attestor, uint16 govCap) external onlyGovernance {
        if (govCap > BPS) revert InvalidGovCap();
        _requireKnown(attestor).govCapBps = govCap;
        emit GovCapSet(attestor, govCap);
    }

    /// @notice Names the contract that may consume mints in `scope`. Nullifiers live here, so a
    ///         new minter can never re-use one consumed through the old minter.
    function setMinter(uint8 scope, address minter) external onlyGovernance {
        _requireSingleScope(scope);
        if (minter == address(0)) revert ZeroAddress();
        minterOf[scope] = minter;
        emit MinterSet(scope, minter);
    }

    // ── attestor actions ───────────────────────────────────────────────

    /// @notice Appends a batch of hiding commitments to the caller's tree for `scope` and posts
    ///         the tree's new root. INV-I4: caller must be active and hold `scope`.
    function commit(uint8 scope, uint256[] calldata commitments, uint256 newRoot) external {
        _requireActiveInScope(msg.sender, scope);
        uint256 n = commitments.length;
        if (n == 0) revert EmptyBatch();
        _requireField(newRoot);

        Tree storage t = _trees[msg.sender][scope];
        bytes32 h = t.log;
        for (uint256 i; i < n; ++i) {
            uint256 c = commitments[i];
            _requireField(c);
            if (_commitments[c].attestor != address(0)) revert AlreadyCommitted(c);
            _commitments[c] = Commitment({attestor: msg.sender, scope: scope, revoked: false});
            h = keccak256(abi.encode(h, c));
        }
        uint256 first = t.count;
        t.count = first + n;
        t.log = h;
        t.root = newRoot;
        _knownRoot[msg.sender][scope][newRoot] = true;
        emit CommitmentsAdded(msg.sender, scope, first, commitments, newRoot, h);
    }

    /// @notice Revokes the caller's own commitments in `scope` and posts the new revocation root.
    ///         Allowed after removal: revocation never admits anything.
    function revoke(uint8 scope, uint256[] calldata commitments, uint256 newRevocationRoot) external {
        _requireSingleScope(scope);
        uint256 n = commitments.length;
        if (n == 0) revert EmptyBatch();
        _requireField(newRevocationRoot);
        for (uint256 i; i < n; ++i) {
            uint256 c = commitments[i];
            Commitment storage cm = _commitments[c];
            if (cm.attestor != msg.sender) revert NotCommitter(c);
            if (cm.scope != scope) revert ScopeMismatch(c);
            if (cm.revoked) revert AlreadyRevoked(c);
            cm.revoked = true;
        }
        Tree storage t = _trees[msg.sender][scope];
        t.revRoot = newRevocationRoot;
        t.revUpdatedAt = uint64(block.timestamp);
        emit CommitmentsRevoked(msg.sender, scope, commitments, newRevocationRoot);
    }

    // ── minter ─────────────────────────────────────────────────────────

    /// @inheritdoc IAttestorRegistry
    function consumeMint(
        uint8 scope,
        address attestor,
        uint256 commitmentRoot_,
        uint256 revocationRoot_,
        uint256 nullifier
    ) external {
        if (msg.sender != minterOf[scope] || msg.sender == address(0)) revert NotMinter(msg.sender);
        _requireActiveInScope(attestor, scope);
        if (!_knownRoot[attestor][scope][commitmentRoot_]) revert UnknownRoot(commitmentRoot_);
        if (revocationRoot_ != _currentRevRoot(attestor, scope)) revert StaleRevocationRoot(revocationRoot_);
        _requireField(nullifier);
        if (_nullifierUsed[scope][nullifier]) revert NullifierUsed(nullifier);

        uint256 epoch = block.timestamp / mintEpochSeconds;
        uint32 minted = _mintsInEpoch[attestor][epoch];
        if (minted >= _attestors[attestor].mintCap) revert MintCapReached(attestor);

        _nullifierUsed[scope][nullifier] = true;
        _mintsInEpoch[attestor][epoch] = minted + 1;
        emit MintConsumed(attestor, scope, nullifier, epoch);
    }

    // ── views ──────────────────────────────────────────────────────────

    function isActive(address attestor) external view returns (bool) {
        return _attestors[attestor].active;
    }

    /// @inheritdoc IAttestorRegistry
    function hasScope(address attestor, uint8 scope) public view returns (bool) {
        Attestor storage a = _attestors[attestor];
        return a.active && _isSingleScope(scope) && (a.scopes & scope) != 0;
    }

    function scopesOf(address attestor) external view returns (uint8) {
        return _attestors[attestor].scopes;
    }

    function mintCap(address attestor) external view returns (uint32) {
        return _attestors[attestor].mintCap;
    }

    /// @inheritdoc IAttestorRegistry
    function govCapBps(address attestor) external view returns (uint16) {
        return _attestors[attestor].govCapBps;
    }

    function commitmentRoot(address attestor, uint8 scope) external view returns (uint256) {
        return _trees[attestor][scope].root;
    }

    function commitmentCount(address attestor, uint8 scope) external view returns (uint256) {
        return _trees[attestor][scope].count;
    }

    function commitmentLog(address attestor, uint8 scope) external view returns (bytes32) {
        return _trees[attestor][scope].log;
    }

    function commitmentInfo(uint256 commitment) external view returns (address attestor, uint8 scope, bool revoked) {
        Commitment storage c = _commitments[commitment];
        return (c.attestor, c.scope, c.revoked);
    }

    /// @inheritdoc IAttestorRegistry
    function isKnownRoot(address attestor, uint8 scope, uint256 root) external view returns (bool) {
        return _knownRoot[attestor][scope][root];
    }

    /// @inheritdoc IAttestorRegistry
    function revocationRoot(address attestor, uint8 scope) external view returns (uint256) {
        return _currentRevRoot(attestor, scope);
    }

    /// @notice When the revocation root last changed (0 = never; the empty root applies).
    function revocationRootUpdatedAt(address attestor, uint8 scope) external view returns (uint64) {
        return _trees[attestor][scope].revUpdatedAt;
    }

    function isNullifierUsed(uint8 scope, uint256 nullifier) external view returns (bool) {
        return _nullifierUsed[scope][nullifier];
    }

    function currentEpoch() public view returns (uint256) {
        return block.timestamp / mintEpochSeconds;
    }

    function mintsThisEpoch(address attestor) external view returns (uint32) {
        return _mintsInEpoch[attestor][currentEpoch()];
    }

    // ── internals ──────────────────────────────────────────────────────

    function _currentRevRoot(address attestor, uint8 scope) internal view returns (uint256) {
        uint256 r = _trees[attestor][scope].revRoot;
        return r == 0 ? emptyRevocationRoot : r;
    }

    function _requireActiveInScope(address attestor, uint8 scope) internal view {
        _requireSingleScope(scope);
        Attestor storage a = _attestors[attestor];
        if (!a.active) revert NotActiveAttestor(attestor);
        if ((a.scopes & scope) == 0) revert OutOfScope(attestor, scope);
    }

    function _requireKnown(address attestor) internal view returns (Attestor storage a) {
        a = _attestors[attestor];
        if (!a.known) revert UnknownAttestor(attestor);
    }

    function _isSingleScope(uint8 scope) internal pure returns (bool) {
        return scope != 0 && (scope & ~ALL_SCOPES) == 0 && (scope & (scope - 1)) == 0;
    }

    function _requireSingleScope(uint8 scope) internal pure {
        if (!_isSingleScope(scope)) revert InvalidScope();
    }

    function _requireScopes(uint8 scopes) internal pure {
        if (scopes == 0 || (scopes & ~ALL_SCOPES) != 0) revert InvalidScope();
    }

    function _requireField(uint256 x) internal pure {
        if (x == 0 || x >= SNARK_SCALAR_FIELD) revert InvalidFieldElement();
    }
}
