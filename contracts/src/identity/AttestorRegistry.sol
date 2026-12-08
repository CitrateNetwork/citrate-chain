// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {InitialAdmin} from "../lib/InitialAdmin.sol";
import {IPausable} from "../governance/IPausable.sol";
import {Checkpoints} from "@openzeppelin/contracts/utils/structs/Checkpoints.sol";
import {IAttestorRegistry} from "./IAttestorRegistry.sol";
import {IMembershipRootSource} from "./zk/IMembershipRootSource.sol";

/// @notice SbtGovernor's execution surface (chain#514): true only while it executes a passed
///         proposal of `class_` (ProposalClass: 0 General, 1 Parameter, 2 Attestor).
interface IAttestorClassGovernor {
    function isExecuting(uint8 class_) external view returns (bool);
}

/// @notice PrivilegedSunset (chain#519): the guardian may act only while this is true.
interface IGuardianSunset {
    function privilegedActive() external view returns (bool);
}

/// @title AttestorRegistry: governed attestors, their commitment roots, nullifiers and mint caps
/// @notice TOK1B ID-S2 I2-2. Spec: specs/tla/tok1b/AttestorRegistry.tla (SPEC-S2 T2-3); planset
///         02 section 2.2; BDD 04 F2. Proof model: AIR_MEMBERSHIP_V2 (AIR id 2), a hash-based STARK
///         verified by precompile 0x0131 (crates/citrate-stark): commitments, roots and nullifiers
///         are 12-limb Poseidon2-KoalaBear sponge digests (about 372 bits). A digest crosses this
///         ABI as 48 bytes (12 x uint32 big-endian, each limb < p, `member::digest_to_bytes`). After
///         the canonical check it is stored in two-level maps keyed by its own bytes, the first 32
///         (`bytes32`) then the last 16 (`bytes16`): injective with no hash at all, so INV-I1's
///         no-hash tripwire stays absolute (a 12-limb digest does not fit one word). A revocation
///         zeroes the leaf in the attestor's depth-20 Merkle tree and
///         posts the new commitment root, so membership against a root is also non-revocation as
///         of the moment that root stopped being current. The verifier reads this registry
///         through IMembershipRootSource.
///         Invariants enforced here:
///         - INV-I1: storage holds only hiding commitments (member secret commitments),
///           roots, nullifiers, counters and attestor parameters. No identity attribute,
///           document, biometric or hash of one is ever written (tripwire I3-7).
///         - INV-I2 / INV-I3: a nullifier, once consumed in a scope, is never accepted again.
///         - INV-I4: an attestor commits, revokes and backs mints only while governed in and
///           only within its scope bitmap; removal freezes its roots.
///         - INV-I5 (mint half): mints per attestor per epoch <= its cap.
///
///         Trust model. The registry cannot recompute Poseidon2 roots; the attestor posts them.
///         Two rules bound what a wrong or malicious attestor key can do: (1) a root can be
///         posted ONCE, so no earlier (pre-revocation) root can ever become current again; (2)
///         a removed attestor is frozen. A freshly fabricated root that re-includes a revoked
///         leaf is not detectable on chain; it is provable off chain, because every added and
///         every revoked commitment is logged in order (`CommitmentsAdded`, `CommitmentsRevoked`,
///         and the keccak chains `commitmentLog` / `revocationLog`), so anyone can rebuild the
///         tree and compare each posted root. Attestor monitoring for that check is an AUD-S1
///         item. Nullifier uniqueness does not depend on roots.
///
///         Governance. Every setter (add, remove, scopes, caps, minter, unfreeze) runs only inside a
///         passed ATTESTOR-class SbtGovernor proposal (sealed ballot, timelock;
///         `governor.isExecuting(ATTESTOR_CLASS)`, as GovernedParameters does): a General
///         open-ballot proposal cannot reach them (internal audit A2C-06). The block-0 attestors
///         are seeded by the constructor, because no vote can pass at genesis.
///
///         Block-0 deploy method (lead decision 2026-11-30 ~09:00Z). SbtGovernor, PrivilegedSunset
///         and MemberSBT v2 all depend (directly or not) on this contract, so none of them is a
///         constructor argument. The immutable `ceremonyDeployer` binds each once (`bindGovernor`,
///         `bindSunset`, `bindMinter`, `bindPause`), then calls `seal()`, after which it has no
///         power at all. Nothing governed (setters, freeze) and no commit works before the seal.
///
///         Named pause (A2C-08, IPausable): `commit` is this contract's named function; while the
///         EmergencyPause holds it (at most 72 h, auto-expiring, ends at the sunset) no new
///         commitments land. Revocations and mints are not paused.
///
///         Guardian (A2C-07). Until the PrivilegedSunset expiry the guardian may FREEZE an
///         attestor at once: no commits, no mints, and its roots stop verifying (hasScope false).
///         Only an Attestor-class proposal unfreezes (or removes) it. A frozen or removed
///         attestor's key cannot revoke (its roots already stop verifying); an Attestor-class
///         proposal revokes on its behalf with `revokeFor` (TOK1B lead decision 2026-11-30).
contract AttestorRegistry is IAttestorRegistry {
    using Checkpoints for Checkpoints.Trace208;
    // ── scopes (single bits of the scope bitmap) ───────────────────────

    uint8 public constant SCOPE_KYC_INDIVIDUAL = 1;
    uint8 public constant SCOPE_KYB_ORG = 2;
    uint8 public constant SCOPE_DEVICE = 4;
    uint8 internal constant ALL_SCOPES = 7;

    /// @notice SbtGovernor.ProposalClass.Attestor.
    uint8 public constant ATTESTOR_CLASS = 2;

    /// @notice KoalaBear prime p = 2^31 - 2^24 + 1. Every commitment, root and nullifier is a
    ///         12-limb Poseidon2-KoalaBear digest, each limb < p.
    uint256 public constant KOALABEAR_P = 2130706433;
    /// @notice Limbs per digest (AIR_MEMBERSHIP_V2).
    uint256 public constant DIGEST_LIMBS = 12;
    /// @notice Bytes per digest on this ABI: 12 x uint32 big-endian.
    uint256 public constant DIGEST_BYTES = 48;

    uint16 internal constant BPS = 10_000;

    // ── storage (INV-I1: no identity data) ─────────────────────────────

    struct Attestor {
        bool active;
        uint8 scopes;
        uint32 mintCap; // mints per epoch
        uint16 govCapBps; // INV-I8 cap for attestor-governance votes
        bool known; // ever added (keeps parameters readable after removal)
        bool frozen; // guardian freeze (A2C-07)
    }

    /// @notice Construction inputs (genesis builder; owner 2026-11-30 06:45Z bounds).
    struct Bounds {
        address guardian; // the transitional guardian (G.7), freeze power only
        uint64 mintEpochSeconds; // owner 06:45Z: 3,600
        uint32 maxMintCap; // owner 06:45Z: 500
        uint16 maxGovCapBps; // owner 06:45Z: 3,300
    }

    /// @notice A block-0 attestor seeded by the constructor.
    struct InitialAttestor {
        address attestor;
        uint8 scopes;
        uint32 mintCap;
        uint16 govCapBps;
    }

    struct Tree {
        bytes32 rootHi; // current commitment root, bytes 0..32 (all zero = none posted, or the empty tree)
        bytes16 rootLo; // current commitment root, bytes 32..48
        uint256 count; // commitments posted
        bytes32 log; // keccak chain h' = keccak256(h || 48 digest bytes) over every added commitment, in order
        uint256 revoked; // commitments revoked
        bytes32 revLog; // the same chain over every revoked commitment, in order
        uint64 lastRevocationAt;
    }

    struct RootState {
        bool known; // ever posted
        uint64 supersededAt; // 0 while current; else when a later root replaced it
    }

    struct Leaf {
        bool added;
        bool revoked;
    }

    /// @notice Length of a mint-cap epoch in seconds. Owner 2026-11-30 06:45Z: 3,600 s.
    uint64 public immutable mintEpochSeconds;
    /// @notice Upper bound on any attestor's mints per epoch. Owner 2026-11-30 06:45Z: 500.
    uint32 public immutable maxMintCap;
    /// @notice Upper bound on any attestor's governance share cap (INV-I8), basis points of the
    ///         live electorate. Owner 2026-11-30 06:45Z: 3,300 (the attestor-class quorum sits
    ///         below it).
    uint16 public immutable maxGovCapBps;
    /// @notice The ceremony key: binds the cyclic peers once, then seals; no other power.
    address public immutable ceremonyDeployer;
    /// @notice May freeze an attestor while `sunset.privilegedActive()`.
    address public immutable guardian;
    /// @notice The only caller of the setters, and only inside an Attestor-class execution.
    ///         Bound once by the ceremonyDeployer.
    IAttestorClassGovernor public governor;
    /// @notice PrivilegedSunset, bound once by the ceremonyDeployer.
    IGuardianSunset public sunset;
    /// @notice EmergencyPause (IPausable), bound once by the ceremonyDeployer.
    IPausable public pause;
    /// @notice True once every bind is done; nothing can be bound after.
    bool public isSealed;
    /// INV-I8 cap per attestor over time (govCapBpsAt), for countedForAttestorVoteAt (#567).
    mapping(address => Checkpoints.Trace208) private _govCapHistory;

    mapping(address => Attestor) private _attestors;
    mapping(address => mapping(uint8 => Tree)) private _trees;
    /// Root, leaf and nullifier maps are keyed by the canonical digest itself, in two levels:
    /// bytes 0..32 then bytes 32..48 (`_digestParts`). No hash of a digest is ever computed.
    mapping(address => mapping(uint8 => mapping(bytes32 => mapping(bytes16 => RootState)))) private _rootState;
    mapping(address => mapping(uint8 => mapping(bytes32 => mapping(bytes16 => Leaf)))) private _leaves;
    mapping(uint8 => mapping(bytes32 => mapping(bytes16 => bool))) private _nullifierUsed;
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
    error AlreadyCommitted(bytes commitment);
    error UnknownCommitment(bytes commitment);
    error AlreadyRevoked(bytes commitment);
    error RootAlreadyUsed(bytes root);
    error NonzeroEmptyRoot(bytes root);
    error NotMinter(address caller);
    error NullifierUsed(bytes nullifier);
    error MintCapReached(address attestor);
    error NotAttestorClass(address caller);
    error NotGuardian(address caller);
    error GuardianExpired();
    error AttestorFrozen(address attestor);
    error NotCeremonyDeployer(address caller);
    error AlreadyBound();
    error BindMissing();
    error Sealed();
    error NotSealed();

    // ── events (public log; no identity data) ──────────────────────────

    event AttestorAdded(address indexed attestor, uint8 scopes, uint32 mintCap, uint16 govCapBps);
    event AttestorRemoved(address indexed attestor);
    event ScopesSet(address indexed attestor, uint8 scopes);
    event MintCapSet(address indexed attestor, uint32 mintCap);
    event GovCapSet(address indexed attestor, uint16 govCapBps);
    /// The gov-cap checkpoint written for `attestor` (previous and new value, from Checkpoints.push).
    event GovCapCheckpointed(address indexed attestor, uint256 previousBps, uint256 currentBps);
    event MinterSet(uint8 indexed scope, address indexed minter);
    event AttestorFrozenByGuardian(address indexed attestor);
    event AttestorUnfrozen(address indexed attestor);
    event GovernorBound(address indexed governor);
    event SunsetBound(address indexed sunset);
    event RegistrySealed();
    event PauseBound(address indexed pause);
    /// Full 48-byte digests, so anyone can rebuild the tree from the log.
    event CommitmentsAdded(
        address indexed attestor, uint8 indexed scope, uint256 firstIndex, bytes[] commitments, bytes newRoot, bytes32 log
    );
    event CommitmentsRevoked(
        address indexed attestor, uint8 indexed scope, bytes[] commitments, bytes newRoot, bytes32 revLog
    );
    /// The nullifier is not indexed: an indexed `bytes` topic would be its keccak256 (INV-I1).
    event MintConsumed(address indexed attestor, uint8 indexed scope, bytes nullifier, uint256 epoch);

    // ── construction ───────────────────────────────────────────────────

    /// Bounds are constructor inputs until TOK-ECON-B's generated constants land (salt-economics
    /// keys attestor_mint_epoch_seconds, attestor_mint_cap_per_epoch, attestor gov share cap);
    /// the genesis builder passes the owner's 06:45Z values: 3600, 500, 3300.
    /// @param ceremonyDeployer_ the ceremony key (explicit: under CREATE2 msg.sender is the factory)
    /// @param bnd               guardian and the bounds
    /// @param initial           block-0 attestors, each within the bounds
    constructor(address ceremonyDeployer_, Bounds memory bnd, InitialAttestor[] memory initial) {
        if (ceremonyDeployer_ == address(0) || bnd.guardian == address(0)) revert ZeroAddress();
        ceremonyDeployer = InitialAdmin.check(ceremonyDeployer_);
        guardian = InitialAdmin.check(bnd.guardian);
        if (bnd.mintEpochSeconds == 0) revert InvalidEpoch();
        if (bnd.maxMintCap == 0) revert InvalidMintCap();
        if (bnd.maxGovCapBps > BPS) revert InvalidGovCap();
        mintEpochSeconds = bnd.mintEpochSeconds;
        maxMintCap = bnd.maxMintCap;
        maxGovCapBps = bnd.maxGovCapBps;
        for (uint256 i; i < initial.length; ++i) {
            InitialAttestor memory x = initial[i];
            _addAttestor(x.attestor, x.scopes, x.mintCap, x.govCapBps);
        }
    }

    // ── block-0 binds (ceremonyDeployer only, each once, then seal) ────

    modifier onlyCeremonyUnsealed() {
        if (msg.sender != ceremonyDeployer) revert NotCeremonyDeployer(msg.sender);
        if (isSealed) revert Sealed();
        _;
    }

    function bindGovernor(address governor_) external onlyCeremonyUnsealed {
        if (governor_ == address(0)) revert ZeroAddress();
        if (address(governor) != address(0)) revert AlreadyBound();
        governor = IAttestorClassGovernor(governor_);
        emit GovernorBound(governor_);
    }

    function bindSunset(address sunset_) external onlyCeremonyUnsealed {
        if (sunset_ == address(0)) revert ZeroAddress();
        if (address(sunset) != address(0)) revert AlreadyBound();
        sunset = IGuardianSunset(sunset_);
        emit SunsetBound(sunset_);
    }

    /// @notice Binds MemberSBT v2 as the KYC-individual minter (later changes: Attestor class).
    function bindMinter(address kycMinter) external onlyCeremonyUnsealed {
        if (kycMinter == address(0)) revert ZeroAddress();
        if (minterOf[SCOPE_KYC_INDIVIDUAL] != address(0)) revert AlreadyBound();
        _setMinter(SCOPE_KYC_INDIVIDUAL, kycMinter);
    }

    /// @notice Binds the EmergencyPause (IPausable) that may hold `commit`.
    function bindPause(IPausable pause_) external onlyCeremonyUnsealed {
        if (address(pause_) == address(0)) revert ZeroAddress();
        if (address(pause) != address(0)) revert AlreadyBound();
        pause = pause_;
        emit PauseBound(address(pause_));
    }

    /// @notice Ends the ceremony: every bind must be done; the deployer keeps no power.
    function seal() external onlyCeremonyUnsealed {
        if (
            address(governor) == address(0) || address(sunset) == address(0)
                || minterOf[SCOPE_KYC_INDIVIDUAL] == address(0) || address(pause) == address(0)
        ) revert BindMissing();
        isSealed = true;
        emit RegistrySealed();
    }

    /// @dev Only SbtGovernor, only while it executes a passed Attestor-class proposal (A2C-06).
    modifier onlyAttestorClass() {
        if (!isSealed) revert NotSealed();
        if (msg.sender != address(governor) || !governor.isExecuting(ATTESTOR_CLASS)) {
            revert NotAttestorClass(msg.sender);
        }
        _;
    }

    // ── governance ─────────────────────────────────────────────────────

    /// @notice Governs in a new attestor, or re-adds a removed one with fresh parameters.
    function addAttestor(address attestor, uint8 scopes, uint32 cap, uint16 govCap) external onlyAttestorClass {
        _addAttestor(attestor, scopes, cap, govCap);
    }

    function _addAttestor(address attestor, uint8 scopes, uint32 cap, uint16 govCap) internal {
        if (attestor == address(0)) revert ZeroAddress();
        _requireScopes(scopes);
        if (cap == 0 || cap > maxMintCap) revert InvalidMintCap();
        if (govCap > maxGovCapBps) revert InvalidGovCap();
        Attestor storage a = _attestors[attestor];
        if (a.active) revert AttestorActive(attestor);
        a.active = true;
        a.known = true;
        a.frozen = false;
        a.scopes = scopes;
        a.mintCap = cap;
        a.govCapBps = govCap;
        _recordGovCap(attestor, govCap);
        emit AttestorAdded(attestor, scopes, cap, govCap);
    }

    /// @notice Removes an attestor: its roots freeze; no commits, revocations or mints by its key.
    function removeAttestor(address attestor) external onlyAttestorClass {
        Attestor storage a = _attestors[attestor];
        if (!a.active) revert NotActiveAttestor(attestor);
        a.active = false;
        emit AttestorRemoved(attestor);
    }

    function setScopes(address attestor, uint8 scopes) external onlyAttestorClass {
        _requireScopes(scopes);
        _requireKnown(attestor).scopes = scopes;
        emit ScopesSet(attestor, scopes);
    }

    function setMintCap(address attestor, uint32 cap) external onlyAttestorClass {
        if (cap == 0 || cap > maxMintCap) revert InvalidMintCap();
        _requireKnown(attestor).mintCap = cap;
        emit MintCapSet(attestor, cap);
    }

    function setGovCapBps(address attestor, uint16 govCap) external onlyAttestorClass {
        if (govCap > maxGovCapBps) revert InvalidGovCap();
        _requireKnown(attestor).govCapBps = govCap;
        _recordGovCap(attestor, govCap);
        emit GovCapSet(attestor, govCap);
    }

    /// @notice Names the contract that may consume mints in `scope`. Nullifiers live here, so a
    ///         new minter can never re-use one consumed through the old minter.
    function setMinter(uint8 scope, address minter) external onlyAttestorClass {
        _setMinter(scope, minter);
    }

    function _setMinter(uint8 scope, address minter) internal {
        _requireSingleScope(scope);
        if (minter == address(0)) revert ZeroAddress();
        minterOf[scope] = minter;
        emit MinterSet(scope, minter);
    }

    /// @notice Lifts a guardian freeze (Attestor-class proposal only).
    function unfreezeAttestor(address attestor) external onlyAttestorClass {
        _requireKnown(attestor).frozen = false;
        emit AttestorUnfrozen(attestor);
    }

    // ── guardian (A2C-07) ──────────────────────────────────────────────

    /// @notice Freezes `attestor` at once (no commits, no mints, roots stop verifying). Guardian
    ///         only, and only until the PrivilegedSunset expiry. Its key cannot revoke while frozen (revokeFor).
    function freezeAttestor(address attestor) external {
        if (msg.sender != guardian) revert NotGuardian(msg.sender);
        if (!isSealed) revert NotSealed();
        if (!sunset.privilegedActive()) revert GuardianExpired();
        _requireKnown(attestor).frozen = true;
        emit AttestorFrozenByGuardian(attestor);
    }

    function isFrozen(address attestor) external view returns (bool) {
        return _attestors[attestor].frozen;
    }

    // ── attestor actions ───────────────────────────────────────────────

    /// @notice Appends a batch of identity commitments to the caller's tree for `scope` and posts
    ///         the tree's new root. INV-I4: caller must be active and hold `scope`.
    function commit(uint8 scope, bytes[] calldata commitments, bytes calldata newRoot) external {
        if (!isSealed) revert NotSealed();
        if (pause.isPaused(address(this))) revert IPausable.ContractPaused(address(this));
        _requireActiveInScope(msg.sender, scope);
        uint256 n = commitments.length;
        if (n == 0) revert EmptyBatch();

        Tree storage t = _trees[msg.sender][scope];
        mapping(bytes32 => mapping(bytes16 => Leaf)) storage leaves = _leaves[msg.sender][scope];
        bytes32 h = t.log;
        for (uint256 i; i < n; ++i) {
            (bytes32 hi, bytes16 lo) = _digestParts(commitments[i]);
            Leaf storage leaf = leaves[hi][lo];
            if (leaf.added) revert AlreadyCommitted(commitments[i]);
            leaf.added = true;
            h = _logStep(h, hi, lo);
        }
        uint256 first = t.count;
        t.count = first + n;
        t.log = h;
        _postRoot(msg.sender, scope, t, newRoot);
        emit CommitmentsAdded(msg.sender, scope, first, commitments, newRoot, h);
    }

    /// @notice Revokes the caller's own commitments in `scope` (their leaves are zeroed in the
    ///         off-chain tree) and posts the tree's new root. Only an active, unfrozen attestor:
    ///         removal and freezing answer a compromised key, which must not be able to zero every
    ///         leaf or reset every member's payout clock (TOK-REV-6/9 on #521; TOK1B lead decision
    ///         2026-11-30). Its roots already stop verifying; revocations for it go through
    ///         `revokeFor` (Attestor-class proposal). Revoking the last live leaf posts the zero
    ///         digest (48 zero bytes), the empty tree, which is never a known root (A2K-06).
    function revoke(uint8 scope, bytes[] calldata commitments, bytes calldata newRoot) external {
        _requireSingleScope(scope);
        Attestor storage a = _attestors[msg.sender];
        if (!a.active) revert NotActiveAttestor(msg.sender);
        if (a.frozen) revert AttestorFrozen(msg.sender);
        _revoke(msg.sender, scope, commitments, newRoot);
    }

    /// @notice Revokes `attestor`'s commitments in `scope` on its behalf (a removed or frozen
    ///         attestor, or a sanctions revocation). Attestor-class proposal only.
    function revokeFor(address attestor, uint8 scope, bytes[] calldata commitments, bytes calldata newRoot)
        external
        onlyAttestorClass
    {
        _requireSingleScope(scope);
        _requireKnown(attestor);
        _revoke(attestor, scope, commitments, newRoot);
    }

    function _revoke(address attestor, uint8 scope, bytes[] calldata commitments, bytes calldata newRoot) internal {
        uint256 n = commitments.length;
        if (n == 0) revert EmptyBatch();

        Tree storage t = _trees[attestor][scope];
        mapping(bytes32 => mapping(bytes16 => Leaf)) storage leaves = _leaves[attestor][scope];
        bytes32 h = t.revLog;
        for (uint256 i; i < n; ++i) {
            (bytes32 hi, bytes16 lo) = _digestParts(commitments[i]);
            Leaf storage leaf = leaves[hi][lo];
            if (!leaf.added) revert UnknownCommitment(commitments[i]);
            if (leaf.revoked) revert AlreadyRevoked(commitments[i]);
            leaf.revoked = true;
            h = _logStep(h, hi, lo);
        }
        t.revoked += n;
        t.revLog = h;
        t.lastRevocationAt = uint64(block.timestamp);
        if (t.count <= t.revoked) {
            // revoked never exceeds count: the tree is empty
            if (!_isZeroDigest(newRoot)) revert NonzeroEmptyRoot(newRoot);
            _postEmptyRoot(attestor, scope, t);
        } else {
            _postRoot(attestor, scope, t, newRoot);
        }
        emit CommitmentsRevoked(attestor, scope, commitments, newRoot, h);
    }

    // ── minter ─────────────────────────────────────────────────────────

    /// @inheritdoc IAttestorRegistry
    function consumeMint(uint8 scope, address attestor, bytes calldata nullifierDigest) external {
        if (msg.sender != minterOf[scope] || msg.sender == address(0)) revert NotMinter(msg.sender);
        _requireActiveInScope(attestor, scope);
        (bytes32 hi, bytes16 lo) = _digestParts(nullifierDigest);
        if (_nullifierUsed[scope][hi][lo]) revert NullifierUsed(nullifierDigest);

        uint256 epoch = block.timestamp / mintEpochSeconds;
        uint32 minted = _mintsInEpoch[attestor][epoch];
        if (minted >= _attestors[attestor].mintCap) revert MintCapReached(attestor);

        _nullifierUsed[scope][hi][lo] = true;
        _mintsInEpoch[attestor][epoch] = minted + 1;
        emit MintConsumed(attestor, scope, nullifierDigest, epoch);
    }

    // ── IMembershipRootSource ──────────────────────────────────────────

    /// @inheritdoc IMembershipRootSource
    function rootStatus(address attestor, uint8 credScope, bytes calldata root)
        external
        view
        returns (bool known, uint64 supersededAt)
    {
        if (root.length != DIGEST_BYTES) return (false, 0);
        RootState storage r = _rootState[attestor][credScope][bytes32(root[0:32])][bytes16(root[32:48])];
        return (r.known, r.supersededAt);
    }

    /// @inheritdoc IMembershipRootSource
    function hasScope(address attestor, uint8 scope) public view returns (bool) {
        Attestor storage a = _attestors[attestor];
        return a.active && !a.frozen && _isSingleScope(scope) && (a.scopes & scope) != 0;
    }

    /// @inheritdoc IMembershipRootSource
    function lastRevocationAt(address attestor, uint8 credScope) external view returns (uint64) {
        return _trees[attestor][credScope].lastRevocationAt;
    }

    // ── other views ────────────────────────────────────────────────────

    function isActive(address attestor) external view returns (bool) {
        return _attestors[attestor].active;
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

    /// @inheritdoc IAttestorRegistry
    function govCapBpsAt(address attestor, uint64 t) external view returns (uint16) {
        uint48 k = t > type(uint48).max ? type(uint48).max : uint48(t);
        return uint16(_govCapHistory[attestor].upperLookup(k));
    }

    /// @notice The current root's 48 bytes (the zero digest when none is posted or the tree is empty).
    function commitmentRoot(address attestor, uint8 scope) external view returns (bytes memory) {
        Tree storage t = _trees[attestor][scope];
        return bytes.concat(t.rootHi, t.rootLo);
    }

    function commitmentCount(address attestor, uint8 scope) external view returns (uint256) {
        return _trees[attestor][scope].count;
    }

    function commitmentLog(address attestor, uint8 scope) external view returns (bytes32) {
        return _trees[attestor][scope].log;
    }

    function revocationCount(address attestor, uint8 scope) external view returns (uint256) {
        return _trees[attestor][scope].revoked;
    }

    function revocationLog(address attestor, uint8 scope) external view returns (bytes32) {
        return _trees[attestor][scope].revLog;
    }

    function commitmentInfo(address attestor, uint8 scope, bytes calldata commitment)
        external
        view
        returns (address committedBy, uint8 inScope, bool revoked)
    {
        if (commitment.length != DIGEST_BYTES) return (address(0), 0, false);
        Leaf storage leaf = _leaves[attestor][scope][bytes32(commitment[0:32])][bytes16(commitment[32:48])];
        if (!leaf.added) return (address(0), 0, false);
        return (attestor, scope, leaf.revoked);
    }

    function isNullifierUsed(uint8 scope, bytes calldata nullifier) external view returns (bool) {
        if (nullifier.length != DIGEST_BYTES) return false;
        return _nullifierUsed[scope][bytes32(nullifier[0:32])][bytes16(nullifier[32:48])];
    }

    function currentEpoch() public view returns (uint256) {
        return block.timestamp / mintEpochSeconds;
    }

    function mintsThisEpoch(address attestor) external view returns (uint32) {
        return _mintsInEpoch[attestor][currentEpoch()];
    }

    // ── internals ──────────────────────────────────────────────────────

    /// @dev A root is posted once; the previous current root is stamped superseded now.
    function _postRoot(address attestor, uint8 scope, Tree storage t, bytes calldata newRootDigest) internal {
        (bytes32 hi, bytes16 lo) = _digestParts(newRootDigest);
        mapping(bytes32 => mapping(bytes16 => RootState)) storage st = _rootState[attestor][scope];
        if (st[hi][lo].known) revert RootAlreadyUsed(newRootDigest);
        _supersedeCurrent(st, t);
        st[hi][lo].known = true;
        t.rootHi = hi;
        t.rootLo = lo;
    }

    /// Every leaf is revoked: the tree is empty. The last root is superseded and the current
    /// root becomes the zero digest, which is never marked known, so no proof can name it (A2K-06).
    function _postEmptyRoot(address attestor, uint8 scope, Tree storage t) internal {
        _supersedeCurrent(_rootState[attestor][scope], t);
        t.rootHi = bytes32(0);
        t.rootLo = bytes16(0);
    }

    /// Stamps the current root (if any) superseded now. The zero digest is never a posted root.
    function _supersedeCurrent(mapping(bytes32 => mapping(bytes16 => RootState)) storage st, Tree storage t)
        internal
    {
        (bytes32 hi, bytes16 lo) = (t.rootHi, t.rootLo);
        if (hi != bytes32(0) || lo != bytes16(0)) st[hi][lo].supersededAt = uint64(block.timestamp);
    }

    function _requireActiveInScope(address attestor, uint8 scope) internal view {
        _requireSingleScope(scope);
        Attestor storage a = _attestors[attestor];
        if (!a.active) revert NotActiveAttestor(attestor);
        if (a.frozen) revert AttestorFrozen(attestor);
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

    /// Writes the cap checkpoint and emits both values Checkpoints.push returns, so none is
    /// dropped (TOK-REV-9 P1 on #521: fixed, not triaged).
    function _recordGovCap(address attestor, uint16 govCap) internal {
        (uint208 previous, uint208 current) = _govCapHistory[attestor].push(uint48(block.timestamp), govCap);
        emit GovCapCheckpointed(attestor, previous, current);
    }

    /// @dev The two-level key of a 48-byte digest, after the canonical check: exactly 48 bytes,
    ///      not the zero digest (the empty/revoked leaf), and each of its 12 big-endian uint32 limbs
    ///      a canonical KoalaBear element (< p). One digest therefore has one encoding (0x0131
    ///      rejects a non-canonical limb too) and one key, its own bytes split 32 | 16. No hash.
    function _digestParts(bytes calldata d) internal pure returns (bytes32 hi, bytes16 lo) {
        if (d.length != DIGEST_BYTES || _isZeroDigest(d)) revert InvalidFieldElement();
        for (uint256 i; i < DIGEST_LIMBS; ++i) {
            if (uint32(bytes4(d[4 * i:4 * i + 4])) >= KOALABEAR_P) revert InvalidFieldElement();
        }
        return (bytes32(d[0:32]), bytes16(d[32:48]));
    }

    /// @dev One log step over a canonical digest: keccak256(previous || its 48 bytes). The logs
    ///      are an ordered public record of hiding commitments (rebuild the tree from the events
    ///      and compare), not a key for any storage.
    function _logStep(bytes32 h, bytes32 hi, bytes16 lo) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(h, hi, lo));
    }

    /// @dev True for the 48-byte zero digest (the empty tree / revoked leaf).
    function _isZeroDigest(bytes calldata d) internal pure returns (bool) {
        if (d.length != DIGEST_BYTES) return false;
        return bytes32(d[0:32]) == bytes32(0) && bytes16(d[32:48]) == bytes16(0);
    }
}
