// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {WeightMath as M} from "./WeightMath.sol";
import {P256} from "../aa/lib/webauthn/P256.sol";
import {SaltEconomics as E} from "../lib/SaltEconomics.sol";
import {EquivocationEvidence} from "./EquivocationEvidence.sol";
import {InitialAdmin} from "../lib/InitialAdmin.sol";

/// @notice MemberSBT v2 (TOK1B I3-3, chain#530, interface X5): the membership token K.
interface IMemberSBTv2View {
    /// @dev Reverts when K is not minted or revoked.
    function ownerOf(uint256 tokenId) external view returns (address);
    /// @dev Minted, not suspended, not revoked.
    function isLive(uint256 tokenId) external view returns (bool);
}

/// @notice Non-revocation re-proof record (TOK1B I3-8; lives on MemberSBTv2 itself, TOK-ID2 06:30Z).
interface IAttestationFreshness {
    /// @dev Time of the last accepted non-revocation re-proof plus d; 0 if none. Attested while
    ///      block.timestamp < attestedUntil (MemberSBTv2.attestationStatus).
    function attestedUntil(uint256 tokenId) external view returns (uint64);
}

/// @notice The MemberSBTv2 surface the registry needs as its slasher (chain#530).
interface IMemberSBTv2 is IMemberSBTv2View, IAttestationFreshness {
    function slasher() external view returns (address);
    /// @dev Accepts Active (1) or Lapsed (3) (#530 A2C-02); anything else reverts.
    function suspend(uint256 tokenId) external;
    /// @dev 0 None, 1 Active, 2 Suspended, 3 Lapsed (MemberSBTv2 STATUS_*).
    function statusOf(uint256 tokenId) external view returns (uint8);
}

/// @notice NodeGrantPool (TOK1B E2-1, chain#528, interface X8 amendment 8): the registry reads the
///         bond and, as the pool's `registry`, releases it at exit and slashes it on evidence.
/// @notice SbtGovernor (#514/#519): the only path that lifts an institution group's equivocation bar.
interface ISbtGovernorView {
    function timelockDelay() external view returns (uint64);
    function quorumBps() external view returns (uint16);
    /// @dev class: 0 General, 1 Parameter, 2 Attestor (SbtGovernor.ProposalClass).
    function isExecuting(uint8 class_) external view returns (bool);
}

/// @notice The stake views (#528 X8) the weight function reads.
interface IValidatorStake {
    /// @dev Granted + self stake of an ACTIVE bond, 0 otherwise.
    function stakeOf(uint256 tokenId) external view returns (uint256);
    /// @dev s_min, the grant size: stake s_min gives weight 1.
    function minStake() external view returns (uint256);
}

interface INodeGrantPool is IValidatorStake {
    /// @dev NodeGrantPool.bondOf(uint256) returns (Status, owner, granted, selfStake, unbondAt); the
    ///      registry needs only the status, the first ABI word, so it declares that one return
    ///      (same selector). status: 0 None, 1 Active, 2 Unbonding, 3 Exited, 4 Suspended.
    function bondOf(uint256 tokenId) external view returns (uint8 status);
    function registry() external view returns (address);
    function release(uint256 tokenId) external;
    function slash(uint256 tokenId, bytes32 evidence) external;
    /// @dev Self-stake unbonding time after release (NodeGrantPool immutable, builder input).
    function unbondingSeconds() external view returns (uint64);
    /// @dev How long the pool keeps the grant slashable after release (NodeGrantPool immutable).
    function evidenceWindowSeconds() external view returns (uint64);
}

/// @notice AttestorRegistry (TOK1B I2-2, interface X5).
interface IAttestorScopes {
    function hasScope(address attestor, uint8 scope) external view returns (bool);
}

/// @title ValidatorRegistryV2: identity-weighted validator registry (TOK1B CONS-S1 C1-1)
/// @notice Weight belongs to a membership token, never to a node (specs/tla/tok1b/IdentityWeight.tla,
///         chain#513 with the owner's P1-4 ruling; white paper v0.4 H.3; planset 02 section 3.2):
///           - individual: w(K) = f(stake(K)) in [1, 2] while K is live, its non-revocation
///             re-proof is fresh and K runs at least one node on its own hardware, however
///             many nodes it runs (INV-W1, INV-W2, INV-F2, INV-I7);
///           - institutions: per beneficial owner O, min(fleet(N_O), 2 x S_O) on the owner's
///             aggregate over all its institutions, capped per owner and as a pool, with no
///             redistribution (INV-W3, INV-W4); a token is staff of at most one institution,
///             and a second binding is refused (INV-W6);
///           - employer hardware is declared by the institution admin (assumption A-3), so a
///             staff member's nodes on it add nothing to the person's own weight (INV-W5).
///         There is no active-set ceiling. The registry holds no SALT: stake, membership and
///         freshness are read from their contracts at view time (data sources: MemberSBT v2 for
///         status and the I3-8 re-proof, AttestorRegistry, NodeGrantPool bonds).
/// @dev The node's registry_sync (C1-2) reads tokenSnapshot / ownerSnapshot page by page and
///      applies WeightMath.capAndScale exactly as computeWeights does here; computeWeights is the
///      reference for the conformance test (gate g4-registry). Its gas grows with the number of
///      tokens, staff and owners, so a large network reads it page by page instead.
///      Consensus keys (validator, VRF, BLS with proof of possession) bind in C1-3, which also
///      decides the key that casts an owner's institution weight (never a staff member's key).
contract ValidatorRegistryV2 {
    uint8 public constant SCOPE_KYB_ORG = 2; // AttestorRegistry scope bit for institutions

    bytes32 public constant REGISTER_NODE_TYPEHASH =
        keccak256(
            "RegisterNode(uint256 chainId,address registry,uint256 tokenId,bytes32 instId,bytes32 nodeKey,uint8 nodeClass)"
        );

    /// @dev V2 typehashes (B22 PR-V): the digest also binds mldsaPkHash, so the Ed25519, VRF and
    ///      ML-DSA-65 keys all sign ONE digest that names every key of the set.
    bytes32 public constant BIND_KEYS_TYPEHASH = keccak256(
        "BindKeys(uint256 chainId,address registry,uint256 tokenId,bytes32 nodeId,bytes32 edKey,bytes32 vrfKeyHash,bytes32 blsKeyHash,bytes32 mldsaPkHash,uint256 nonce)"
    );
    bytes32 public constant BIND_INSTITUTION_KEYS_TYPEHASH = keccak256(
        "BindInstitutionKeys(uint256 chainId,address registry,bytes32 ownerGroup,bytes32 nodeId,bytes32 edKey,bytes32 vrfKeyHash,bytes32 blsKeyHash,bytes32 mldsaPkHash,uint256 nonce)"
    );
    uint256 public constant BLS_PUBKEY_LEN = 48; // BLS12-381 min-pk, G1 compressed
    uint256 public constant BLS_POP_LEN = 96; // G2 compressed, IETF BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_
    uint256 public constant MLDSA_PUBKEY_LEN = 1952; // ML-DSA-65 public key (FIPS 204 Table 2)
    uint256 public constant MLDSA_SIG_LEN = 3309; // ML-DSA-65 signature
    /// @notice FIPS 204 context of the ML-DSA-65 proof of possession over the bind digest (ADR 3.5).
    bytes public constant PQ_POP_CONTEXT = "citrate-validator-pq-pop/v1";

    /// @notice The 0x0120 ed25519-verify precompile: input pubkey(32) || sig(64) || message, output 1 if valid.
    address public constant ED25519_VERIFY = address(0x0120);

    uint8 internal constant BOND_ACTIVE = 1;
    uint8 internal constant BOND_UNBONDING = 2;
    uint8 internal constant BOND_EXITED = 3;
    uint8 internal constant SBT_ACTIVE = 1;
    uint8 internal constant SBT_LAPSED = 3;

    /// @notice MemberSBT v2 (also the freshness source) and NodeGrantPool are bound once each by the
    ///         ceremony deployer, then the registry is sealed (BLOCK-0 DEPLOY METHOD): both peers name
    ///         this registry (slasher, registry), so no constructor here takes theirs (A2C-12).
    IMemberSBTv2 public sbt;
    IAttestationFreshness public freshness;
    INodeGrantPool public grantPool;
    /// @notice The SbtGovernor, bound once in the ceremony (deployed after this registry).
    ISbtGovernorView public governor;
    address public immutable ceremonyDeployer;
    IAttestorScopes public immutable attestors;
    /// @notice Set by seal() once every bind is done; the deployer has no power afterwards.
    bool public isSealed;

    /// @notice Exit (#547 exitEff rule): the token keeps weight and signs until exitEffectiveAt, the
    ///         end of the last epoch whose snapshot holds it; finalizeExit then releases the bond.
    struct ExitRequest {
        uint64 effectiveAt;
        bool pending;
    }

    mapping(uint256 => ExitRequest) private _exits;

    /// @notice Declared hardware class of a node, for the yearly energy figure (paper Part J).
    ///         It never affects weight. Institution nodes are always InstitutionalFleet.
    enum NodeClass {
        HomeDevice,
        Server,
        InstitutionalFleet
    }
    uint8 public constant NODE_CLASS_COUNT = 3;

    struct Institution {
        bytes32 beneficialOwner; // opaque, attestor-assigned; never derived from identity attributes (INV-I1)
        address admin;
        address attestor;        // the KYB attestor that registered it
        bool active;
        uint32 nodes;            // live nodes on its hardware
    }

    struct Node {
        uint256 tokenId;         // operator
        bytes32 instId;          // 0 = the operator's own hardware
        NodeClass nodeClass;
        bool live;
    }

    /// @notice A token's consensus key set (C1-3). It lives on exactly one of the token's own
    ///         nodes (X7 amendment 1); the other nodes do not sign.
    struct KeySet {
        bytes32 nodeId;
        bytes32 edKey;   // validator ed25519 key
        uint256 vrfX;    // ECVRF-P256 key, uncompressed affine coordinates
        uint256 vrfY;
        bytes blsKey;    // BLS12-381 aggregation key, 48 bytes
        bytes blsPop;    // its proof of possession, 96 bytes; verified by every node (INV-C4)
        uint64 bindSeq;  // global binding order: for one BLS key the node keeps the earliest
                         // live set whose PoP verifies and gives every other set weight 0 (A2C-01)
        bool live;
        bytes32 mldsaPkHash; // keccak256 of the ML-DSA-65 key (full key: mldsaPubKeyOf(edKey))
    }

    uint64 private _bindSeq;
    mapping(bytes32 => bytes32) private _instKeyGroupOfNode; // signing node -> owner group (A2C-13)
    mapping(uint256 => bool) public tokenSlashed;
    mapping(bytes32 => bool) public institutionSlashed; // an equivocating institution key bars its group
    mapping(bytes32 => bytes32) public institutionBarEvidence; // the evidence record that barred it
    mapping(bytes32 => bool) public usedEvidence;
    bytes32 public genesisHash;
    /// When genesisHash was written (recordGenesisHash or the governance recovery); the evidence
    /// window never closes before this time plus COMMITTEE_EVIDENCE_WINDOW_SECONDS.
    uint64 public genesisHashSetAt;

    mapping(uint256 => KeySet) private _keys;
    mapping(bytes32 => bool) public consensusKeyUsed; // keccak256(kind, key): a key binds once, ever (INV-C5)
    mapping(uint256 => uint256) public bindNonce;

    /// @notice Institution weight is cast by ONE key set per beneficial-owner group, bound to the
    ///         group and never to a person (owner 2026-11-30 07:05Z); staff keys carry only their
    ///         own individual weight.
    mapping(bytes32 => KeySet) private _instKeys;
    mapping(bytes32 => uint256) public institutionBindNonce;

    /// @notice Who a validator key casts for: KEY_NONE, KEY_TOKEN (individual weight of tokenId) or
    ///         KEY_INSTITUTION (institution weight of ownerGroup). Set once, at binding.
    uint8 public constant KEY_NONE = 0;
    uint8 public constant KEY_TOKEN = 1;
    uint8 public constant KEY_INSTITUTION = 2;
    struct KeyHolder {
        uint8 kind;
        uint256 tokenId;
        bytes32 ownerGroup;
    }
    mapping(bytes32 => KeyHolder) private _keyHolder; // by validator ed25519 key

    mapping(bytes32 => Institution) public institutions;
    mapping(bytes32 => mapping(uint256 => bool)) public staffOffered;
    mapping(uint256 => bytes32) public staffOf;          // INV-W6: at most one institution per token
    mapping(uint256 => uint32) public ownNodesOf;        // live nodes on the token's own hardware
    mapping(uint256 => uint32) public instNodesOf;       // live nodes it operates on staffOf's hardware
    mapping(bytes32 => Node) public nodes;               // by nodeId
    mapping(bytes32 => bool) public nodeIdUsed;          // a node key registers once, ever
    mapping(bytes32 => uint32) public ownerNodes;        // N_O over the owner's active institutions
    uint256 public nActiveInstitutions;                  // active institutions with at least one live node
    uint256[3] private _liveNodesByClass;                // by NodeClass, every live node

    uint256[] private _tokens;                           // every token that ever registered a node
    mapping(uint256 => bool) private _tokenListed;
    bytes32[] private _owners;                           // every beneficial owner ever registered
    mapping(bytes32 => uint256) private _ownerIndexPlusOne;
    // Written through storage pointers (acceptStaff, releaseStaff, setInstitutionOwner); Slither
    // does not follow them.
    // slither-disable-next-line uninitialized-state
    mapping(bytes32 => uint256[]) private _ownerStaff;   // tokens bound as staff of the owner's institutions
    mapping(uint256 => uint256) private _staffIndexPlusOne;
    /// @notice The full 1952-byte ML-DSA-65 key of every Ed25519 key ever bound (B22 PR-V, lead
    ///         decision: the registry stores the full key). Keyed by the Ed25519 key, never
    ///         deleted, so evidence against a rotated-out key still finds it. Declared LAST: every
    ///         earlier slot (isSealed slot 3 offset 20, genesisHash 11, genesisHashSetAt 12, which
    ///         the genesis builder reads) is unchanged (Vr2GenesisCheck layout tripwire).
    mapping(bytes32 => bytes) private _mldsaPkOf;

    event MemberSbtBound(address indexed sbt);
    event GrantPoolBound(address indexed pool);
    event RegistrySealed();
    event ExitRequested(uint256 indexed tokenId, uint64 effectiveAt);
    event ExitFinalized(uint256 indexed tokenId, bool released);
    event InstitutionRegistered(bytes32 indexed instId, bytes32 indexed beneficialOwner, address admin, address attestor);
    event InstitutionRetired(bytes32 indexed instId);
    event InstitutionOwnerChanged(bytes32 indexed instId, bytes32 indexed fromOwner, bytes32 indexed toOwner);
    event StaffOffered(bytes32 indexed instId, uint256 indexed tokenId);
    event StaffBound(bytes32 indexed instId, uint256 indexed tokenId);
    event StaffReleased(bytes32 indexed instId, uint256 indexed tokenId);
    event NodeRegistered(bytes32 indexed nodeId, uint256 indexed tokenId, bytes32 indexed instId, NodeClass nodeClass);
    event KeysBound(
        uint256 indexed tokenId,
        bytes32 indexed nodeId,
        bytes32 edKey,
        bytes32 vrfKeyHash,
        bytes32 blsKeyHash,
        bytes32 mldsaPkHash
    );
    event KeysUnbound(uint256 indexed tokenId, bytes32 indexed nodeId);
    event InstitutionKeysBound(
        bytes32 indexed ownerGroup,
        bytes32 indexed nodeId,
        bytes32 edKey,
        bytes32 vrfKeyHash,
        bytes32 blsKeyHash,
        bytes32 mldsaPkHash
    );
    event InstitutionKeysUnbound(bytes32 indexed ownerGroup, bytes32 indexed nodeId);
    event GenesisHashRecorded(bytes32 genesisHash);
    event GovernorBound(address indexed governor);
    event GenesisHashSetByGovernance(bytes32 genesisHash);
    event InstitutionBarLifted(bytes32 indexed ownerGroup, bytes32 indexed evidenceId);
    event EquivocationSlashed(
        bytes32 indexed edKey, bytes32 indexed evidenceId, uint8 kind, uint256 tokenId, bytes32 ownerGroup,
        uint64 height, bool bondSlashed, bool sbtSuspended
    );
    event NodeRemoved(bytes32 indexed nodeId, uint256 indexed tokenId, bytes32 indexed instId);

    error ZeroAddress();
    // TOK1B BIND/SEAL INTERFACE (canonical, TOK-GEN-B 08:41Z): NotCeremonyDeployer, Sealed,
    // NotSealed, BindMissing, AlreadyBound, ZeroAddress.
    error AlreadyBound();
    error Sealed();
    error NotSealed();
    error BindMissing();
    error NotPaired(address target);
    error ExitPending(uint256 tokenId);
    error NoExitPending(uint256 tokenId);
    error ExitNotEffective(uint256 tokenId, uint64 effectiveAt);
    error NotCeremonyDeployer();
    error ZeroId();
    error NotKybAttestor();
    error InstitutionExists(bytes32 instId);
    error InstitutionNotActive(bytes32 instId);
    error NotInstitutionAdmin(bytes32 instId);
    error NotRegistrar(bytes32 instId);
    error NotTokenHolder(uint256 tokenId);
    error TokenNotLive(uint256 tokenId);
    error NotOffered(bytes32 instId, uint256 tokenId);
    error StaffAlreadyBound(uint256 tokenId, bytes32 boundInst);
    error NotStaff(uint256 tokenId, bytes32 instId);
    error StaffHasNodes(uint256 tokenId);
    error NodeKeyUsed(bytes32 nodeId);
    error NodeNotLive(bytes32 nodeId);
    error BadNodeSignature();
    error NotNodeController(bytes32 nodeId);
    error BadNodeClass(uint8 nodeClass);
    error NotSigningNode(bytes32 nodeId);
    error KeysAlreadyBound(uint256 tokenId);
    error KeysNotBound(uint256 tokenId);
    error KeyUsed(bytes32 keyHash);
    error BadKeyLength();
    error BadKeySignature();
    error InstitutionKeysAlreadyBound(bytes32 ownerGroup);
    error OwnerGroupSlashed(bytes32 ownerGroup);
    error TokenSlashed(uint256 tokenId);
    error UnknownKey(bytes32 edKey);
    error EvidenceUsed(bytes32 evidenceId);
    error GenesisNotRecorded();
    error UnlockBeforeEvidenceClock(uint256 tokenId, uint256 earliestFinalize);
    error PoolTimingUnsafe(uint64 unbondingSeconds, uint64 evidenceWindowSeconds);
    error GenesisAlreadyRecorded();
    error GenesisHashUnavailable();
    error EvidenceTooOld(uint64 epoch, uint256 acceptedUntil);
    error NotGovernanceProposal();
    error NotBarred(bytes32 ownerGroup);
    error WrongEvidence(bytes32 ownerGroup, bytes32 evidenceId);
    error InstitutionKeysNotBound(bytes32 ownerGroup);
    error NotOwnerGroupAdmin(bytes32 ownerGroup);

    constructor(address ceremonyDeployer_, IAttestorScopes attestors_) {
        if (ceremonyDeployer_ == address(0) || address(attestors_) == address(0)) revert ZeroAddress();
        ceremonyDeployer = InitialAdmin.check(ceremonyDeployer_); // never the CREATE2 factory
        attestors = attestors_;
    }

    /// @notice One-time bind of MemberSBT v2, which is also the freshness source: once, by the
    ///         ceremony deployer, before seal(), and only to an SBT whose slasher is this registry
    ///         (the ceremony binds the SBT side first). No block-number gate: the ceremony state is
    ///         dumped from a devnet that has already mined blocks.
    function bindMemberSbt(address sbt_) external {
        _onlyUnsealedDeployer();
        if (address(sbt) != address(0)) revert AlreadyBound();
        if (sbt_ == address(0)) revert ZeroAddress();
        if (IMemberSBTv2(sbt_).slasher() != address(this)) revert NotPaired(sbt_);
        sbt = IMemberSBTv2(sbt_);
        freshness = IAttestationFreshness(sbt_);
        emit MemberSbtBound(sbt_);
    }

    /// @notice One-time bind of NodeGrantPool: once, by the ceremony deployer, before seal(), and
    ///         only to a pool whose registry is this registry.
    function bindGrantPool(address pool_) external {
        _onlyUnsealedDeployer();
        if (address(grantPool) != address(0)) revert AlreadyBound();
        if (pool_ == address(0)) revert ZeroAddress();
        if (INodeGrantPool(pool_).registry() != address(this)) revert NotPaired(pool_);
        grantPool = INodeGrantPool(pool_);
        emit GrantPoolBound(pool_);
    }

    /// @notice One-time bind of the SbtGovernor: once, by the ceremony deployer, before seal(), and
    ///         only to a governor whose timelock and quorum are at least the generated
    ///         GOVERNANCE_TIMELOCK_SECONDS (14 days) and GOVERNANCE_QUORUM_BPS (20%), the bar-lift
    ///         terms of the overall lead's decision (owner-delegated, 2026-11-30).
    function bindGovernor(address governor_) external {
        _onlyUnsealedDeployer();
        if (address(governor) != address(0)) revert AlreadyBound();
        if (governor_ == address(0)) revert ZeroAddress();
        ISbtGovernorView g = ISbtGovernorView(governor_);
        if (g.timelockDelay() < E.GOVERNANCE_TIMELOCK_SECONDS || g.quorumBps() < E.GOVERNANCE_QUORUM_BPS) {
            revert NotPaired(governor_);
        }
        governor = g;
        emit GovernorBound(governor_);
    }

    /// @notice Ends the ceremony for this contract: only the deployer, only once every peer is
    ///         bound (else BindMissing). Afterwards no bind can run (Sealed), the deployer is never
    ///         consulted again, and only now do reads of the bound peers work (NotSealed before).
    function seal() external {
        if (msg.sender != ceremonyDeployer) revert NotCeremonyDeployer();
        if (isSealed) revert Sealed();
        if (address(sbt) == address(0) || address(grantPool) == address(0) || address(governor) == address(0)) {
            revert BindMissing();
        }
        // The bound pool's timing must keep every weighted vote's equivocation slashable for as
        // long as this registry accepts its evidence: U > W + EPOCH (chain#626 clock-epoch label,
        // TLA+ ClockEpochEvidence _unbond negative), and the pool's window is the registry's W.
        INodeGrantPool pool = INodeGrantPool(address(grantPool));
        uint64 u = pool.unbondingSeconds();
        uint64 w = pool.evidenceWindowSeconds();
        if (
            uint256(u) <= E.COMMITTEE_EVIDENCE_WINDOW_SECONDS + E.COMMITTEE_EPOCH_SECONDS
                || uint256(w) != E.COMMITTEE_EVIDENCE_WINDOW_SECONDS
        ) revert PoolTimingUnsafe(u, w);
        isSealed = true;
        emit RegistrySealed();
    }

    // ──────────────────────────────── exit (#547) ────────────────────────────────

    /// @notice The holder asks to leave. The token keeps its weight until exitEffectiveAt (the end
    ///         of the epoch after the current one), then anyone may finalize.
    function requestExit(uint256 tokenId) external {
        _onlyHolder(tokenId);
        if (_exits[tokenId].pending) revert ExitPending(tokenId);
        uint256 epoch = E.COMMITTEE_EPOCH_SECONDS;
        uint64 eff = uint64(((block.timestamp / epoch) + 2) * epoch);
        _exits[tokenId] = ExitRequest(eff, true);
        emit ExitRequested(tokenId, eff);
    }

    /// @notice Permissionless once exitEffectiveAt has passed: releases the bond to the pool's
    ///         unbonding clock (NodeGrantPool.release, INV-G2) when it is still active.
    ///         Genesis gate (lead decision 2026-12-08, REVIEWER-3 on #626/#548): no exit finalizes
    ///         while the genesis hash is unset (no evidence can land then), and a release never
    ///         starts an unlock (now + unbondingSeconds) before genesisHashSetAt + W + EPOCH, the
    ///         latest expiry of evidence for a vote cast before the hash was recorded (_requireFresh
    ///         clamps its window start to genesisHashSetAt). So self-stake unlocks no earlier than
    ///         max(T_exit + U, genesisHashSetAt + W + EPOCH). With the generated U > W + EPOCH the
    ///         second term never binds once the hash is recorded (seal() refuses a pool with
    ///         U <= W + EPOCH); the check is defense in depth. TLA+
    ///         specs/tla/tok1b/ClockEpochEvidence.tla (_nogate negative). Launch requirement: the
    ///         hash is recorded in blocks 1..256 (the TOK1B node does it by itself); if it is
    ///         missed, exits wait for the governance recovery (setGenesisHash).
    function finalizeExit(uint256 tokenId) external {
        ExitRequest memory x = _exits[tokenId];
        if (!x.pending) revert NoExitPending(tokenId);
        if (block.timestamp < x.effectiveAt) revert ExitNotEffective(tokenId, x.effectiveAt);
        if (genesisHash == bytes32(0)) revert GenesisNotRecorded();
        INodeGrantPool pool = _pool();
        bool released = pool.bondOf(tokenId) == BOND_ACTIVE;
        if (released) {
            uint256 clock = uint256(genesisHashSetAt) + E.COMMITTEE_EVIDENCE_WINDOW_SECONDS
                + E.COMMITTEE_EPOCH_SECONDS;
            uint256 u = pool.unbondingSeconds();
            if (block.timestamp + u < clock) revert UnlockBeforeEvidenceClock(tokenId, clock - u);
        }
        delete _exits[tokenId];
        if (released) pool.release(tokenId);
        emit ExitFinalized(tokenId, released);
    }

    // ───────────────────────────── institutions ─────────────────────────────

    /// @notice A KYB-scoped attestor registers an institution under its beneficial owner.
    function registerInstitution(bytes32 instId, bytes32 beneficialOwner, address admin) external {
        if (!attestors.hasScope(msg.sender, SCOPE_KYB_ORG)) revert NotKybAttestor();
        if (instId == bytes32(0) || beneficialOwner == bytes32(0)) revert ZeroId();
        if (admin == address(0)) revert ZeroAddress();
        if (institutions[instId].admin != address(0)) revert InstitutionExists(instId);
        institutions[instId] = Institution(beneficialOwner, admin, msg.sender, true, 0);
        if (_ownerIndexPlusOne[beneficialOwner] == 0) {
            _owners.push(beneficialOwner);
            _ownerIndexPlusOne[beneficialOwner] = _owners.length;
        }
        emit InstitutionRegistered(instId, beneficialOwner, admin, msg.sender);
    }

    /// @notice Owner-group merge from the KYB attestor (identity service P1-4 rule): when two
    ///         registrations turn out to share a beneficial owner, the registrar attestor moves
    ///         this institution to that owner group, so its nodes and staff count toward the
    ///         group's aggregate fleet, staff bound and cap. Only the attestor that registered the
    ///         institution, while it still holds KYB scope; another attestor cannot reassign it.
    function setInstitutionOwner(bytes32 instId, bytes32 ownerGroup) external {
        Institution storage inst = institutions[instId];
        if (inst.admin == address(0)) revert InstitutionNotActive(instId);
        if (msg.sender != inst.attestor || !attestors.hasScope(msg.sender, SCOPE_KYB_ORG)) revert NotKybAttestor();
        if (ownerGroup == bytes32(0)) revert ZeroId();
        bytes32 from = inst.beneficialOwner;
        if (from == ownerGroup) return;
        _retireInstKeysOn(from, instId); // A2C-13: the old group's key set may not sign for the new group
        if (_ownerIndexPlusOne[ownerGroup] == 0) {
            _owners.push(ownerGroup);
            _ownerIndexPlusOne[ownerGroup] = _owners.length;
        }
        if (inst.active && inst.nodes > 0) {
            ownerNodes[from] -= inst.nodes;
            ownerNodes[ownerGroup] += inst.nodes;
        }
        // Move this institution's staff entries to the new group (bounded by the old group's staff).
        uint256[] storage src = _ownerStaff[from];
        uint256[] storage dst = _ownerStaff[ownerGroup];
        uint256 i;
        while (i < src.length) {
            uint256 t = src[i];
            if (staffOf[t] != instId) {
                ++i;
                continue;
            }
            uint256 last = src[src.length - 1];
            src[i] = last;
            _staffIndexPlusOne[last] = i + 1;
            src.pop();
            dst.push(t);
            _staffIndexPlusOne[t] = dst.length;
        }
        inst.beneficialOwner = ownerGroup;
        emit InstitutionOwnerChanged(instId, from, ownerGroup);
    }

    /// @notice Permanent: its nodes and staff stop counting at once. By its registrar or its admin.
    function retireInstitution(bytes32 instId) external {
        Institution storage inst = institutions[instId];
        if (!inst.active) revert InstitutionNotActive(instId);
        if (msg.sender != inst.attestor && msg.sender != inst.admin) revert NotRegistrar(instId);
        inst.active = false;
        if (inst.nodes > 0) {
            ownerNodes[inst.beneficialOwner] -= inst.nodes;
            nActiveInstitutions -= 1;
        }
        _retireInstKeysOn(inst.beneficialOwner, instId); // A2C-13
        emit InstitutionRetired(instId);
    }

    /// @notice The institution admin offers a staff-operator binding; the holder must accept.
    function offerStaff(bytes32 instId, uint256 tokenId) external {
        Institution storage inst = _activeInst(instId);
        if (msg.sender != inst.admin) revert NotInstitutionAdmin(instId);
        staffOffered[instId][tokenId] = true;
        emit StaffOffered(instId, tokenId);
    }

    /// @notice The holder accepts. INV-W6: refused while the token is staff anywhere.
    function acceptStaff(bytes32 instId, uint256 tokenId) external {
        Institution storage inst = _activeInst(instId);
        _onlyHolder(tokenId);
        bytes32 bound = staffOf[tokenId];
        if (bound != bytes32(0)) revert StaffAlreadyBound(tokenId, bound);
        if (!staffOffered[instId][tokenId]) revert NotOffered(instId, tokenId);
        delete staffOffered[instId][tokenId];
        staffOf[tokenId] = instId;
        uint256[] storage list = _ownerStaff[inst.beneficialOwner];
        list.push(tokenId);
        _staffIndexPlusOne[tokenId] = list.length;
        emit StaffBound(instId, tokenId);
    }

    /// @notice By the holder or the institution admin, once the token operates none of its nodes.
    function releaseStaff(uint256 tokenId) external {
        bytes32 instId = staffOf[tokenId];
        if (instId == bytes32(0)) revert NotStaff(tokenId, instId);
        Institution storage inst = institutions[instId];
        if (msg.sender != inst.admin) _onlyHolder(tokenId);
        if (instNodesOf[tokenId] != 0) revert StaffHasNodes(tokenId);
        uint256[] storage list = _ownerStaff[inst.beneficialOwner];
        uint256 i = _staffIndexPlusOne[tokenId] - 1;
        uint256 last = list[list.length - 1];
        list[i] = last;
        _staffIndexPlusOne[last] = i + 1;
        list.pop();
        delete _staffIndexPlusOne[tokenId];
        delete staffOf[tokenId];
        emit StaffReleased(instId, tokenId);
    }

    // ───────────────────────────────── nodes ─────────────────────────────────

    /// @notice nodeId = keccak256("citrate/node-id/v1" || nodeKey), where nodeKey is a per-node
    ///         ed25519 key (never a device, peer, pairing or tailnet identity). The key proves
    ///         possession by signing the RegisterNode digest. instId = 0: the holder registers a
    ///         node on its own hardware. Otherwise the institution admin declares a node on its
    ///         hardware operated by one of its staff (A-3). nodeClass is declared: HomeDevice or
    ///         Server on own hardware, InstitutionalFleet on institution hardware.
    function registerNode(bytes32 nodeKey, bytes calldata sig, uint256 tokenId, bytes32 instId, uint8 nodeClass)
        external
        returns (bytes32 nodeId)
    {
        if (nodeClass >= NODE_CLASS_COUNT) revert BadNodeClass(nodeClass);
        if ((instId != bytes32(0)) != (nodeClass == uint8(NodeClass.InstitutionalFleet))) revert BadNodeClass(nodeClass);
        nodeId = nodeIdOf(nodeKey);
        if (nodeIdUsed[nodeId]) revert NodeKeyUsed(nodeId);
        if (!_sbt().isLive(tokenId)) revert TokenNotLive(tokenId);
        if (!_ed25519Verify(nodeKey, sig, abi.encodePacked(registerNodeDigest(tokenId, instId, nodeKey, nodeClass)))) {
            revert BadNodeSignature();
        }
        nodeIdUsed[nodeId] = true;
        if (instId == bytes32(0)) {
            _onlyHolder(tokenId);
            ownNodesOf[tokenId] += 1;
        } else {
            Institution storage inst = _activeInst(instId);
            if (msg.sender != inst.admin) revert NotInstitutionAdmin(instId);
            if (staffOf[tokenId] != instId) revert NotStaff(tokenId, instId);
            if (inst.nodes == 0) nActiveInstitutions += 1;
            inst.nodes += 1;
            ownerNodes[inst.beneficialOwner] += 1;
            instNodesOf[tokenId] += 1;
        }
        nodes[nodeId] = Node(tokenId, instId, NodeClass(nodeClass), true);
        _liveNodesByClass[nodeClass] += 1;
        if (!_tokenListed[tokenId]) {
            _tokenListed[tokenId] = true;
            _tokens.push(tokenId);
        }
        emit NodeRegistered(nodeId, tokenId, instId, NodeClass(nodeClass));
    }

    /// @notice By the operator's holder, or for an institution node also by its admin.
    function removeNode(bytes32 nodeId) external {
        Node storage n = nodes[nodeId];
        if (!n.live) revert NodeNotLive(nodeId);
        uint256 tokenId = n.tokenId;
        bytes32 instId = n.instId;
        if (instId == bytes32(0)) {
            if (!_isHolder(tokenId)) revert NotNodeController(nodeId);
            ownNodesOf[tokenId] -= 1;
            KeySet storage ks = _keys[tokenId];
            if (ks.live && ks.nodeId == nodeId) {
                ks.live = false;
                emit KeysUnbound(tokenId, nodeId);
            }
        } else {
            Institution storage inst = institutions[instId];
            if (msg.sender != inst.admin && !_isHolder(tokenId)) revert NotNodeController(nodeId);
            bytes32 g = _instKeyGroupOfNode[nodeId]; // the group whose set signs here (A2C-13)
            if (g != bytes32(0)) _unbindInstKeys(g);
            inst.nodes -= 1;
            if (inst.active) {
                ownerNodes[inst.beneficialOwner] -= 1;
                if (inst.nodes == 0) nActiveInstitutions -= 1;
            }
            instNodesOf[tokenId] -= 1;
        }
        n.live = false;
        _liveNodesByClass[uint8(n.nodeClass)] -= 1;
        emit NodeRemoved(nodeId, tokenId, instId);
    }

    // ──────────────────────────── consensus keys (C1-3) ────────────────────────────

    /// @notice The holder binds the token's one live key set to one of its own live nodes. The
    ///         ed25519 key, the VRF key and the ML-DSA-65 key each sign the ONE BindKeys digest
    ///         (checked here, through 0x0120, the P-256 verifier and 0x0123 with ctx
    ///         PQ_POP_CONTEXT); the digest names every key of the set, so the classical keys sign
    ///         the ML-DSA key hash and the ML-DSA key signs the classical keys (dual proof of
    ///         possession, C-5). The ML-DSA key binds in the same call, so no key set is ever live
    ///         without one (owner round 3 R3-2/R3-4: both signatures required from block 0). The
    ///         BLS proof of possession is stored and checked by every node in registry_sync,
    ///         because the Citrate EVM has no BLS12-381 precompile (a key set whose PoP fails
    ///         carries no consensus weight, INV-C4). Every key binds once, ever, to one holder
    ///         (INV-C5); institution key sets bind through bindInstitutionKeys.
    function bindKeys(
        uint256 tokenId,
        bytes32 nodeId,
        bytes32 edKey,
        bytes calldata edSig,
        uint256[4] calldata vrf, // x, y, r, s
        bytes calldata blsKey,
        bytes calldata blsPop,
        bytes calldata mldsaPk,
        bytes calldata mldsaPop
    ) external {
        _onlyHolder(tokenId);
        if (!_sbt().isLive(tokenId)) revert TokenNotLive(tokenId);
        Node storage n = nodes[nodeId];
        if (!n.live || n.tokenId != tokenId || n.instId != bytes32(0)) revert NotSigningNode(nodeId);
        if (tokenSlashed[tokenId]) revert TokenSlashed(tokenId);
        KeySet storage ks = _keys[tokenId];
        if (ks.live) revert KeysAlreadyBound(tokenId);
        (bytes32 vrfHash, bytes32 blsHash, bytes32 pqHash) = _keyHashes(vrf, blsKey, blsPop, mldsaPk, mldsaPop);
        bytes32 digest = bindKeysDigest(tokenId, nodeId, edKey, vrfHash, blsHash, pqHash, bindNonce[tokenId]);
        _burnAndVerify(digest, edKey, edSig, vrf, vrfHash, mldsaPk, mldsaPop, pqHash);
        bindNonce[tokenId] += 1;
        _keyHolder[edKey] = KeyHolder(KEY_TOKEN, tokenId, bytes32(0));
        _store(ks, nodeId, edKey, vrf, blsKey, blsPop, mldsaPk, pqHash);
        emit KeysBound(tokenId, nodeId, edKey, vrfHash, blsHash, pqHash);
    }

    /// @notice The holder retires the live key set (rotation: bind a fresh set afterwards; the old
    ///         keys stay burned). Removing the signing node also retires it.
    function unbindKeys(uint256 tokenId) external {
        _onlyHolder(tokenId);
        KeySet storage ks = _keys[tokenId];
        if (!ks.live) revert KeysNotBound(tokenId);
        ks.live = false;
        emit KeysUnbound(tokenId, ks.nodeId);
    }

    function bindKeysDigest(
        uint256 tokenId,
        bytes32 nodeId,
        bytes32 edKey,
        bytes32 vrfKeyHash,
        bytes32 blsKeyHash,
        bytes32 mldsaPkHash,
        uint256 nonce
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                BIND_KEYS_TYPEHASH,
                block.chainid,
                address(this),
                tokenId,
                nodeId,
                edKey,
                vrfKeyHash,
                blsKeyHash,
                mldsaPkHash,
                nonce
            )
        );
    }

    function keySetOf(uint256 tokenId) external view returns (KeySet memory) {
        return _keys[tokenId];
    }

    /// @notice The full ML-DSA-65 key bound with `edKey` (empty for a key never bound). The node's
    ///         registry_sync reads keySetOf(t).edKey, then this, and checks keccak256 against
    ///         keySetOf(t).mldsaPkHash (ADR_CONSENSUS_PQ 4.2).
    function mldsaPubKeyOf(bytes32 edKey) external view returns (bytes memory) {
        return _mldsaPkOf[edKey];
    }

    /// @notice The admin of an active institution in ownerGroup binds the group's one institution
    ///         key set to a live node on that institution's hardware. Same rules as bindKeys: the
    ///         ed25519 and VRF keys sign the digest, the BLS PoP is checked by every node (INV-C4),
    ///         every key binds once, ever, across token and institution key sets (INV-C5), so a staff
    ///         key can never cast institution weight and an institution key never individual weight.
    function bindInstitutionKeys(
        bytes32 ownerGroup,
        bytes32 nodeId,
        bytes32 edKey,
        bytes calldata edSig,
        uint256[4] calldata vrf, // x, y, r, s
        bytes calldata blsKey,
        bytes calldata blsPop,
        bytes calldata mldsaPk,
        bytes calldata mldsaPop
    ) external {
        Node storage n = nodes[nodeId];
        if (!n.live || n.instId == bytes32(0)) revert NotSigningNode(nodeId);
        Institution storage inst = institutions[n.instId];
        if (!inst.active || inst.beneficialOwner != ownerGroup) revert NotSigningNode(nodeId);
        if (msg.sender != inst.admin) revert NotOwnerGroupAdmin(ownerGroup);
        if (institutionSlashed[ownerGroup]) revert OwnerGroupSlashed(ownerGroup);
        KeySet storage ks = _instKeys[ownerGroup];
        if (ks.live) revert InstitutionKeysAlreadyBound(ownerGroup);
        (bytes32 vrfHash, bytes32 blsHash, bytes32 pqHash) = _keyHashes(vrf, blsKey, blsPop, mldsaPk, mldsaPop);
        bytes32 digest = bindInstitutionKeysDigest(
            ownerGroup, nodeId, edKey, vrfHash, blsHash, pqHash, institutionBindNonce[ownerGroup]
        );
        _burnAndVerify(digest, edKey, edSig, vrf, vrfHash, mldsaPk, mldsaPop, pqHash);
        institutionBindNonce[ownerGroup] += 1;
        _keyHolder[edKey] = KeyHolder(KEY_INSTITUTION, 0, ownerGroup);
        _store(ks, nodeId, edKey, vrf, blsKey, blsPop, mldsaPk, pqHash);
        _instKeyGroupOfNode[nodeId] = ownerGroup;
        emit InstitutionKeysBound(ownerGroup, nodeId, edKey, vrfHash, blsHash, pqHash);
    }

    /// @notice Rotation by the admin of the institution that hosts the signing node, active or
    ///         retired (A2C-13: a group whose institutions all retired can still retire its set).
    ///         The old ed25519 and VRF keys stay burned.
    function unbindInstitutionKeys(bytes32 ownerGroup) external {
        KeySet storage ks = _instKeys[ownerGroup];
        if (!ks.live) revert InstitutionKeysNotBound(ownerGroup);
        if (msg.sender != institutions[nodes[ks.nodeId].instId].admin) revert NotOwnerGroupAdmin(ownerGroup);
        _unbindInstKeys(ownerGroup);
    }

    // ─────────────────────── equivocation (C2-4 library, #547) ───────────────────────

    /// @notice Permissionless, once, on the live chain after the seal, within the first 256 blocks:
    ///         records blockhash(0), the genesis hash the checkpoint votes name. The genesis hash
    ///         commits to the block-0 state, so it can never be written in the ceremony: the
    ///         builder / GenesisCheck must assert genesisHash() == 0 in the block-0 alloc (a value
    ///         recorded on the ceremony devnet would be that devnet's hash). If the 256-block
    ///         window is missed, setGenesisHash is the governance-only recovery (TOK-REV-9 on #548).
    function recordGenesisHash() external {
        if (!isSealed) revert NotSealed();
        if (genesisHash != bytes32(0)) revert GenesisAlreadyRecorded();
        bytes32 h = blockhash(0);
        if (h == bytes32(0)) revert GenesisHashUnavailable();
        genesisHash = h;
        genesisHashSetAt = uint64(block.timestamp);
        emit GenesisHashRecorded(h);
    }

    /// @notice Anyone submits two checkpoint votes by one bound validator key at one height for two
    ///         blocks, each carrying BOTH signatures of the key set: Ed25519 (`sigA`/`sigB`) and
    ///         ML-DSA-65 under the set's ML-DSA key (`pqSigA`/`pqSigB`, ctx
    ///         "citrate-consensus/v1/vote", over the same 173-byte vote). Either one failing reverts
    ///         BadSignature, so an attacker who breaks one scheme cannot frame and slash an honest
    ///         validator (EquivocationEvidence.verifyDual, ADR_CONSENSUS_PQ 4.2; TLA+
    ///         specs/tla/tok1b/DualEvidenceSeal.tla). A token key: its key set is retired, the bond is
    ///         slashed through NodeGrantPool.slash (self stake burned, grant back to the pool,
    ///         identity barred, INV-C3/G3/G5) and the SBT is suspended through MemberSBTv2.suspend.
    ///         An institution key: the group's key set is retired and the group may not bind again.
    ///         Keys stay attributed after rotation, so late evidence still lands.
    function submitEquivocation(
        bytes32 edKey,
        bytes calldata voteA,
        bytes calldata sigA,
        bytes calldata pqSigA,
        bytes calldata voteB,
        bytes calldata sigB,
        bytes calldata pqSigB
    ) external {
        bytes32 gh = genesisHash;
        if (gh == bytes32(0)) revert GenesisNotRecorded();
        KeyHolder memory h = _keyHolder[edKey];
        if (h.kind == KEY_NONE) revert UnknownKey(edKey);
        (uint64 height, bytes32 evidenceId) = EquivocationEvidence.verifyDual(
            edKey, _mldsaPkOf[edKey], voteA, sigA, pqSigA, voteB, sigB, pqSigB, block.chainid, gh
        );
        _requireFresh(voteA, voteB);
        if (usedEvidence[evidenceId]) revert EvidenceUsed(evidenceId);
        usedEvidence[evidenceId] = true;
        bool bondSlashed = false;
        bool suspended = false;
        if (h.kind == KEY_TOKEN) {
            uint256 t = h.tokenId;
            if (tokenSlashed[t]) revert TokenSlashed(t);
            tokenSlashed[t] = true;
            KeySet storage ks = _keys[t];
            if (ks.live) {
                ks.live = false;
                emit KeysUnbound(t, ks.nodeId);
            }
            INodeGrantPool pool = _pool();
            uint8 status = pool.bondOf(t);
            if (status == BOND_ACTIVE || status == BOND_UNBONDING || status == BOND_EXITED) {
                pool.slash(t, evidenceId);
                bondSlashed = true;
            }
            // Suspend from Active OR Lapsed (TOK-REV-9 on #548): a lapse, which the holder can
            // trigger, never evades the suspension (#530 A2C-02).
            IMemberSBTv2 m = _sbt();
            uint8 st = m.statusOf(t);
            if (st == SBT_ACTIVE || st == SBT_LAPSED) {
                m.suspend(t);
                suspended = true;
            }
        } else {
            if (institutionSlashed[h.ownerGroup]) revert OwnerGroupSlashed(h.ownerGroup);
            institutionSlashed[h.ownerGroup] = true;
            institutionBarEvidence[h.ownerGroup] = evidenceId;
            if (_instKeys[h.ownerGroup].live) _unbindInstKeys(h.ownerGroup);
        }
        emit EquivocationSlashed(edKey, evidenceId, h.kind, h.tokenId, h.ownerGroup, height, bondSlashed, suspended);
    }

    /// @notice Recovery when recordGenesisHash was missed: ONLY the bound SbtGovernor executing a
    ///         passed Parameter- or Attestor-class proposal (sealed ballot, 14-day timelock, 20%
    ///         quorum), only while the hash is unset, never zero.
    function setGenesisHash(bytes32 h) external {
        ISbtGovernorView g = governor;
        if (msg.sender != address(g) || address(g) == address(0)) revert NotGovernanceProposal();
        if (!g.isExecuting(1) && !g.isExecuting(2)) revert NotGovernanceProposal();
        if (genesisHash != bytes32(0)) revert GenesisAlreadyRecorded();
        if (h == bytes32(0)) revert ZeroId();
        genesisHash = h;
        genesisHashSetAt = uint64(block.timestamp);
        emit GenesisHashSetByGovernance(h);
    }

    /// @notice Lifts an institution group's equivocation bar. ONLY by the bound SbtGovernor while it
    ///         executes a passed Parameter- or Attestor-class proposal (sealed ballot; the governor's
    ///         14-day timelock and 20% quorum, checked at bind), naming the group and citing the
    ///         evidence record that barred it. Never automatic, never by time; nothing is restored:
    ///         the group binds a NEW key set (its old keys stay burned), and a token's slash
    ///         (tokenSlashed, the burned self stake) has no lift path at all. Overall lead's decision
    ///         (owner-delegated), 2026-11-30.
    function liftInstitutionBar(bytes32 ownerGroup, bytes32 evidenceId) external {
        ISbtGovernorView g = governor;
        if (msg.sender != address(g) || address(g) == address(0)) revert NotGovernanceProposal();
        if (!g.isExecuting(1) && !g.isExecuting(2)) revert NotGovernanceProposal();
        if (!institutionSlashed[ownerGroup]) revert NotBarred(ownerGroup);
        if (institutionBarEvidence[ownerGroup] != evidenceId) revert WrongEvidence(ownerGroup, evidenceId);
        institutionSlashed[ownerGroup] = false;
        delete institutionBarEvidence[ownerGroup];
        emit InstitutionBarLifted(ownerGroup, evidenceId);
    }

    /// Evidence-age limit at the registry (defense in depth beside #547's verifier).
    /// Epoch convention (TOK1B lead decision, owner-confirmed 2026-11-30, TOK-REV-10 P1 on #548;
    /// owner decision 2026-12-07 option B, chain#626): on the TOK1B profile a checkpoint vote's epoch
    /// is floor(T / COMMITTEE_EPOCH_SECONDS), the one-hour epochs of the economics spec (H.3), where
    /// T is the header timestamp of the block whose validator snapshot governs the vote's height
    /// (the genesis block for the genesis set): at most one snapshot period before the vote, so the
    /// window can close up to that period early. r1005-r1007 votes, which carry a snapshot height,
    /// never reach this registry. Evidence is accepted until the generated COMMITTEE_EVIDENCE_WINDOW_SECONDS (14 days)
    /// after the LATER of the end of the later vote's epoch and genesisHashSetAt, so a late
    /// governance recovery of the genesis hash leaves early equivocations slashable (TOK-REV-10 P2).
    function _requireFresh(bytes calldata voteA, bytes calldata voteB) private view {
        uint64 ea = EquivocationEvidence.parse(voteA).epoch;
        uint64 eb = EquivocationEvidence.parse(voteB).epoch;
        uint64 e = ea > eb ? ea : eb;
        uint256 start = (uint256(e) + 1) * E.COMMITTEE_EPOCH_SECONDS;
        uint256 setAt = genesisHashSetAt;
        if (setAt > start) start = setAt;
        uint256 until = start + E.COMMITTEE_EVIDENCE_WINDOW_SECONDS;
        if (block.timestamp > until) revert EvidenceTooOld(e, until);
    }

    function bindInstitutionKeysDigest(
        bytes32 ownerGroup,
        bytes32 nodeId,
        bytes32 edKey,
        bytes32 vrfKeyHash,
        bytes32 blsKeyHash,
        bytes32 mldsaPkHash,
        uint256 nonce
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                BIND_INSTITUTION_KEYS_TYPEHASH,
                block.chainid,
                address(this),
                ownerGroup,
                nodeId,
                edKey,
                vrfKeyHash,
                blsKeyHash,
                mldsaPkHash,
                nonce
            )
        );
    }

    function institutionKeySetOf(bytes32 ownerGroup) external view returns (KeySet memory) {
        return _instKeys[ownerGroup];
    }

    /// @notice What a validator key may cast: a token's individual weight or an owner group's
    ///         institution weight, never both (KEY_NONE for an unknown key). The node weighs a
    ///         vote by this: individualWeight(tokenId), or the group's ownerWeightQ from
    ///         computeWeights, and only while the key set is live.
    function keyHolderOf(bytes32 edKey) external view returns (KeyHolder memory) {
        return _keyHolder[edKey];
    }

    // ───────────────────────────────── views ─────────────────────────────────

    function nodeIdOf(bytes32 nodeKey) public pure returns (bytes32) {
        return keccak256(abi.encodePacked("citrate/node-id/v1", nodeKey));
    }

    function registerNodeDigest(uint256 tokenId, bytes32 instId, bytes32 nodeKey, uint8 nodeClass)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(REGISTER_NODE_TYPEHASH, block.chainid, address(this), tokenId, instId, nodeKey, nodeClass)
        );
    }

    /// @notice Live nodes of one declared class (energy accounting; no weight effect).
    function liveNodesByClass(uint8 nodeClass) external view returns (uint256) {
        if (nodeClass >= NODE_CLASS_COUNT) revert BadNodeClass(nodeClass);
        return _liveNodesByClass[nodeClass];
    }

    /// @notice Spec Attested(K): live and a fresh non-revocation re-proof (INV-W1, INV-I7), with the
    ///         same strict comparison as MemberSBTv2.attestationStatus (A2C-22).
    function isAttested(uint256 tokenId) public view returns (bool) {
        return _sbt().isLive(tokenId) && block.timestamp < freshness.attestedUntil(tokenId);
    }

    /// @notice Individual weight in Q16.16 (spec SpecInd). Stake is NodeGrantPool.stakeOf (granted +
    ///         self stake of an ACTIVE bond, 0 otherwise) and s_min is NodeGrantPool.minStake. A token
    ///         without an Active bond weighs 0. Holder-tier stake plays no part (INV-F2). An exit past
    ///         its effective time weighs 0.
    function individualWeight(uint256 tokenId) public view returns (uint256) {
        if (ownNodesOf[tokenId] == 0 || !isAttested(tokenId)) return 0;
        ExitRequest memory x = _exits[tokenId];
        if (x.pending && block.timestamp >= x.effectiveAt) return 0;
        INodeGrantPool pool = _pool();
        uint256 st = pool.stakeOf(tokenId);
        if (st == 0) return 0;
        return M.stakeFactorQ(st, pool.minStake());
    }

    /// @notice Spec Staff(i) membership: attested and operating a live node on an active institution.
    function isCountedStaff(uint256 tokenId) public view returns (bool) {
        bytes32 instId = staffOf[tokenId];
        return instId != bytes32(0) && institutions[instId].active && instNodesOf[tokenId] > 0 && isAttested(tokenId);
    }

    /// @notice S_O: distinct counted staff across every institution of the owner.
    function ownerStaffCount(bytes32 owner) public view returns (uint256 s) {
        uint256[] storage list = _ownerStaff[owner];
        for (uint256 i; i < list.length; ++i) {
            if (isCountedStaff(list[i])) ++s;
        }
    }

    /// @notice Raw institution weight of a beneficial owner on its aggregate (spec OwnerRawSpec).
    function ownerRaw(bytes32 owner) public view returns (uint256) {
        return M.ownerRawQ(ownerNodes[owner], ownerStaffCount(owner));
    }

    function tokenCount() external view returns (uint256) {
        return _tokens.length;
    }

    function ownerCount() external view returns (uint256) {
        return _owners.length;
    }

    /// @notice Page of tokens with their individual weight, for registry_sync (C1-2).
    function tokenSnapshot(uint256 cursor, uint256 limit)
        external
        view
        returns (uint256[] memory ids, uint256[] memory indQ, uint256 next)
    {
        uint256 end = _pageEnd(cursor, limit, _tokens.length);
        uint256 len = end > cursor ? end - cursor : 0;
        ids = new uint256[](len);
        indQ = new uint256[](len);
        for (uint256 i; i < len; ++i) {
            uint256 t = _tokens[cursor + i];
            ids[i] = t;
            indQ[i] = castableIndividualWeight(t);
        }
        next = end;
    }

    /// @notice Page of beneficial owners with raw weight and counted staff, for registry_sync (C1-2).
    function ownerSnapshot(uint256 cursor, uint256 limit)
        external
        view
        returns (bytes32[] memory owners, uint256[] memory rawQ, uint256[] memory staff, uint256 next)
    {
        uint256 end = _pageEnd(cursor, limit, _owners.length);
        uint256 len = end > cursor ? end - cursor : 0;
        owners = new bytes32[](len);
        rawQ = new uint256[](len);
        staff = new uint256[](len);
        for (uint256 i; i < len; ++i) {
            bytes32 o = _owners[cursor + i];
            owners[i] = o;
            staff[i] = ownerStaffCount(o);
            rawQ[i] = _instKeysCastable(o) ? M.ownerRawQ(ownerNodes[o], staff[i]) : 0;
        }
        next = end;
    }

    /// @notice Weight a token can cast (A2C-14): its individual weight while it has a live key set,
    ///         else 0, so uncastable weight never enters W or the caps. The node additionally gives 0
    ///         to a set whose BLS PoP fails or whose BLS key an earlier live set holds (A2C-01).
    function castableIndividualWeight(uint256 tokenId) public view returns (uint256) {
        return _keys[tokenId].live ? individualWeight(tokenId) : 0;
    }

    /// @notice Raw institution weight an owner group can cast: only with a live institution key set.
    function castableOwnerRaw(bytes32 owner) public view returns (uint256) {
        return _instKeysCastable(owner) ? ownerRaw(owner) : 0;
    }

    /// @notice Reference computation of every weight (gate g4-registry), over castable weight only.
    ///         A token's weight is its
    ///         individual weight only. Institution weight is reported per beneficial owner and is
    ///         never added to a person's token (planset 02 s3.2, BDD 04 F3, INV-W5); which key casts
    ///         it is decided with the key binding (C1-3).
    function computeWeights()
        external
        view
        returns (
            uint256[] memory tokenIds,
            uint256[] memory individualQ,
            bytes32[] memory owners,
            uint256[] memory ownerWeightQ,
            uint256 wIndQ,
            uint256 wInstQ
        )
    {
        uint256 nt = _tokens.length;
        tokenIds = new uint256[](nt);
        individualQ = new uint256[](nt);
        for (uint256 i; i < nt; ++i) {
            tokenIds[i] = _tokens[i];
            individualQ[i] = castableIndividualWeight(_tokens[i]);
            wIndQ += individualQ[i];
        }
        uint256 no = _owners.length;
        owners = _owners;
        uint256[] memory raw = new uint256[](no);
        for (uint256 j; j < no; ++j) {
            raw[j] = castableOwnerRaw(_owners[j]);
        }
        ownerWeightQ = M.capAndScale(wIndQ, nActiveInstitutions, raw);
        for (uint256 j; j < no; ++j) wInstQ += ownerWeightQ[j];
    }

    /// @notice When a pending exit takes effect (0 if none).
    function exitEffectiveAt(uint256 tokenId) external view returns (uint64) {
        return _exits[tokenId].effectiveAt;
    }

    // ─────────────────────────────── internals ───────────────────────────────

    function _sbt() internal view returns (IMemberSBTv2 s) {
        if (!isSealed) revert NotSealed(); // nothing that depends on a bound peer works before the seal
        s = sbt;
    }

    function _pool() internal view returns (INodeGrantPool p) {
        if (!isSealed) revert NotSealed();
        p = grantPool;
    }

    function _onlyUnsealedDeployer() private view {
        if (msg.sender != ceremonyDeployer) revert NotCeremonyDeployer();
        if (isSealed) revert Sealed();
    }

    function _activeInst(bytes32 instId) private view returns (Institution storage inst) {
        inst = institutions[instId];
        if (!inst.active) revert InstitutionNotActive(instId);
    }

    function _isHolder(uint256 tokenId) private view returns (bool) {
        try _sbt().ownerOf(tokenId) returns (address holder) {
            return holder == msg.sender;
        } catch {
            return false;
        }
    }

    function _onlyHolder(uint256 tokenId) private view {
        if (!_isHolder(tokenId)) revert NotTokenHolder(tokenId);
    }

    function _keyHashes(
        uint256[4] calldata vrf,
        bytes calldata blsKey,
        bytes calldata blsPop,
        bytes calldata mldsaPk,
        bytes calldata mldsaPop
    ) private pure returns (bytes32 vrfHash, bytes32 blsHash, bytes32 pqHash) {
        if (
            blsKey.length != BLS_PUBKEY_LEN || blsPop.length != BLS_POP_LEN || mldsaPk.length != MLDSA_PUBKEY_LEN
                || mldsaPop.length != MLDSA_SIG_LEN
        ) revert BadKeyLength();
        vrfHash = keccak256(abi.encode(vrf[0], vrf[1]));
        blsHash = keccak256(blsKey);
        pqHash = keccak256(mldsaPk);
    }

    /// One namespace for token and institution key sets: an ed25519, VRF or ML-DSA-65 key binds
    /// once, ever, to one holder. All three are proven on chain by their signatures over the one
    /// digest before anything is kept (the ML-DSA key through 0x0123, so burning it cannot be
    /// squatted). The BLS key is NOT burned on chain (A2C-01): its PoP can only be checked by the
    /// node, so a burn would let anyone squat a victim's public BLS key with a garbage PoP. The
    /// node keeps the earliest live set (bindSeq) whose PoP verifies for each BLS key and gives
    /// the rest weight 0.
    function _burnAndVerify(
        bytes32 digest,
        bytes32 edKey,
        bytes calldata edSig,
        uint256[4] calldata vrf,
        bytes32 vrfHash,
        bytes calldata mldsaPk,
        bytes calldata mldsaPop,
        bytes32 pqHash
    ) private {
        _useKey(keccak256(abi.encode("ed25519", edKey)));
        _useKey(keccak256(abi.encode("vrf-p256", vrfHash)));
        _useKey(keccak256(abi.encode("mldsa65", pqHash)));
        if (!_ed25519Verify(edKey, edSig, abi.encodePacked(digest))) revert BadKeySignature();
        if (!P256.verifySignature(digest, vrf[2], vrf[3], vrf[0], vrf[1])) revert BadKeySignature();
        if (!EquivocationEvidence.mldsaVerify(mldsaPk, mldsaPop, PQ_POP_CONTEXT, abi.encodePacked(digest))) {
            revert BadKeySignature();
        }
    }

    function _store(
        KeySet storage ks,
        bytes32 nodeId,
        bytes32 edKey,
        uint256[4] calldata vrf,
        bytes calldata blsKey,
        bytes calldata blsPop,
        bytes calldata mldsaPk,
        bytes32 pqHash
    ) private {
        ks.nodeId = nodeId;
        ks.edKey = edKey;
        ks.vrfX = vrf[0];
        ks.vrfY = vrf[1];
        ks.blsKey = blsKey;
        ks.blsPop = blsPop;
        ks.bindSeq = ++_bindSeq;
        ks.live = true;
        ks.mldsaPkHash = pqHash;
        _mldsaPkOf[edKey] = mldsaPk;
    }

    function _instKeysCastable(bytes32 owner) private view returns (bool) {
        return _instKeys[owner].live && !institutionSlashed[owner];
    }

    function _unbindInstKeys(bytes32 group) private {
        KeySet storage ks = _instKeys[group];
        ks.live = false;
        delete _instKeyGroupOfNode[ks.nodeId];
        emit InstitutionKeysUnbound(group, ks.nodeId);
    }

    /// Retire `group`'s institution key set when its signing node sits on `instId`.
    function _retireInstKeysOn(bytes32 group, bytes32 instId) private {
        KeySet storage ks = _instKeys[group];
        if (ks.live && nodes[ks.nodeId].instId == instId) _unbindInstKeys(group);
    }

    function _useKey(bytes32 h) private {
        if (consensusKeyUsed[h]) revert KeyUsed(h);
        consensusKeyUsed[h] = true;
    }

    function _pageEnd(uint256 cursor, uint256 limit, uint256 total) private pure returns (uint256) {
        if (cursor >= total) return cursor;
        uint256 room = total - cursor;
        return cursor + (limit < room ? limit : room);
    }

    function _ed25519Verify(bytes32 pubkey, bytes calldata sig, bytes memory message) private view returns (bool) {
        if (sig.length != 64) return false;
        // sig is exactly 64 bytes, passed as two words so only `message` is dynamic.
        (bool ok, bytes memory out) =
            ED25519_VERIFY.staticcall(abi.encodePacked(pubkey, bytes32(sig[0:32]), bytes32(sig[32:64]), message));
        if (!ok || out.length != 32) return false;
        return abi.decode(out, (uint256)) == 1;
    }
}
