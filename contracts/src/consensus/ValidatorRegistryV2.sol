// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {WeightMath as M} from "./WeightMath.sol";
import {SaltEconomics as E} from "../lib/SaltEconomics.sol";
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
    function suspend(uint256 tokenId) external;
}

/// @notice NodeGrantPool (TOK1B E2-1, chain#528, interface X8 amendment 8): the registry reads the
///         bond and, as the pool's `registry`, releases it at exit and slashes it on evidence.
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

    /// @notice The 0x0120 ed25519-verify precompile: input pubkey(32) || sig(64) || message, output 1 if valid.
    address public constant ED25519_VERIFY = address(0x0120);

    uint8 internal constant BOND_ACTIVE = 1;
    uint8 internal constant BOND_UNBONDING = 2;
    uint8 internal constant BOND_EXITED = 3;

    /// @notice MemberSBT v2 (also the freshness source) and NodeGrantPool are bound once each by the
    ///         ceremony deployer, then the registry is sealed (BLOCK-0 DEPLOY METHOD): both peers name
    ///         this registry (slasher, registry), so no constructor here takes theirs (A2C-12).
    IMemberSBTv2 public sbt;
    IAttestationFreshness public freshness;
    INodeGrantPool public grantPool;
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

    /// @notice Ends the ceremony for this contract: only the deployer, only once both peers are
    ///         bound (else BindMissing). Afterwards no bind can run (Sealed), the deployer is never
    ///         consulted again, and only now do reads of the bound peers work (NotSealed before).
    function seal() external {
        if (msg.sender != ceremonyDeployer) revert NotCeremonyDeployer();
        if (isSealed) revert Sealed();
        if (address(sbt) == address(0) || address(grantPool) == address(0)) revert BindMissing();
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
    function finalizeExit(uint256 tokenId) external {
        ExitRequest memory x = _exits[tokenId];
        if (!x.pending) revert NoExitPending(tokenId);
        if (block.timestamp < x.effectiveAt) revert ExitNotEffective(tokenId, x.effectiveAt);
        delete _exits[tokenId];
        INodeGrantPool pool = _pool();
        bool released = pool.bondOf(tokenId) == BOND_ACTIVE;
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
        } else {
            Institution storage inst = institutions[instId];
            if (msg.sender != inst.admin && !_isHolder(tokenId)) revert NotNodeController(nodeId);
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
            indQ[i] = individualWeight(t);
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
            rawQ[i] = M.ownerRawQ(ownerNodes[o], staff[i]);
        }
        next = end;
    }

    /// @notice Reference computation of every weight (gate g4-registry). A token's weight is its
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
            individualQ[i] = individualWeight(_tokens[i]);
            wIndQ += individualQ[i];
        }
        uint256 no = _owners.length;
        owners = _owners;
        uint256[] memory raw = new uint256[](no);
        for (uint256 j; j < no; ++j) {
            raw[j] = ownerRaw(_owners[j]);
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
