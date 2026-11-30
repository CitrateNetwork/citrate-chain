// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {WeightMath as M} from "./WeightMath.sol";
import {P256} from "../aa/lib/webauthn/P256.sol";

/// @notice MemberSBT v2 (TOK1B I3-3, interface X5): the membership token K.
interface IMemberSBTv2View {
    /// @dev Reverts when K is not minted or revoked.
    function ownerOf(uint256 tokenId) external view returns (address);
    /// @dev Minted, not quarantined, not revoked.
    function isLive(uint256 tokenId) external view returns (bool);
}

/// @notice Non-revocation re-proof record (TOK1B I3-8, interface X7 amendment 1).
interface IAttestationFreshness {
    /// @dev Time of the last accepted non-revocation re-proof plus d (30 days); 0 if none.
    function attestedUntil(uint256 tokenId) external view returns (uint64);
}

/// @notice Granted plus self stake bonded to a token (TOK1B E2-1 NodeGrantPool, interface X8).
interface IValidatorStake {
    function stakeOf(uint256 tokenId) external view returns (uint256);
    /// @dev s_min, the grant size: stake s_min gives weight 1.
    function minStake() external view returns (uint256);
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
///         freshness are read from their contracts at view time (data sources: the X5 MemberSBT
///         v2 and AttestorRegistry, the I3-8 re-proof record, the X8 stake contract).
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

    bytes32 public constant BIND_KEYS_TYPEHASH = keccak256(
        "BindKeys(uint256 chainId,address registry,uint256 tokenId,bytes32 nodeId,bytes32 edKey,bytes32 vrfKeyHash,bytes32 blsKeyHash,uint256 nonce)"
    );
    bytes32 public constant BIND_INSTITUTION_KEYS_TYPEHASH = keccak256(
        "BindInstitutionKeys(uint256 chainId,address registry,bytes32 ownerGroup,bytes32 nodeId,bytes32 edKey,bytes32 vrfKeyHash,bytes32 blsKeyHash,uint256 nonce)"
    );
    uint256 public constant BLS_PUBKEY_LEN = 48; // BLS12-381 min-pk, G1 compressed
    uint256 public constant BLS_POP_LEN = 96; // G2 compressed, IETF BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_

    /// @notice The 0x0120 ed25519-verify precompile: input pubkey(32) || sig(64) || message, output 1 if valid.
    address public constant ED25519_VERIFY = address(0x0120);

    /// @notice MemberSBT v2, bound once in block 0 by the ceremony deployer (MemberSBT v2 also
    ///         needs this registry's address, so neither can take the other at construction).
    IMemberSBTv2View public sbt;
    address public immutable ceremonyDeployer;
    IAttestationFreshness public immutable freshness;
    IValidatorStake public immutable stake;
    IAttestorScopes public immutable attestors;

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
        bool live;
    }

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

    event MemberSbtBound(address indexed sbt);
    event InstitutionRegistered(bytes32 indexed instId, bytes32 indexed beneficialOwner, address admin, address attestor);
    event InstitutionRetired(bytes32 indexed instId);
    event InstitutionOwnerChanged(bytes32 indexed instId, bytes32 indexed fromOwner, bytes32 indexed toOwner);
    event StaffOffered(bytes32 indexed instId, uint256 indexed tokenId);
    event StaffBound(bytes32 indexed instId, uint256 indexed tokenId);
    event StaffReleased(bytes32 indexed instId, uint256 indexed tokenId);
    event NodeRegistered(bytes32 indexed nodeId, uint256 indexed tokenId, bytes32 indexed instId, NodeClass nodeClass);
    event KeysBound(
        uint256 indexed tokenId, bytes32 indexed nodeId, bytes32 edKey, bytes32 vrfKeyHash, bytes32 blsKeyHash
    );
    event KeysUnbound(uint256 indexed tokenId, bytes32 indexed nodeId);
    event InstitutionKeysBound(
        bytes32 indexed ownerGroup, bytes32 indexed nodeId, bytes32 edKey, bytes32 vrfKeyHash, bytes32 blsKeyHash
    );
    event InstitutionKeysUnbound(bytes32 indexed ownerGroup, bytes32 indexed nodeId);
    event NodeRemoved(bytes32 indexed nodeId, uint256 indexed tokenId, bytes32 indexed instId);

    error ZeroAddress();
    error SbtAlreadyBound();
    error SbtNotBound();
    error NotCeremonyDeployer();
    error NotBlockZero();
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
    error InstitutionKeysNotBound(bytes32 ownerGroup);
    error NotOwnerGroupAdmin(bytes32 ownerGroup);

    constructor(
        address ceremonyDeployer_,
        IAttestationFreshness freshness_,
        IValidatorStake stake_,
        IAttestorScopes attestors_
    ) {
        if (
            ceremonyDeployer_ == address(0) || address(freshness_) == address(0) || address(stake_) == address(0)
                || address(attestors_) == address(0)
        ) revert ZeroAddress();
        ceremonyDeployer = ceremonyDeployer_;
        freshness = freshness_;
        stake = stake_;
        attestors = attestors_;
    }

    /// @notice One-time bind of MemberSBT v2: exactly once, by the ceremony deployer, in block 0.
    ///         Immutable afterwards (GenesisCheck asserts the two contracts name each other).
    function bindMemberSbt(address sbt_) external {
        if (msg.sender != ceremonyDeployer) revert NotCeremonyDeployer();
        if (block.number != 0) revert NotBlockZero();
        if (address(sbt) != address(0)) revert SbtAlreadyBound();
        if (sbt_ == address(0)) revert ZeroAddress();
        sbt = IMemberSBTv2View(sbt_);
        emit MemberSbtBound(sbt_);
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
            KeySet storage ks = _keys[tokenId];
            if (ks.live && ks.nodeId == nodeId) {
                ks.live = false;
                emit KeysUnbound(tokenId, nodeId);
            }
        } else {
            Institution storage inst = institutions[instId];
            if (msg.sender != inst.admin && !_isHolder(tokenId)) revert NotNodeController(nodeId);
            KeySet storage iks = _instKeys[inst.beneficialOwner];
            if (iks.live && iks.nodeId == nodeId) {
                iks.live = false;
                emit InstitutionKeysUnbound(inst.beneficialOwner, nodeId);
            }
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
    ///         ed25519 key and the VRF key each sign the BindKeys digest (checked here, through
    ///         0x0120 and the P-256 verifier); the BLS proof of possession is stored and checked
    ///         by every node in registry_sync, because the Citrate EVM has no BLS12-381
    ///         precompile (a key set whose PoP fails carries no consensus weight, INV-C4).
    ///         Every key binds once, ever, to one holder (INV-C5); institution key sets bind
    ///         through bindInstitutionKeys.
    function bindKeys(
        uint256 tokenId,
        bytes32 nodeId,
        bytes32 edKey,
        bytes calldata edSig,
        uint256[4] calldata vrf, // x, y, r, s
        bytes calldata blsKey,
        bytes calldata blsPop
    ) external {
        _onlyHolder(tokenId);
        if (!_sbt().isLive(tokenId)) revert TokenNotLive(tokenId);
        Node storage n = nodes[nodeId];
        if (!n.live || n.tokenId != tokenId || n.instId != bytes32(0)) revert NotSigningNode(nodeId);
        KeySet storage ks = _keys[tokenId];
        if (ks.live) revert KeysAlreadyBound(tokenId);
        (bytes32 vrfHash, bytes32 blsHash) = _keyHashes(vrf, blsKey, blsPop);
        bytes32 digest = bindKeysDigest(tokenId, nodeId, edKey, vrfHash, blsHash, bindNonce[tokenId]);
        _burnAndVerify(digest, edKey, edSig, vrf, vrfHash, blsHash);
        bindNonce[tokenId] += 1;
        _keyHolder[edKey] = KeyHolder(KEY_TOKEN, tokenId, bytes32(0));
        _store(ks, nodeId, edKey, vrf, blsKey, blsPop);
        emit KeysBound(tokenId, nodeId, edKey, vrfHash, blsHash);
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
        uint256 nonce
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                BIND_KEYS_TYPEHASH, block.chainid, address(this), tokenId, nodeId, edKey, vrfKeyHash, blsKeyHash, nonce
            )
        );
    }

    function keySetOf(uint256 tokenId) external view returns (KeySet memory) {
        return _keys[tokenId];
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
        bytes calldata blsPop
    ) external {
        Node storage n = nodes[nodeId];
        if (!n.live || n.instId == bytes32(0)) revert NotSigningNode(nodeId);
        Institution storage inst = institutions[n.instId];
        if (!inst.active || inst.beneficialOwner != ownerGroup) revert NotSigningNode(nodeId);
        if (msg.sender != inst.admin) revert NotOwnerGroupAdmin(ownerGroup);
        KeySet storage ks = _instKeys[ownerGroup];
        if (ks.live) revert InstitutionKeysAlreadyBound(ownerGroup);
        (bytes32 vrfHash, bytes32 blsHash) = _keyHashes(vrf, blsKey, blsPop);
        bytes32 digest =
            bindInstitutionKeysDigest(ownerGroup, nodeId, edKey, vrfHash, blsHash, institutionBindNonce[ownerGroup]);
        _burnAndVerify(digest, edKey, edSig, vrf, vrfHash, blsHash);
        institutionBindNonce[ownerGroup] += 1;
        _keyHolder[edKey] = KeyHolder(KEY_INSTITUTION, 0, ownerGroup);
        _store(ks, nodeId, edKey, vrf, blsKey, blsPop);
        emit InstitutionKeysBound(ownerGroup, nodeId, edKey, vrfHash, blsHash);
    }

    /// @notice Rotation by the admin of an active institution in the group (old keys stay burned).
    function unbindInstitutionKeys(bytes32 ownerGroup, bytes32 viaInstId) external {
        Institution storage inst = institutions[viaInstId];
        if (!inst.active || inst.beneficialOwner != ownerGroup || msg.sender != inst.admin) {
            revert NotOwnerGroupAdmin(ownerGroup);
        }
        KeySet storage ks = _instKeys[ownerGroup];
        if (!ks.live) revert InstitutionKeysNotBound(ownerGroup);
        ks.live = false;
        emit InstitutionKeysUnbound(ownerGroup, ks.nodeId);
    }

    function bindInstitutionKeysDigest(
        bytes32 ownerGroup,
        bytes32 nodeId,
        bytes32 edKey,
        bytes32 vrfKeyHash,
        bytes32 blsKeyHash,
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

    /// @notice Spec Attested(K): live and a fresh non-revocation re-proof (INV-W1, INV-I7).
    function isAttested(uint256 tokenId) public view returns (bool) {
        return _sbt().isLive(tokenId) && freshness.attestedUntil(tokenId) >= block.timestamp;
    }

    /// @notice Individual weight in Q16.16 (spec SpecInd). Holder-tier stake plays no part (INV-F2).
    function individualWeight(uint256 tokenId) public view returns (uint256) {
        if (ownNodesOf[tokenId] == 0 || !isAttested(tokenId)) return 0;
        return M.stakeFactorQ(stake.stakeOf(tokenId), stake.minStake());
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

    // ─────────────────────────────── internals ───────────────────────────────

    function _sbt() private view returns (IMemberSBTv2View s) {
        s = sbt;
        if (address(s) == address(0)) revert SbtNotBound();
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

    function _keyHashes(uint256[4] calldata vrf, bytes calldata blsKey, bytes calldata blsPop)
        private
        pure
        returns (bytes32 vrfHash, bytes32 blsHash)
    {
        if (blsKey.length != BLS_PUBKEY_LEN || blsPop.length != BLS_POP_LEN) revert BadKeyLength();
        vrfHash = keccak256(abi.encode(vrf[0], vrf[1]));
        blsHash = keccak256(blsKey);
    }

    /// One namespace for token and institution key sets: a key binds once, ever, to one holder.
    function _burnAndVerify(
        bytes32 digest,
        bytes32 edKey,
        bytes calldata edSig,
        uint256[4] calldata vrf,
        bytes32 vrfHash,
        bytes32 blsHash
    ) private {
        _useKey(keccak256(abi.encode("ed25519", edKey)));
        _useKey(keccak256(abi.encode("vrf-p256", vrfHash)));
        _useKey(keccak256(abi.encode("bls12-381", blsHash)));
        if (!_ed25519Verify(edKey, edSig, abi.encodePacked(digest))) revert BadKeySignature();
        if (!P256.verifySignature(digest, vrf[2], vrf[3], vrf[0], vrf[1])) revert BadKeySignature();
    }

    function _store(
        KeySet storage ks,
        bytes32 nodeId,
        bytes32 edKey,
        uint256[4] calldata vrf,
        bytes calldata blsKey,
        bytes calldata blsPop
    ) private {
        ks.nodeId = nodeId;
        ks.edKey = edKey;
        ks.vrfX = vrf[0];
        ks.vrfY = vrf[1];
        ks.blsKey = blsKey;
        ks.blsPop = blsPop;
        ks.live = true;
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
