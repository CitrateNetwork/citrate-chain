// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {
    ValidatorRegistryV2,
    IMemberSBTv2,
    IAttestorScopes
} from "../../src/consensus/ValidatorRegistryV2.sol";
import {WeightMath as M} from "../../src/consensus/WeightMath.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";

// Test fixtures for MemberSBTv2 (chain#530) and NodeGrantPool (chain#528), the two contracts the
// registry binds in block 0. Test-only: the registry has no default source and refuses an
// unpaired one, so nothing here can reach a deployment.
contract FixtureSBT is IMemberSBTv2 {
    mapping(uint256 => address) public holder;
    mapping(uint256 => bool) public live;
    mapping(uint256 => uint64) public until;
    mapping(uint256 => bool) public suspended;
    mapping(uint256 => bool) public lapsed;
    uint256 public next = 1;
    address public immutable slasher;

    constructor(address slasher_) {
        slasher = slasher_;
    }

    function mint(address to) external returns (uint256 id) {
        id = next++;
        holder[id] = to;
        live[id] = true;
    }

    function setLive(uint256 id, bool l) external {
        live[id] = l;
    }

    /// Freshness lives on the SBT (TOK-ID2 06:30Z).
    function set(uint256 id, uint64 u) external {
        until[id] = u;
    }

    function ownerOf(uint256 id) external view returns (address) {
        require(holder[id] != address(0) && live[id], "not minted or revoked");
        return holder[id];
    }

    function isLive(uint256 id) external view returns (bool) {
        return live[id];
    }

    function attestedUntil(uint256 id) external view returns (uint64) {
        return until[id];
    }

    /// MemberSBTv2 Lapsed status (out of the electorate until a re-proof).
    function setLapsed(uint256 id, bool l) external {
        lapsed[id] = l;
        if (l) live[id] = false;
    }

    function reprove(uint256 id) external {
        require(!suspended[id], "suspended is sticky");
        lapsed[id] = false;
        live[id] = true;
    }

    function statusOf(uint256 id) external view returns (uint8) {
        if (holder[id] == address(0)) return 0;
        if (suspended[id]) return 2;
        if (lapsed[id]) return 3;
        return live[id] ? 1 : 0;
    }

    /// As MemberSBTv2 (A2C-02): from Active or Lapsed only.
    function suspend(uint256 id) external {
        require(msg.sender == slasher, "not slasher");
        require((live[id] || lapsed[id]) && !suspended[id], "bad status");
        live[id] = false;
        lapsed[id] = false;
        suspended[id] = true;
    }
}

/// Not `is INodeGrantPool`: it returns the full bondOf tuple, as NodeGrantPool does.
contract FixturePool {
    struct B {
        uint8 status;
        uint256 granted;
    }

    mapping(uint256 => B) public bonds;
    mapping(uint256 => uint256) public released;
    mapping(uint256 => bytes32) public slashedWith;
    uint256 public constant S_MIN = 10_000 ether;
    address public immutable registry;

    constructor(address registry_) {
        registry = registry_;
    }

    /// An Active bond of v grains (granted + self stake as one figure here).
    function set(uint256 id, uint256 v) external {
        bonds[id] = B(1, v);
    }

    function setStatus(uint256 id, uint8 st) external {
        bonds[id].status = st;
    }

    function bondOf(uint256 id) external view returns (uint8, address, uint256, uint256, uint64) {
        B memory b = bonds[id];
        return (b.status, address(0), b.granted, 0, 0);
    }

    function stakeOf(uint256 id) external view returns (uint256) {
        B memory b = bonds[id];
        return b.status == 1 ? b.granted : 0;
    }

    function minStake() external pure returns (uint256) {
        return S_MIN;
    }

    /// NodeGrantPool.unbondingSeconds (genesis-builder input; the generated value here).
    uint64 public unbondingSeconds = uint64(E.GRANT_POOL_UNBONDING_SECONDS);

    /// NodeGrantPool.evidenceWindowSeconds (builder input; the generated value here).
    uint64 public evidenceWindowSeconds = uint64(E.COMMITTEE_EVIDENCE_WINDOW_SECONDS);

    function setUnbondingSeconds(uint64 u) external {
        unbondingSeconds = u;
    }

    function setEvidenceWindowSeconds(uint64 w) external {
        evidenceWindowSeconds = w;
    }

    function release(uint256 id) external {
        require(msg.sender == registry, "not registry");
        require(bonds[id].status == 1, "bad status");
        bonds[id].status = 2;
        released[id] += 1;
    }

    function slash(uint256 id, bytes32 evidence) external {
        require(msg.sender == registry, "not registry");
        bonds[id].status = 4;
        slashedWith[id] = evidence;
    }
}

/// SbtGovernor stand-in: exposes the three views the registry checks and executes one call as a
/// passed proposal of a given class (isExecuting true only during that call).
contract FixtureGovernor {
    uint64 public timelockDelay;
    uint16 public quorumBps;
    uint8 private _executing; // class + 1

    constructor(uint64 timelock_, uint16 quorum_) {
        timelockDelay = timelock_;
        quorumBps = quorum_;
    }

    function isExecuting(uint8 c) external view returns (bool) {
        return _executing == c + 1;
    }

    function execute(uint8 class_, address target, bytes calldata data) external {
        _executing = class_ + 1;
        (bool ok, bytes memory ret) = target.call(data);
        _executing = 0;
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
    }
}

contract FixtureAttestors is IAttestorScopes {
    mapping(address => uint8) public scopes;

    function set(address a, uint8 sc) external {
        scopes[a] = sc;
    }

    function hasScope(address a, uint8 sc) external view returns (bool) {
        return scopes[a] & sc != 0;
    }
}

/// @title ValidatorRegistryV2Test: BDD 04 F3 against the registry (TOK1B CONS-S1 C1-1 part 2)
/// @notice Spec: specs/tla/tok1b/IdentityWeight.tla (chain#513, P1-4 ruling). Interface X7 in
///         codex/LOG.md (plus amendment 1 and addendum 2). The ed25519 precompile 0x0120 is
///         mocked to return valid except where a test turns it off.
contract ValidatorRegistryV2Test is Test {
    uint256 internal constant Q = 65_536;
    uint256 internal constant S_MIN = 10_000 ether;
    uint8 internal constant HOME = 0;
    uint8 internal constant SERVER = 1;
    uint8 internal constant FLEET = 2;

    ValidatorRegistryV2 internal reg;
    FixtureSBT internal sbt;
    FixtureSBT internal fresh; // the same contract: freshness lives on the SBT
    FixturePool internal stk;
    FixtureGovernor internal gov;
    FixtureAttestors internal att;

    address internal kyb = address(0xA77E);
    address internal admin = address(0xAD);
    address internal admin2 = address(0xAD2);
    bytes32 internal constant OWNER = keccak256("owner-1");
    bytes32 internal constant OWNER2 = keccak256("owner-2");
    bytes32 internal constant INST_A = keccak256("inst-A");
    bytes32 internal constant INST_B = keccak256("inst-B");
    uint256 internal keySeq;

    function setUp() public {
        vm.warp(1_900_000_000);
        att = new FixtureAttestors();
        att.set(kyb, 2);
        reg = new ValidatorRegistryV2(address(this), att);
        sbt = new FixtureSBT(address(reg));
        fresh = sbt;
        stk = new FixturePool(address(reg));
        vm.roll(1_234); // the ceremony runs on a devnet that has already mined blocks
        reg.bindMemberSbt(address(sbt));
        reg.bindGrantPool(address(stk));
        gov = new FixtureGovernor(14 days, 2000);
        reg.bindGovernor(address(gov));
        reg.seal();
        _ed25519(true);
    }

    // ───────────── helpers ─────────────

    address internal constant P256_VERIFIER = 0xc2b78104907F722DABAc4C69f826a522B2754De4;

    function _ed25519(bool ok) internal {
        vm.mockCall(address(0x0120), bytes(""), abi.encode(uint256(ok ? 1 : 0)));
        vm.mockCall(P256_VERIFIER, bytes(""), abi.encode(uint256(1)));
        vm.mockCall(address(0x0123), bytes(""), abi.encode(uint256(1)));
    }

    /// ML-DSA-65 key material for the unit tests (the 0x0123 precompile is mocked valid here; the
    /// adversarial suite ValidatorRegistryV2Pq.t.sol runs the real-framing signature oracles).
    /// One distinct 1952-byte key per Ed25519 key, since an ML-DSA key binds once, ever.
    function _pqPk(bytes32 seed) internal pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encode("mldsa-pk", seed)), new bytes(1920));
    }

    function _pqPop() internal pure returns (bytes memory) {
        return new bytes(3309);
    }

    function _pqSig() internal pure returns (bytes memory) {
        return new bytes(3309);
    }

    uint256 internal consensusKeySeq;

    function _keyMaterial() internal returns (bytes32 ed, uint256[4] memory vrf, bytes memory bls) {
        uint256 n = ++consensusKeySeq;
        ed = keccak256(abi.encode("ed", n));
        vrf[0] = 1_000 + 2 * n;
        vrf[1] = 1_001 + 2 * n;
        vrf[2] = 7;
        vrf[3] = 9;
        bls = abi.encodePacked(keccak256(abi.encode("bls", n)), bytes16(0));
    }

    /// Weight is castable only with a live key set (A2C-14): bind one on the token's node.
    function _bindTokenKeys(uint256 id, address who, bytes32 node) internal {
        (bytes32 ed, uint256[4] memory vrf, bytes memory bls) = _keyMaterial();
        vm.prank(who);
        reg.bindKeys(id, node, ed, new bytes(64), vrf, bls, new bytes(96), _pqPk(ed), _pqPop());
    }

    function _bindInstKeys(bytes32 group, address instAdmin, bytes32 node) internal {
        (bytes32 ed, uint256[4] memory vrf, bytes memory bls) = _keyMaterial();
        vm.prank(instAdmin);
        reg.bindInstitutionKeys(group, node, ed, new bytes(64), vrf, bls, new bytes(96), _pqPk(ed), _pqPop());
    }

    /// A live, freshly attested member with stake `mult` x s_min (in 1/100 units).
    function _member(address who, uint256 stakeX100) internal returns (uint256 id) {
        id = sbt.mint(who);
        fresh.set(id, uint64(vm.getBlockTimestamp() + 30 days));
        stk.set(id, (S_MIN * stakeX100) / 100);
    }

    function _sig() internal pure returns (bytes memory) {
        return new bytes(64);
    }

    function _nextKey() internal returns (bytes32) {
        return keccak256(abi.encode("node-key", ++keySeq));
    }

    function _ownNode(uint256 id, address who) internal returns (bytes32 n) {
        vm.prank(who);
        n = reg.registerNode(_nextKey(), _sig(), id, bytes32(0), HOME);
        if (!reg.keySetOf(id).live) _bindTokenKeys(id, who, n);
    }

    function _instNode(bytes32 inst, address instAdmin, uint256 id) internal returns (bytes32) {
        vm.prank(instAdmin);
        return reg.registerNode(_nextKey(), _sig(), id, inst, FLEET);
    }

    function _institution(bytes32 inst, bytes32 owner, address instAdmin) internal {
        vm.prank(kyb);
        reg.registerInstitution(inst, owner, instAdmin);
    }

    function _bindStaff(bytes32 inst, address instAdmin, uint256 id, address who) internal {
        vm.prank(instAdmin);
        reg.offerStaff(inst, id);
        vm.prank(who);
        reg.acceptStaff(inst, id);
    }

    function _addr(uint256 i) internal pure returns (address) {
        return address(uint160(0x10000 + i));
    }

    // ───────────── F3 "Node weight from identity and stake" (INV-W1, INV-W2, INV-F2) ─────────────

    function test_F3_weightFromIdentityAndStake() public {
        address alice = _addr(1);
        uint256 k = _member(alice, 100);
        _ownNode(k, alice);
        assertEq(reg.individualWeight(k), Q, "stake s_min -> 1");
        stk.set(k, 4 * S_MIN);
        assertEq(reg.individualWeight(k), 2 * Q, "stake 4 x s_min -> 2");
        stk.set(k, 100 * S_MIN);
        assertEq(reg.individualWeight(k), 2 * Q, "stake 100 x s_min -> still 2");
    }

    /// TRIPWIRE (IdentityWeight_pernode.negative.cfg): weight per token, not per node.
    function test_INV_W2_moreNodesAddNoWeight() public {
        address alice = _addr(1);
        uint256 k = _member(alice, 400);
        for (uint256 i; i < 5; ++i) _ownNode(k, alice);
        assertEq(reg.ownNodesOf(k), 5);
        assertEq(reg.individualWeight(k), 2 * Q, "five nodes, one weight");
    }

    function test_INV_W1_noWeightWithoutFreshProofLiveTokenOrNode() public {
        address alice = _addr(1);
        uint256 k = _member(alice, 100);
        assertEq(reg.individualWeight(k), 0, "no node, no weight");
        _ownNode(k, alice);
        assertEq(reg.individualWeight(k), Q);
        vm.warp(vm.getBlockTimestamp() + 30 days + 1);
        assertEq(reg.individualWeight(k), 0, "re-proof lapsed (INV-W1)");
        fresh.set(k, uint64(vm.getBlockTimestamp() + 30 days));
        assertEq(reg.individualWeight(k), Q, "fresh again");
        sbt.setLive(k, false);
        assertEq(reg.individualWeight(k), 0, "revoked or quarantined (INV-I7)");
    }

    // ───────────── F3 "A one-person company gets no more than its staff bound" (INV-W3, INV-W5) ─────────────

    function test_F3_onePersonCompany() public {
        address alice = _addr(1);
        uint256 k = _member(alice, 400);
        _institution(INST_A, OWNER, admin);
        _bindStaff(INST_A, admin, k, alice);
        for (uint256 i; i < 120; ++i) _instNode(INST_A, admin, k);
        assertEq(reg.ownerNodes(OWNER), 120);
        assertEq(reg.ownerStaffCount(OWNER), 1);
        assertEq(reg.ownerRaw(OWNER), 2 * Q, "institution weight <= 2 x 1");
        assertEq(reg.individualWeight(k), 0, "employer nodes add nothing to Alice's own weight");
        _ownNode(k, alice);
        assertEq(reg.individualWeight(k), 2 * Q, "her own node: at most 2 (INV-W5)");
    }

    // ───────────── F3 "Splitting a fleet across companies adds no weight" (INV-W3, INV-W6) ─────────────

    /// TRIPWIRE (IdentityWeight_staffonce.negative.cfg): a second staff binding is refused.
    function test_F3_INV_W6_secondInstitutionRefused() public {
        address alice = _addr(1);
        uint256 k = _member(alice, 100);
        _institution(INST_A, OWNER, admin);
        _institution(INST_B, OWNER, admin2);
        _bindStaff(INST_A, admin, k, alice);
        for (uint256 i; i < 5; ++i) _instNode(INST_A, admin, k);
        vm.prank(admin2);
        reg.offerStaff(INST_B, k);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.StaffAlreadyBound.selector, k, INST_A));
        reg.acceptStaff(INST_B, k);
        vm.prank(admin2);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotStaff.selector, k, INST_B));
        reg.registerNode(_nextKey(), _sig(), k, INST_B, FLEET);
        assertEq(reg.ownerRaw(OWNER), 2 * Q, "both companies together: 2 x 1");
    }

    /// TRIPWIRE (IdentityWeight.negative.cfg / _staff.negative.cfg): the fleet and the staff bound
    /// are on the owner's aggregate. Two registrations of one owner, 110 nodes and 65 staff each:
    /// aggregate min(fleet(220), 2 x 130) = 200; summed per registration it would be 2 x min(fleet(110), 130)
    /// = 2 x 110 = 220 (fleet(N) <= N, owner ruling 2026-11-30 05:20Z).
    function test_F3_fleetSplitIsAggregatedPerOwner() public {
        _institution(INST_A, OWNER, admin);
        _institution(INST_B, OWNER, admin2);
        _staffedFleet(INST_A, admin, 110, 65, 1_000);
        _staffedFleet(INST_B, admin2, 110, 65, 2_000);
        uint256 perRegistration = 2 * M.ownerRawQ(110, 65);
        assertEq(reg.ownerNodes(OWNER), 220);
        assertEq(reg.ownerStaffCount(OWNER), 130);
        assertEq(reg.ownerRaw(OWNER), 200 * Q, "min(fleet(220), 2 x 130)");
        assertEq(perRegistration, 220 * Q);
        assertLt(reg.ownerRaw(OWNER), perRegistration, "splitting adds no weight");
    }

    function _staffedFleet(bytes32 inst, address instAdmin, uint256 nNodes, uint256 nStaff, uint256 base) internal {
        uint256[] memory staff = new uint256[](nStaff);
        for (uint256 i; i < nStaff; ++i) {
            address who = _addr(base + i);
            staff[i] = _member(who, 100);
            _bindStaff(inst, instAdmin, staff[i], who);
        }
        bytes32 first;
        for (uint256 i; i < nNodes; ++i) {
            bytes32 n = _instNode(inst, instAdmin, staff[i % nStaff]);
            if (i == 0) first = n;
        }
        (bytes32 group,,,,) = reg.institutions(inst);
        if (nNodes > 0 && !reg.institutionKeySetOf(group).live) _bindInstKeys(group, instAdmin, first);
    }

    // ───────────── staff counting (spec Staff(i)) ─────────────

    function test_staffCountsOnlyWhenAttestedAndOperating() public {
        address alice = _addr(1);
        uint256 k = _member(alice, 100);
        _institution(INST_A, OWNER, admin);
        _bindStaff(INST_A, admin, k, alice);
        assertEq(reg.ownerStaffCount(OWNER), 0, "bound but no node");
        _instNode(INST_A, admin, k);
        assertEq(reg.ownerStaffCount(OWNER), 1);
        vm.warp(vm.getBlockTimestamp() + 31 days);
        assertEq(reg.ownerStaffCount(OWNER), 0, "lapsed staff does not count");
        assertEq(reg.ownerRaw(OWNER), 0, "no counted staff, no institution weight");
    }

    // ───────────── caps and the reference computation (INV-W4) ─────────────

    function test_computeWeightsCapsWithoutRedistribution() public {
        // 20 individuals at weight 1: W_ind = 20 Q -> owner cap 1% = 0.2 Q, pool cap = 6.66 Q.
        for (uint256 i; i < 20; ++i) {
            address who = _addr(500 + i);
            _ownNode(_member(who, 100), who);
        }
        _institution(INST_A, OWNER, admin);
        _staffedFleet(INST_A, admin, 10, 5, 3_000);
        (
            uint256[] memory ids,
            uint256[] memory iq,
            bytes32[] memory owners,
            uint256[] memory ow,
            uint256 wInd,
            uint256 wInst
        ) = reg.computeWeights();
        assertEq(wInd, 20 * Q, "W_ind");
        assertEq(owners.length, 1);
        assertEq(reg.ownerRaw(OWNER), 10 * Q, "min(fleet(10), 2 x 5)");
        assertEq(ow[0], (20 * Q * 100) / 10_000, "clamped to 1% of W_ind, nothing redistributed");
        assertEq(wInst, ow[0]);
        assertLe(wInst * 10_000, E.WEIGHT_INSTITUTION_POOL_CAP_BPS * (wInd + wInst), "pool <= 25%");
        for (uint256 i; i < ids.length; ++i) {
            assertEq(iq[i], reg.isCountedStaff(ids[i]) ? 0 : Q, "staff without own nodes: 0; individuals: 1");
        }
    }

    /// TRIPWIRE (TOK-REV-1 PoC on #524 at a1dd2aa6; planset 02 s3.2, BDD 04 F3 "the company's
    /// weight is not attributed to Alice as a person", INV-W5): Alice at stake factor 2 with an
    /// own node, sole staff of her company with 10 nodes. Her token weighs exactly 2, never 2 + 2.
    function test_INV_W5_institutionWeightNeverLandsOnAPerson() public {
        for (uint256 i; i < 300; ++i) {
            address who = _addr(10_000 + i);
            _ownNode(_member(who, 100), who);
        }
        address alice = _addr(1);
        uint256 k = _member(alice, 400);
        _ownNode(k, alice);
        _institution(INST_A, OWNER, admin);
        _bindStaff(INST_A, admin, k, alice);
        bytes32 firstI = _instNode(INST_A, admin, k);
        for (uint256 i; i < 9; ++i) _instNode(INST_A, admin, k);
        _bindInstKeys(OWNER, admin, firstI); // institution weight is cast by the group's own key set
        (uint256[] memory ids, uint256[] memory iq,, uint256[] memory ow,,) = reg.computeWeights();
        assertEq(ow[0], 2 * Q, "the company holds 2 x 1 as institution weight");
        bool seen;
        for (uint256 i; i < ids.length; ++i) {
            if (ids[i] == k) {
                seen = true;
                assertEq(iq[i], 2 * Q, "Alice's token: her individual weight only");
            }
        }
        assertTrue(seen);
    }

    function test_snapshotsMatchReference() public {
        for (uint256 i; i < 7; ++i) {
            address who = _addr(700 + i);
            _ownNode(_member(who, 100 + 50 * i), who);
        }
        _institution(INST_A, OWNER, admin);
        _institution(INST_B, OWNER2, admin2);
        _staffedFleet(INST_A, admin, 4, 2, 4_000);
        _staffedFleet(INST_B, admin2, 3, 3, 5_000);
        (uint256[] memory ids,,,, uint256 wInd,) = reg.computeWeights();
        uint256 cursor;
        uint256 sum;
        uint256 seen;
        while (cursor < reg.tokenCount()) {
            (uint256[] memory pid, uint256[] memory pw, uint256 next) = reg.tokenSnapshot(cursor, 3);
            for (uint256 i; i < pid.length; ++i) {
                assertEq(pid[i], ids[seen + i], "same order as the reference");
                sum += pw[i];
            }
            seen += pid.length;
            cursor = next;
        }
        assertEq(seen, ids.length);
        assertEq(sum, wInd, "paged W_ind equals the reference");
        (bytes32[] memory os, uint256[] memory raw, uint256[] memory st, uint256 nxt) = reg.ownerSnapshot(0, 10);
        assertEq(nxt, 2);
        assertEq(os[0], OWNER);
        assertEq(raw[0], M.ownerRawQ(4, 2));
        assertEq(st[1], 3);
        (uint256[] memory none,,) = reg.tokenSnapshot(99, 5);
        assertEq(none.length, 0, "cursor past the end");
    }

    // ───────────── lifecycle ─────────────

    function test_retireInstitutionStopsCounting() public {
        _institution(INST_A, OWNER, admin);
        _staffedFleet(INST_A, admin, 6, 3, 6_000);
        assertEq(reg.nActiveInstitutions(), 1);
        vm.prank(kyb);
        reg.retireInstitution(INST_A);
        assertEq(reg.nActiveInstitutions(), 0);
        assertEq(reg.ownerNodes(OWNER), 0);
        assertEq(reg.ownerRaw(OWNER), 0);
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.InstitutionNotActive.selector, INST_A));
        reg.offerStaff(INST_A, 1);
    }

    function test_releaseStaffThenJoinAnother() public {
        address alice = _addr(1);
        uint256 k = _member(alice, 100);
        _institution(INST_A, OWNER, admin);
        _institution(INST_B, OWNER2, admin2);
        _bindStaff(INST_A, admin, k, alice);
        bytes32 n = _instNode(INST_A, admin, k);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.StaffHasNodes.selector, k));
        reg.releaseStaff(k);
        vm.prank(alice);
        reg.removeNode(n);
        assertEq(reg.nActiveInstitutions(), 0, "last node gone");
        vm.prank(alice);
        reg.releaseStaff(k);
        _bindStaff(INST_B, admin2, k, alice);
        assertEq(reg.staffOf(k), INST_B, "one binding at a time");
    }

    function test_nodeKeySingleUseAndClassCounts() public {
        address alice = _addr(1);
        uint256 k = _member(alice, 100);
        bytes32 key = _nextKey();
        vm.prank(alice);
        bytes32 id = reg.registerNode(key, _sig(), k, bytes32(0), SERVER);
        assertEq(id, keccak256(abi.encodePacked("citrate/node-id/v1", key)), "nodeId from the node key");
        assertEq(reg.liveNodesByClass(SERVER), 1);
        vm.prank(alice);
        reg.removeNode(id);
        assertEq(reg.liveNodesByClass(SERVER), 0);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NodeKeyUsed.selector, id));
        reg.registerNode(key, _sig(), k, bytes32(0), SERVER);
    }

    // ───────────── refusals ─────────────

    function test_refusals() public {
        address alice = _addr(1);
        uint256 k = _member(alice, 100);
        vm.expectRevert(ValidatorRegistryV2.NotKybAttestor.selector);
        reg.registerInstitution(INST_A, OWNER, admin);
        _institution(INST_A, OWNER, admin);
        vm.prank(kyb);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.InstitutionExists.selector, INST_A));
        reg.registerInstitution(INST_A, OWNER2, admin2);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotInstitutionAdmin.selector, INST_A));
        reg.offerStaff(INST_A, k);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotOffered.selector, INST_A, k));
        reg.acceptStaff(INST_A, k);
        vm.prank(admin);
        reg.offerStaff(INST_A, k);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotTokenHolder.selector, k));
        reg.acceptStaff(INST_A, k);
        // someone else's token on own hardware
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotTokenHolder.selector, k));
        reg.registerNode(_nextKey(), _sig(), k, bytes32(0), HOME);
        // class must match the hardware
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.BadNodeClass.selector, FLEET));
        reg.registerNode(_nextKey(), _sig(), k, bytes32(0), FLEET);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.BadNodeClass.selector, uint8(3)));
        reg.registerNode(_nextKey(), _sig(), k, bytes32(0), 3);
        // not live
        sbt.setLive(k, false);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.TokenNotLive.selector, k));
        reg.registerNode(_nextKey(), _sig(), k, bytes32(0), HOME);
        sbt.setLive(k, true);
        // bad node-key signature (precompile says invalid)
        _ed25519(false);
        vm.prank(alice);
        vm.expectRevert(ValidatorRegistryV2.BadNodeSignature.selector);
        reg.registerNode(_nextKey(), _sig(), k, bytes32(0), HOME);
        vm.clearMockedCalls();
        vm.prank(alice);
        vm.expectRevert(ValidatorRegistryV2.BadNodeSignature.selector);
        reg.registerNode(_nextKey(), _sig(), k, bytes32(0), HOME); // no precompile: fails closed
        _ed25519(true);
        vm.prank(alice);
        vm.expectRevert(ValidatorRegistryV2.BadNodeSignature.selector);
        reg.registerNode(_nextKey(), new bytes(63), k, bytes32(0), HOME);
    }

    function test_constructorRefusesZeroSources() public {
        vm.expectRevert(ValidatorRegistryV2.ZeroAddress.selector);
        new ValidatorRegistryV2(address(0), att);
        vm.expectRevert(ValidatorRegistryV2.ZeroAddress.selector);
        new ValidatorRegistryV2(address(this), IAttestorScopes(address(0)));
    }

    /// One-time binds, then seal (A2C-12; BLOCK-0 DEPLOY METHOD; TOK-GEN-B BIND/SEAL interface):
    /// MemberSBTv2 (also the freshness source) and NodeGrantPool, each once, by the immutable
    /// ceremony deployer, only to a peer that names this registry back, at any block height; seal()
    /// only after both; after seal nothing binds. Neither constructor takes the other's address.
    function test_bindsOnceThenSealAtAnyHeight() public {
        assertEq(address(reg.sbt()), address(sbt));
        assertEq(address(reg.freshness()), address(sbt), "freshness is the SBT");
        assertEq(address(reg.grantPool()), address(stk));
        assertTrue(reg.isSealed());
        vm.expectRevert(ValidatorRegistryV2.Sealed.selector);
        reg.bindMemberSbt(address(sbt));
        vm.expectRevert(ValidatorRegistryV2.Sealed.selector);
        reg.bindGrantPool(address(stk));
        vm.expectRevert(ValidatorRegistryV2.Sealed.selector);
        reg.seal();

        vm.roll(987_654); // RED (TOK-REV-6): a devnet far past block 0 must still bind
        ValidatorRegistryV2 r2 = new ValidatorRegistryV2(address(this), att);
        vm.expectRevert(ValidatorRegistryV2.NotSealed.selector);
        r2.isAttested(1); // before the seal: every read of a bound peer refuses
        vm.expectRevert(ValidatorRegistryV2.BindMissing.selector);
        r2.seal(); // nothing bound yet
        FixtureSBT s2 = new FixtureSBT(address(r2));
        FixturePool p2 = new FixturePool(address(r2));
        vm.prank(address(0xBAD));
        vm.expectRevert(ValidatorRegistryV2.NotCeremonyDeployer.selector);
        r2.bindMemberSbt(address(s2)); // non-deployer
        vm.prank(address(0xBAD));
        vm.expectRevert(ValidatorRegistryV2.NotCeremonyDeployer.selector);
        r2.bindGrantPool(address(p2));
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotPaired.selector, address(sbt)));
        r2.bindMemberSbt(address(sbt)); // an SBT whose slasher is another registry
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotPaired.selector, address(stk)));
        r2.bindGrantPool(address(stk)); // a pool whose registry is another registry
        vm.expectRevert(ValidatorRegistryV2.ZeroAddress.selector);
        r2.bindMemberSbt(address(0));
        r2.bindMemberSbt(address(s2));
        vm.expectRevert(ValidatorRegistryV2.AlreadyBound.selector);
        r2.bindMemberSbt(address(s2)); // second bind
        vm.expectRevert(ValidatorRegistryV2.BindMissing.selector);
        r2.seal(); // the pool is still missing
        r2.bindGrantPool(address(p2));
        vm.expectRevert(ValidatorRegistryV2.AlreadyBound.selector);
        r2.bindGrantPool(address(p2));
        vm.expectRevert(ValidatorRegistryV2.BindMissing.selector);
        r2.seal(); // the governor is still missing
        FixtureGovernor weakT = new FixtureGovernor(14 days - 1, 2000);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotPaired.selector, address(weakT)));
        r2.bindGovernor(address(weakT)); // timelock below GOVERNANCE_TIMELOCK_SECONDS
        FixtureGovernor weakQ = new FixtureGovernor(14 days, 1999);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotPaired.selector, address(weakQ)));
        r2.bindGovernor(address(weakQ)); // quorum below GOVERNANCE_QUORUM_BPS
        r2.bindGovernor(address(new FixtureGovernor(14 days, 2000)));
        vm.prank(address(0xBAD));
        vm.expectRevert(ValidatorRegistryV2.NotCeremonyDeployer.selector);
        r2.seal();
        vm.expectRevert(ValidatorRegistryV2.NotSealed.selector);
        r2.isAttested(1); // bound but not sealed: still refused
        r2.seal();
        assertTrue(r2.isSealed());
        assertFalse(r2.isAttested(1));
        assertEq(address(r2.freshness()), address(s2));
    }

    function test_constructorRefusesTheCreate2FactoryAsDeployer() public {
        vm.expectRevert();
        new ValidatorRegistryV2(0x4e59b44847b379578588920cA78FbF26c0B4956C, att);
    }

    function test_registerNodeDigestBindsEveryField() public view {
        bytes32 d = reg.registerNodeDigest(1, INST_A, bytes32(uint256(7)), FLEET);
        assertTrue(d != reg.registerNodeDigest(2, INST_A, bytes32(uint256(7)), FLEET), "tokenId");
        assertTrue(d != reg.registerNodeDigest(1, INST_B, bytes32(uint256(7)), FLEET), "instId");
        assertTrue(d != reg.registerNodeDigest(1, INST_A, bytes32(uint256(8)), FLEET), "nodeKey");
        assertTrue(d != reg.registerNodeDigest(1, INST_A, bytes32(uint256(7)), SERVER), "nodeClass");
    }
    // ───────────── owner-group merge (identity#71 P1-4 rule, X7 addendum 3) ─────────────

    function test_ownerMergeRefusedForNonRegistrar() public {
        _institution(INST_A, OWNER, admin);
        vm.expectRevert(ValidatorRegistryV2.NotKybAttestor.selector);
        reg.setInstitutionOwner(INST_A, OWNER2);
        address otherKyb = address(0xB0B);
        att.set(otherKyb, 2);
        vm.prank(otherKyb);
        vm.expectRevert(ValidatorRegistryV2.NotKybAttestor.selector);
        reg.setInstitutionOwner(INST_A, OWNER2);
        att.set(kyb, 0);
        vm.prank(kyb);
        vm.expectRevert(ValidatorRegistryV2.NotKybAttestor.selector);
        reg.setInstitutionOwner(INST_A, OWNER2); // registrar that lost KYB scope
    }

    /// TRIPWIRE: two companies first registered as separate owners are merged into one owner
    /// group; from then on the aggregate fleet, staff bound and cap apply (200, not 110 + 110).
    function test_ownerMergeAppliesAggregateBoundAndCap() public {
        _institution(INST_A, OWNER, admin);
        _institution(INST_B, OWNER2, admin2);
        _staffedFleet(INST_A, admin, 110, 65, 1_000);
        _staffedFleet(INST_B, admin2, 110, 65, 2_000);
        assertEq(reg.ownerRaw(OWNER) + reg.ownerRaw(OWNER2), 220 * Q, "split: 110 + 110");
        vm.prank(kyb);
        reg.setInstitutionOwner(INST_B, OWNER);
        assertFalse(reg.institutionKeySetOf(OWNER2).live, "A2C-13: OWNER2's set signed on B; it is retired");
        assertTrue(reg.institutionKeySetOf(OWNER).live, "the group's own set (on A) stays");
        assertEq(reg.ownerNodes(OWNER), 220);
        assertEq(reg.ownerNodes(OWNER2), 0);
        assertEq(reg.ownerStaffCount(OWNER), 130, "B's staff moved to the group");
        assertEq(reg.ownerStaffCount(OWNER2), 0);
        assertEq(reg.ownerRaw(OWNER), 200 * Q, "aggregate: min(fleet(220), 2 x 130)");
        assertEq(reg.ownerRaw(OWNER2), 0);
        // Cap: 100 individuals at weight 1 -> W_ind = 100 Q, owner cap 1% = Q for the group.
        for (uint256 i; i < 100; ++i) {
            address who = _addr(8_000 + i);
            _ownNode(_member(who, 100), who);
        }
        (,, bytes32[] memory owners, uint256[] memory ow,,) = reg.computeWeights();
        assertEq(owners[0], OWNER);
        assertEq(ow[0], Q, "merged group capped at 1% of W_ind");
        assertEq(ow[1], 0, "the emptied owner id holds nothing");
    }
    // ───────────── owner rulings 2026-11-30 05:20Z ─────────────

    /// n_inst counts institutions with at least one LIVE node: a registered shell without nodes
    /// does not move the cap tier, and removing the last node takes it out again.
    function test_ownerRuling_nInstCountsLiveNodeInstitutionsOnly() public {
        _institution(INST_A, OWNER, admin);
        _institution(INST_B, OWNER2, admin2);
        assertEq(reg.nActiveInstitutions(), 0, "registered, no live node: not counted");
        address alice = _addr(1);
        uint256 k = _member(alice, 100);
        _bindStaff(INST_A, admin, k, alice);
        bytes32 n = _instNode(INST_A, admin, k);
        assertEq(reg.nActiveInstitutions(), 1, "one institution with a live node");
        vm.prank(admin);
        reg.removeNode(n);
        assertEq(reg.nActiveInstitutions(), 0, "last node removed");
    }

    /// A lapsed or quarantined SBT carries no weight, individual or as counted staff.
    function test_ownerRuling_lapsedOrQuarantinedCarriesNoWeight() public {
        address alice = _addr(1);
        address bob = _addr(2);
        uint256 ka = _member(alice, 400);
        uint256 kb = _member(bob, 400);
        _ownNode(ka, alice);
        _institution(INST_A, OWNER, admin);
        _bindStaff(INST_A, admin, kb, bob);
        _instNode(INST_A, admin, kb);
        assertEq(reg.individualWeight(ka), 2 * Q);
        assertEq(reg.ownerStaffCount(OWNER), 1);
        sbt.setLive(ka, false); // quarantined
        sbt.setLive(kb, false);
        assertEq(reg.individualWeight(ka), 0, "quarantined: no individual weight");
        assertEq(reg.ownerStaffCount(OWNER), 0, "quarantined staff: not counted");
        sbt.setLive(ka, true);
        sbt.setLive(kb, true);
        fresh.set(ka, uint64(vm.getBlockTimestamp() - 1)); // lapsed re-proof
        fresh.set(kb, uint64(vm.getBlockTimestamp() - 1));
        assertEq(reg.individualWeight(ka), 0, "lapsed: no individual weight");
        assertEq(reg.ownerStaffCount(OWNER), 0, "lapsed staff: not counted");
        assertEq(reg.ownerRaw(OWNER), 0);
    }
    // ───────────── NodeGrantPool bond and exit (A2C-03, #547 exitEff) ─────────────

    function test_weightReadsTheActiveBond() public {
        address alice = _addr(1);
        uint256 k = _member(alice, 400);
        _ownNode(k, alice);
        assertEq(reg.individualWeight(k), 2 * Q);
        stk.setStatus(k, 2); // Unbonding
        assertEq(reg.individualWeight(k), 0, "no weight without an Active bond");
        stk.setStatus(k, 4); // Suspended
        assertEq(reg.individualWeight(k), 0);
    }

    bytes32 internal constant GENESIS_HASH = keccak256("tok1b-genesis");

    /// recordGenesisHash in an early block (a launch requirement: the producer includes it in
    /// blocks 1..256 of a TOK1B chain). Restores the block number afterwards.
    function _recordGenesis() internal {
        uint256 n = vm.getBlockNumber();
        vm.roll(10);
        vm.setBlockhash(0, GENESIS_HASH);
        reg.recordGenesisHash();
        vm.roll(n);
    }

    function test_exitKeepsWeightUntilEffectiveThenReleases() public {
        address alice = _addr(1);
        uint256 k = _member(alice, 100);
        _ownNode(k, alice);
        _recordGenesis();
        uint256 epoch = E.COMMITTEE_EPOCH_SECONDS;
        vm.prank(alice);
        reg.requestExit(k);
        uint64 eff = reg.exitEffectiveAt(k);
        assertEq(eff, ((vm.getBlockTimestamp() / epoch) + 2) * epoch, "end of the next epoch");
        assertEq(reg.individualWeight(k), Q, "still signs until exitEff");
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.ExitNotEffective.selector, k, eff));
        reg.finalizeExit(k);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.ExitPending.selector, k));
        reg.requestExit(k);
        vm.warp(eff);
        assertEq(reg.individualWeight(k), 0, "no weight from exitEff on");
        reg.finalizeExit(k); // permissionless
        assertEq(stk.released(k), 1, "NodeGrantPool.release called once, by the registry");
        assertEq(reg.exitEffectiveAt(k), 0);
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NoExitPending.selector, k));
        reg.finalizeExit(k);
    }

    function test_exitRefusals() public {
        address alice = _addr(1);
        uint256 k = _member(alice, 100);
        _recordGenesis();
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.NotTokenHolder.selector, k));
        reg.requestExit(k);
        vm.prank(alice);
        reg.requestExit(k);
        stk.setStatus(k, 2); // already unbonding in the pool
        vm.warp(reg.exitEffectiveAt(k));
        reg.finalizeExit(k);
        assertEq(stk.released(k), 0, "nothing to release: no call");
    }

    /// A2C-22: attested while block.timestamp < attestedUntil, as MemberSBTv2.
    function test_attestedIsStrictlyBeforeAttestedUntil() public {
        address alice = _addr(1);
        uint256 k = _member(alice, 100);
        fresh.set(k, uint64(vm.getBlockTimestamp()));
        assertFalse(reg.isAttested(k), "at attestedUntil: lapsed");
        fresh.set(k, uint64(vm.getBlockTimestamp() + 1));
        assertTrue(reg.isAttested(k));
    }

    // ───────────── genesis gate (lead decision 2026-12-08, REVIEWER-3 on #626/#548) ─────────────

    /// While the genesis hash is unset no evidence can land (submitEquivocation needs it), so no
    /// exit may finalize: NodeGrantPool.release is the only path to a self-stake unlock.
    function test_genesisGate_noExitFinalizesWhileTheGenesisHashIsUnset() public {
        address alice = _addr(1);
        uint256 k = _member(alice, 100);
        vm.prank(alice);
        reg.requestExit(k);
        vm.warp(reg.exitEffectiveAt(k));
        vm.expectRevert(ValidatorRegistryV2.GenesisNotRecorded.selector);
        reg.finalizeExit(k);
        assertEq(stk.released(k), 0, "no release, no unlock clock");
        _recordGenesis();
        reg.finalizeExit(k);
        assertEq(stk.released(k), 1, "releases once the hash is recorded");
    }

    /// The unlock never precedes genesisHashSetAt + W + EPOCH (the latest expiry of evidence for a
    /// vote cast before the record): with an unbonding time too short for that (a misconfigured
    /// pool), the exit waits until now + U reaches it.
    function test_genesisGate_unlockNotBeforeTheEvidenceClockOfTheRecord() public {
        address alice = _addr(1);
        uint256 k = _member(alice, 100);
        vm.prank(alice);
        reg.requestExit(k);
        vm.warp(reg.exitEffectiveAt(k));
        _recordGenesis();
        uint256 clock = uint256(reg.genesisHashSetAt()) + E.COMMITTEE_EVIDENCE_WINDOW_SECONDS
            + E.COMMITTEE_EPOCH_SECONDS;
        uint64 shortU = uint64(E.COMMITTEE_EVIDENCE_WINDOW_SECONDS); // < W + EPOCH
        stk.setUnbondingSeconds(shortU);
        uint256 earliest = clock - shortU;
        assertGt(earliest, vm.getBlockTimestamp(), "the short pool would unlock too early now");
        vm.expectRevert(
            abi.encodeWithSelector(ValidatorRegistryV2.UnlockBeforeEvidenceClock.selector, k, earliest)
        );
        reg.finalizeExit(k);
        vm.warp(earliest);
        reg.finalizeExit(k);
        assertEq(stk.released(k), 1);
        assertGe(vm.getBlockTimestamp() + shortU, clock, "unlock >= genesisHashSetAt + W + EPOCH");
    }

    /// With the generated unbonding time (21 d > 14 d + 1 h) the gate never delays an exit once
    /// the hash is recorded: max(T_exit + U, setAt + W + EPOCH) = T_exit + U.
    function test_genesisGate_generatedUnbondingNeverDelaysARecordedExit() public {
        assertGt(
            E.GRANT_POOL_UNBONDING_SECONDS,
            E.COMMITTEE_EVIDENCE_WINDOW_SECONDS + E.COMMITTEE_EPOCH_SECONDS,
            "U > W + EPOCH"
        );
        address alice = _addr(1);
        uint256 k = _member(alice, 100);
        _recordGenesis();
        vm.prank(alice);
        reg.requestExit(k);
        vm.warp(reg.exitEffectiveAt(k));
        reg.finalizeExit(k);
        assertEq(stk.released(k), 1);
    }

    /// ToB review (sharp edge on the genesis gate): the seal refuses a pool whose timing breaks
    /// the slashing window, so a misbuilt pool can never be bound: unbonding must exceed the
    /// evidence window plus one clock epoch, and the pool's evidence window must be the one
    /// the registry ages evidence by.
    function test_sealRefusesAPoolWhoseTimingBreaksTheSlashingWindow() public {
        uint256 w = E.COMMITTEE_EVIDENCE_WINDOW_SECONDS;
        uint256 h = E.COMMITTEE_EPOCH_SECONDS;
        ValidatorRegistryV2 r2 = new ValidatorRegistryV2(address(this), att);
        FixtureSBT s2 = new FixtureSBT(address(r2));
        FixturePool p2 = new FixturePool(address(r2));
        r2.bindMemberSbt(address(s2));
        r2.bindGrantPool(address(p2));
        r2.bindGovernor(address(gov));
        p2.setUnbondingSeconds(uint64(w + h)); // not strictly above W + EPOCH
        vm.expectRevert(
            abi.encodeWithSelector(ValidatorRegistryV2.PoolTimingUnsafe.selector, uint64(w + h), uint64(w))
        );
        r2.seal();
        p2.setUnbondingSeconds(uint64(E.GRANT_POOL_UNBONDING_SECONDS));
        p2.setEvidenceWindowSeconds(uint64(w - 1)); // a different window than the registry's
        vm.expectRevert(
            abi.encodeWithSelector(
                ValidatorRegistryV2.PoolTimingUnsafe.selector, uint64(E.GRANT_POOL_UNBONDING_SECONDS), uint64(w - 1)
            )
        );
        r2.seal();
        p2.setEvidenceWindowSeconds(uint64(w));
        r2.seal();
        assertTrue(r2.isSealed());
    }
}
