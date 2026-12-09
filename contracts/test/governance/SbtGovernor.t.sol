// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {SbtGovernor} from "../../src/governance/SbtGovernor.sol";
import {ISbtElectorate} from "../../src/governance/ISbtElectorate.sol";
import {PrivilegedSunset} from "../../src/governance/PrivilegedSunset.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";

/// @notice Test fixture: an in-memory electorate with status history (test-only; MemberSBT v2
///         is ID-S3 I3-3 and implements ISbtElectorate).
contract FixtureElectorate is ISbtElectorate {
    struct Point {
        uint64 t;
        uint256 v;
    }

    mapping(uint256 => address) internal _owner;
    mapping(uint256 => uint64) internal _minted;
    mapping(uint256 => Point[]) internal _status; // v = 1 live, 0 not
    Point[] internal _count;
    uint256 internal _extraLive; // stands in for the rest of the electorate (cap and quorum basis)

    function setExtraLive(uint256 n) external {
        _extraLive = n;
    }

    function _now() internal view returns (uint64) {
        return uint64(block.timestamp);
    }

    function _push(Point[] storage h, uint256 v) internal {
        if (h.length != 0 && h[h.length - 1].t == _now()) h[h.length - 1].v = v;
        else h.push(Point({t: _now(), v: v}));
    }

    function _at(Point[] storage h, uint64 t) internal view returns (uint256) {
        for (uint256 i = h.length; i > 0; --i) {
            if (h[i - 1].t <= t) return h[i - 1].v;
        }
        return 0;
    }

    function _last(Point[] storage h) internal view returns (uint256) {
        return h.length == 0 ? 0 : h[h.length - 1].v;
    }

    function mint(uint256 id, address to) external {
        _owner[id] = to;
        _minted[id] = _now();
        _push(_status[id], 1);
        _push(_count, _last(_count) + 1);
    }

    function setLive(uint256 id, bool on) external {
        if ((_last(_status[id]) == 1) == on) return;
        _push(_status[id], on ? 1 : 0);
        _push(_count, on ? _last(_count) + 1 : _last(_count) - 1);
    }

    function ownerOf(uint256 id) external view returns (address) { return _owner[id]; }
    function isLive(uint256 id) external view returns (bool) { return _last(_status[id]) == 1; }
    function mintedAt(uint256 id) external view returns (uint64) { return _minted[id]; }
    function liveCount() external view returns (uint256) { return _last(_count) + _extraLive; }
    function liveAt(uint256 id, uint64 t) external view returns (bool) { return _at(_status[id], t) == 1; }
    uint256 internal _underReport; // test knob: report fewer live tokens at a past time

    function setUnderReport(uint256 n) external {
        _underReport = n;
    }

    function liveCountAt(uint64 t) external view returns (uint256) { return _at(_count, t) + _extraLive - _underReport; }

    // INV-I8 (A2C-05): the mint attestor of each token and its counted share (MemberSBTv2 #530
    // computes min(live tokens it backed, its cap share of the live electorate)); unset = no bound.
    mapping(uint256 => address) internal _attestor;
    mapping(address => Point[]) internal _countedFor; // v = counted share + 1 (0 = unset: no bound)

    function setAttestor(uint256 id, address a) external {
        _attestor[id] = a;
    }

    function setCountedForAttestor(address a, uint256 n) external {
        _push(_countedFor[a], n + 1);
    }

    function mintAttestorOf(uint256 id) external view returns (address) { return _attestor[id]; }

    /// @dev As MemberSBTv2 must answer it: the counted share once every change with time <= t applied.
    function countedForAttestorVoteAt(address a, uint64 t) external view returns (uint256) {
        uint256 v = _at(_countedFor[a], t);
        return v == 0 ? type(uint256).max : v - 1;
    }
}

/// @dev The sealed-ballot encoding (A2C-17: no on-chain view takes the salt, so computing it never
///      sends the salt to a node). Same bytes as SbtGovernor's internal hash.
function ballotHashOf(address gov, uint256 id, uint256 voter, uint8 support, bytes32 salt) view returns (bytes32) {
    return keccak256(abi.encode(block.chainid, gov, id, voter, support, salt));
}

/// @notice Target a passed proposal calls.
contract Box {
    uint256 public value;
    address public lastCaller;

    function set(uint256 v) external {
        value = v;
        lastCaller = msg.sender;
    }

    function boom() external pure {
        revert("boom");
    }
}

/// @title SbtGovernorTest: TOK1B GOV-S1 G1-1, BDD 04 F5, TLA+ SbtGovernance (T1-5)
contract SbtGovernorTest is Test {
    FixtureElectorate sbt;
    SbtGovernor gov;
    Box box;

    uint64 constant VOTING = 3 days;
    uint64 constant REVEAL = 2 days;
    uint64 constant AGE = 30 days;
    uint64 constant TIMELOCK = 2 days;
    uint64 constant WINDOW = 7 days;
    uint16 constant QUORUM_BPS = 1; // test value; the real one is [open] and set at genesis
    uint256 constant EXTRA_LIVE = 2_997; // 3,000 live tokens: delegation cap 3 (0.1%)

    address bob = address(0xB0B);
    address carol = address(0xCA201);
    address dave = address(0xDA7E);
    uint256 constant K1 = 1; // Bob
    uint256 constant K2 = 2; // Carol
    uint256 constant K3 = 3; // Dave

    uint8 constant AGAINST = 0;
    uint8 constant FOR = 1;

    function setUp() public {
        vm.warp(1_000_000);
        sbt = new FixtureElectorate();
        gov = new SbtGovernor(ISbtElectorate(address(sbt)), VOTING, REVEAL, TIMELOCK, WINDOW, QUORUM_BPS, address(0), PrivilegedSunset(address(0)));
        box = new Box();
        sbt.mint(K1, bob);
        sbt.mint(K2, carol);
        sbt.mint(K3, dave);
        sbt.setExtraLive(EXTRA_LIVE);
        _skip(AGE);
    }

    /// @dev via-IR may fold repeated block.timestamp reads in one test; read the cheatcode clock.
    function _skip(uint256 secs) internal {
        vm.warp(vm.getBlockTimestamp() + secs);
    }

    function _propose(uint256 proposer, address who) internal returns (uint256 id) {
        vm.prank(who);
        id = gov.propose(proposer, uint8(SbtGovernor.ProposalClass.General), address(box), 0,
            abi.encodeCall(Box.set, (42)));
    }

    function _none() internal pure returns (uint256[] memory) {
        return new uint256[](0);
    }

    function _one(uint256 a) internal pure returns (uint256[] memory l) {
        l = new uint256[](1);
        l[0] = a;
    }

    function _vote(uint256 id, uint256 k, address who, uint8 support, uint256[] memory dels) internal {
        vm.prank(who);
        gov.castVote(id, k, support, dels);
    }

    // F5 "Voting power ignores SALT holdings" (INV-V2, INV-F2).
    function test_votingPowerIgnoresSaltHoldings() public {
        vm.deal(bob, 1_000_000 ether);
        vm.deal(carol, 0);
        uint256 id = _propose(K1, bob);
        _vote(id, K1, bob, FOR, _none());
        _vote(id, K2, carol, AGAINST, _none());
        (uint256 forVotes, uint256 againstVotes,) = gov.tally(id);
        assertEq(forVotes, 1, "Bob: one vote");
        assertEq(againstVotes, 1, "Carol: one vote");
    }

    function testFuzz_balanceNeverChangesWeight(uint96 b1, uint96 b2) public {
        vm.deal(bob, b1);
        vm.deal(carol, b2);
        vm.deal(address(gov), b1);
        uint256 id = _propose(K1, bob);
        _vote(id, K1, bob, FOR, _none());
        (uint256 forVotes,,) = gov.tally(id);
        assertEq(forVotes, 1);
    }

    // F5 "Delegation is by token id and revocable" (INV-V3).
    function test_delegationByTokenIdAndRevocable() public {
        vm.prank(carol);
        gov.delegate(K2, K1);
        _skip(1);
        uint256 id1 = _propose(K1, bob);
        _vote(id1, K1, bob, FOR, _one(K2));
        (uint256 forVotes,,) = gov.tally(id1);
        assertEq(forVotes, 2, "K1 votes with weight 2");

        vm.prank(carol);
        gov.undelegate(K2);
        _skip(1);
        uint256 id2 = _propose(K1, bob);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotDelegatedAtSnapshot.selector, K2, K1));
        gov.castVote(id2, K1, FOR, _one(K2));
        _vote(id2, K1, bob, FOR, _none());
        _vote(id2, K2, carol, FOR, _none());
        (forVotes,,) = gov.tally(id2);
        assertEq(forVotes, 2, "after revoke: K1 weight 1, K2 votes itself");
    }

    // F5 "Delegation never forms a cycle" and one hop (INV-V3).
    function test_delegationCycleReverts() public {
        vm.prank(bob);
        gov.delegate(K1, K2);
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.DelegateIsDelegating.selector, K1));
        gov.delegate(K2, K1);
    }

    function test_oneHopOnly() public {
        vm.prank(bob);
        gov.delegate(K1, K2); // K2 now carries a delegator
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.HasDelegators.selector, K2));
        gov.delegate(K2, K3);
        vm.prank(dave);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.DelegateIsDelegating.selector, K1));
        gov.delegate(K3, K1);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.AlreadyDelegating.selector, K1));
        gov.delegate(K1, K3);
    }

    function test_selfDelegationReverts() public {
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.SelfDelegation.selector, K1));
        gov.delegate(K1, K1);
    }

    // Snapshot at proposal: a delegation made after the proposal opened does not count.
    function test_delegationAfterSnapshotDoesNotCount() public {
        uint256 id = _propose(K1, bob);
        vm.prank(carol);
        gov.delegate(K2, K1);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotDelegatedAtSnapshot.selector, K2, K1));
        gov.castVote(id, K1, FOR, _one(K2));
        // ...and Carol, not delegating at the snapshot, still votes herself.
        _vote(id, K2, carol, AGAINST, _none());
    }

    // A revocation after the snapshot does not move a vote on that proposal.
    function test_revocationAfterSnapshotKeepsSnapshot() public {
        vm.prank(carol);
        gov.delegate(K2, K1);
        _skip(1);
        uint256 id = _propose(K1, bob);
        _skip(1);
        vm.prank(carol);
        gov.undelegate(K2);
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.DelegatedAtSnapshot.selector, K2));
        gov.castVote(id, K2, FOR, _none());
        _vote(id, K1, bob, FOR, _one(K2));
        (uint256 forVotes,,) = gov.tally(id);
        assertEq(forVotes, 2);
    }

    // INV-V2: every token counts at most once per proposal.
    function test_noDoubleCount() public {
        vm.prank(carol);
        gov.delegate(K2, K1);
        _skip(1);
        uint256 id = _propose(K1, bob);
        uint256[] memory twice = new uint256[](2);
        twice[0] = K2;
        twice[1] = K2;
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.AlreadyCounted.selector, id, K2));
        gov.castVote(id, K1, FOR, twice);
        _vote(id, K1, bob, FOR, _one(K2));
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.AlreadyCounted.selector, id, K1));
        gov.castVote(id, K1, FOR, _none());
    }

    function test_delegatorCountedLaterInChunks() public {
        vm.prank(carol);
        gov.delegate(K2, K1);
        vm.prank(dave);
        gov.delegate(K3, K1);
        _skip(1);
        uint256 id = _propose(K1, bob);
        _vote(id, K1, bob, FOR, _one(K2));
        vm.prank(bob);
        gov.countDelegated(id, K1, _one(K3));
        (uint256 forVotes,,) = gov.tally(id);
        assertEq(forVotes, 3);
    }

    function test_onlyHolderActsForToken() public {
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotTokenHolder.selector, K1, carol));
        gov.delegate(K1, K2);
        uint256 id = _propose(K1, bob);
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotTokenHolder.selector, K1, carol));
        gov.castVote(id, K1, FOR, _none());
    }

    function test_nonLiveTokenCannotVoteOrBeCounted() public {
        vm.prank(carol);
        gov.delegate(K2, K1);
        _skip(1);
        uint256 id = _propose(K1, bob);
        sbt.setLive(K2, false);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotEligible.selector, id, K2));
        gov.castVote(id, K1, FOR, _one(K2));
    }

    function test_tokenMintedAfterSnapshotCannotVote() public {
        uint256 id = _propose(K1, bob);
        sbt.mint(4, address(0x4));
        vm.prank(address(0x4));
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotEligible.selector, id, 4));
        gov.castVote(id, 4, FOR, _none());
    }

    // Lifecycle: quorum, timelock (INV-P2), execution window.
    function test_passQueueExecuteAfterTimelock() public {
        uint256 id = _propose(K1, bob);
        _vote(id, K1, bob, FOR, _none());
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.WrongState.selector, id));
        gov.queue(id);
        _skip(VOTING + 1);
        gov.queue(id);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.WrongState.selector, id));
        gov.execute(id);
        _skip(TIMELOCK);
        gov.execute(id);
        assertEq(box.value(), 42);
        assertEq(box.lastCaller(), address(gov));
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.WrongState.selector, id));
        gov.execute(id);
    }

    function test_belowQuorumDefeated() public {
        gov = new SbtGovernor(ISbtElectorate(address(sbt)), VOTING, REVEAL, TIMELOCK, WINDOW, 10, address(0), PrivilegedSunset(address(0)));
        uint256 id = _propose(K1, bob); // electorate 3,000, quorum ceil(3) = 3
        _vote(id, K1, bob, FOR, _none());
        _vote(id, K2, carol, FOR, _none());
        _skip(VOTING + 1);
        assertEq(uint8(gov.state(id)), uint8(SbtGovernor.ProposalState.Defeated));
    }

    function test_executionWindowExpires() public {
        uint256 id = _propose(K1, bob);
        _vote(id, K1, bob, FOR, _none());
        _skip(VOTING + 1);
        gov.queue(id);
        _skip(TIMELOCK + WINDOW + 1);
        assertEq(uint8(gov.state(id)), uint8(SbtGovernor.ProposalState.Expired));
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.WrongState.selector, id));
        gov.execute(id);
    }

    function test_votingClosedAfterPeriod() public {
        uint256 id = _propose(K1, bob);
        _skip(VOTING + 1);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.WrongState.selector, id));
        gov.castVote(id, K1, FOR, _none());
    }

    function test_constructorRejectsZeroParameters() public {
        ISbtElectorate e = ISbtElectorate(address(sbt));
        vm.expectRevert(SbtGovernor.BadConfig.selector);
        new SbtGovernor(ISbtElectorate(address(0)), VOTING, REVEAL, TIMELOCK, WINDOW, QUORUM_BPS, address(0), PrivilegedSunset(address(0)));
        vm.expectRevert(SbtGovernor.BadConfig.selector);
        new SbtGovernor(e, 0, REVEAL, TIMELOCK, WINDOW, QUORUM_BPS, address(0), PrivilegedSunset(address(0)));
        vm.expectRevert(SbtGovernor.BadConfig.selector);
        new SbtGovernor(e, VOTING, 0, TIMELOCK, WINDOW, QUORUM_BPS, address(0), PrivilegedSunset(address(0)));
        vm.expectRevert(SbtGovernor.BadConfig.selector);
        new SbtGovernor(e, VOTING, REVEAL, 0, WINDOW, QUORUM_BPS, address(0), PrivilegedSunset(address(0)));
        vm.expectRevert(SbtGovernor.BadConfig.selector);
        new SbtGovernor(e, VOTING, REVEAL, TIMELOCK, 0, QUORUM_BPS, address(0), PrivilegedSunset(address(0)));
        vm.expectRevert(SbtGovernor.BadConfig.selector);
        new SbtGovernor(e, VOTING, REVEAL, TIMELOCK, WINDOW, 0, address(0), PrivilegedSunset(address(0)));
        vm.expectRevert(SbtGovernor.BadConfig.selector);
        new SbtGovernor(e, VOTING, REVEAL, TIMELOCK, WINDOW, 10_001, address(0), PrivilegedSunset(address(0)));
    }

    // ---------------------------------------------------------------- G1-5 (INV-V4, G.7)

    function _delegateMany(uint256 first, uint256 n, uint256 to) internal {
        for (uint256 i = first; i < first + n; ++i) {
            sbt.mint(i, address(uint160(i)));
            vm.prank(address(uint160(i)));
            gov.delegate(i, to);
        }
    }

    // F5 "Delegation cannot be concentrated" (INV-V4): cap = max(floor 5, 0.1% of live SBTs).
    // (a) with 10 live SBTs the 5th delegation to one token is accepted and the 6th refused.
    function test_capFloorWithTenLiveSbts() public {
        sbt.setExtraLive(0); // K1..K3 live
        for (uint256 i = 10; i < 17; ++i) sbt.mint(i, address(uint160(i)));
        assertEq(sbt.liveCount(), 10);
        assertEq(gov.delegationCap(), 5, "floor applies");
        for (uint256 i = 10; i < 15; ++i) {
            vm.prank(address(uint160(i)));
            gov.delegate(i, K1);
        }
        assertEq(gov.delegatorCount(K1), 5, "5th accepted");
        vm.prank(address(uint160(15)));
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.DelegationCapReached.selector, K1, 5));
        gov.delegate(15, K1);
    }

    // (b) with 10,000 live SBTs the cap is 10.
    function test_capIsTenWithTenThousandLiveSbts() public {
        sbt.setExtraLive(10_000); // keep live >= 10,000 while the 10 delegations are made
        _delegateMany(100, 10, K1);
        sbt.mint(200, address(uint160(200)));
        sbt.setExtraLive(10_000 - 3 - 11);
        assertEq(sbt.liveCount(), 10_000);
        assertEq(gov.delegationCap(), 10);
        vm.prank(address(uint160(200)));
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.DelegationCapReached.selector, K1, 10));
        gov.delegate(200, K1);
    }

    // Review #516 finding 2: the cap also binds per proposal, at that proposal's electorate.
    function test_capEnforcedPerProposalAfterElectorateShrinks() public {
        sbt.setExtraLive(10_000); // cap 10 while delegating
        for (uint256 i = 100; i < 110; ++i) sbt.mint(i, address(uint160(i)));
        _skip(AGE);
        for (uint256 i = 100; i < 110; ++i) {
            vm.prank(address(uint160(i)));
            gov.delegate(i, K1);
        }
        sbt.setExtraLive(6_000 - 13); // 6,000 live: cap max(5, 6) = 6
        _skip(1);
        uint256 id = _propose(K1, bob);
        uint256[] memory seven = new uint256[](7);
        for (uint256 i; i < 7; ++i) seven[i] = 100 + i;
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.DelegationCapReached.selector, K1, 6));
        gov.castVote(id, K1, FOR, seven);
        uint256[] memory six = new uint256[](6);
        for (uint256 i; i < 6; ++i) six[i] = 100 + i;
        _vote(id, K1, bob, FOR, six);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.DelegationCapReached.selector, K1, 6));
        gov.countDelegated(id, K1, _one(106));
        (uint256 forVotes,,) = gov.tally(id);
        assertEq(forVotes, 7);
    }

    // (c) the floor comes from SaltEconomics.sol (salt-economics.toml), not a literal.
    function test_capFloorFromSaltEconomics() public view {
        assertEq(gov.DELEGATION_CAP_FLOOR(), E.GOVERNANCE_DELEGATION_CAP_FLOOR);
        assertEq(E.GOVERNANCE_DELEGATION_CAP_FLOOR, 5);
    }

    function test_delegationLapsesAfterTwelveMonths() public {
        vm.prank(carol);
        gov.delegate(K2, K1);
        _skip(uint256(gov.DELEGATION_TTL()) + 1);
        assertEq(gov.delegateOf(K2), 0, "lapsed");
        uint256 id = _propose(K1, bob);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotDelegatedAtSnapshot.selector, K2, K1));
        gov.castVote(id, K1, FOR, _one(K2));
        _vote(id, K2, carol, FOR, _none()); // Carol votes herself again
        assertEq(gov.delegatorCount(K1), 1, "count stale until pruned");
        gov.prune(K2);
        assertEq(gov.delegatorCount(K1), 0);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NothingToPrune.selector, K2));
        gov.prune(K2);
    }

    function test_lapsedDelegationSettledOnRedelegate() public {
        vm.prank(carol);
        gov.delegate(K2, K1);
        _skip(uint256(gov.DELEGATION_TTL()) + 1);
        vm.prank(carol);
        gov.delegate(K2, K3);
        assertEq(gov.delegatorCount(K1), 0);
        assertEq(gov.delegatorCount(K3), 1);
    }

    function test_youngTokenCannotVoteProposeOrBeCounted() public {
        sbt.mint(7, address(0x7));
        _skip(AGE - 1); // 1 second short of 30 days at the snapshot
        vm.prank(address(0x7));
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotLive.selector, 7));
        gov.propose(7, uint8(SbtGovernor.ProposalClass.General), address(box), 0, "");
        uint256 id = _propose(K1, bob);
        vm.prank(address(0x7));
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotEligible.selector, id, 7));
        gov.castVote(id, 7, FOR, _none());
        _skip(2);
        uint256 id2 = _propose(K1, bob);
        _vote(id2, 7, address(0x7), FOR, _none()); // 30 days old at this snapshot
    }

    // Parameter and attestor votes are sealed (G.7).
    function _proposeSealed(uint8 cls) internal returns (uint256 id) {
        vm.prank(bob);
        id = gov.propose(K1, cls, address(box), 0, abi.encodeCall(Box.set, (7)));
    }

    function test_sealedClassesRefuseOpenBallots() public {
        uint256 idP = _proposeSealed(uint8(SbtGovernor.ProposalClass.Parameter));
        uint256 idA = _proposeSealed(uint8(SbtGovernor.ProposalClass.Attestor));
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.CommitRevealRequired.selector, idP));
        gov.castVote(idP, K1, FOR, _none());
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.CommitRevealRequired.selector, idA));
        gov.castVote(idA, K1, FOR, _none());
        uint256 idG = _propose(K1, bob);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotCommitReveal.selector, idG));
        gov.commitVote(idG, K1, bytes32(uint256(1)));
    }

    function test_commitRevealWithDelegatorAndExecute() public {
        vm.prank(carol);
        gov.delegate(K2, K1);
        _skip(1);
        uint256 id = _proposeSealed(uint8(SbtGovernor.ProposalClass.Parameter));
        bytes32 salt = keccak256("s");
        bytes32 h = ballotHashOf(address(gov), id, K1, FOR, salt); // computed first: a call would consume the prank
        vm.prank(bob);
        gov.commitVote(id, K1, h);
        (uint256 f,,) = gov.tally(id);
        assertEq(f, 0, "nothing visible before reveal");
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.WrongState.selector, id));
        gov.revealVote(id, K1, FOR, salt, _one(K2));
        _skip(VOTING + 1);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.BadReveal.selector, id, K1));
        gov.revealVote(id, K1, AGAINST, salt, _one(K2));
        vm.prank(bob);
        gov.revealVote(id, K1, FOR, salt, _one(K2));
        (f,,) = gov.tally(id);
        assertEq(f, 2);
        assertEq(uint8(gov.state(id)), uint8(SbtGovernor.ProposalState.Active), "reveal period");
        _skip(REVEAL);
        gov.queue(id);
        _skip(TIMELOCK);
        gov.execute(id);
        assertEq(box.value(), 7);
    }

    function test_ballotHashBoundToVoterAndProposal() public {
        uint256 id = _proposeSealed(uint8(SbtGovernor.ProposalClass.Attestor));
        bytes32 salt = keccak256("s");
        bytes32 other = ballotHashOf(address(gov), id, K2, FOR, salt); // hash for another voter
        vm.prank(bob);
        gov.commitVote(id, K1, other);
        _skip(VOTING + 1);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.BadReveal.selector, id, K1));
        gov.revealVote(id, K1, FOR, salt, _none());
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.BadReveal.selector, id, K2));
        gov.revealVote(id, K2, FOR, salt, _none()); // never committed
    }

    function test_constantsFromSaltEconomics() public view {
        assertEq(gov.MIN_SBT_AGE(), 30 days);
        assertEq(gov.DELEGATION_TTL(), 12 * 2_629_800);
        assertEq(gov.DELEGATION_CAP_BPS(), 10);
    }

    // ---------------------------------------------------------------- review #514 (TOK-REV-1)

    // PoC (a): quarantined at the snapshot, reinstated during the vote: not in the snapshot set,
    // so it cannot vote, whatever the call order (T1-5 Weight).
    function test_reinstatedAfterSnapshotCannotVote() public {
        sbt.setLive(K3, false);
        _skip(1);
        uint256 id = _propose(K1, bob);
        sbt.setLive(K3, true);
        vm.prank(dave);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotEligible.selector, id, K3));
        gov.castVote(id, K3, FOR, _none());
        assertEq(gov.getProposal(id).electorate, 2 + EXTRA_LIVE, "electorate = live at the snapshot");
    }

    // PoC (b): a delegate quarantined after the snapshot does not strand its delegators.
    function test_delegatorsVoteDirectlyIfDelegateNoLongerLive() public {
        vm.prank(carol);
        gov.delegate(K2, K1);
        _skip(1);
        uint256 id = _propose(K1, bob);
        sbt.setLive(K1, false);
        _vote(id, K2, carol, FOR, _none());
        (uint256 forVotes,,) = gov.tally(id);
        assertEq(forVotes, 1);
    }

    function test_delegatorStillBoundWhileDelegateLive() public {
        vm.prank(carol);
        gov.delegate(K2, K1);
        _skip(1);
        uint256 id = _propose(K1, bob);
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.DelegatedAtSnapshot.selector, K2));
        gov.castVote(id, K2, FOR, _none());
    }

    // Re-review #514: a delegate quarantined at the snapshot and reinstated during the vote cannot
    // vote, so its snapshot delegators vote directly.
    function test_delegateQuarantinedAtSnapshotThenReinstated() public {
        vm.prank(carol);
        gov.delegate(K2, K1);
        sbt.setLive(K1, false);
        _skip(1);
        uint256 id = _propose(K3, dave);
        sbt.setLive(K1, true);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotEligible.selector, id, K1));
        gov.castVote(id, K1, FOR, _one(K2));
        _vote(id, K2, carol, FOR, _none());
        (uint256 forVotes,,) = gov.tally(id);
        assertEq(forVotes, 1);
    }

    // Owner 2026-11-30 05:20Z: a lapsed or quarantined SBT does not vote until it re-proves; it
    // leaves the electorate (liveCount reflects it) and is excluded at the snapshot.
    function test_lapsedTokenExcludedUntilReproof() public {
        sbt.setLive(K3, false); // lapsed
        _skip(1);
        uint256 id1 = _propose(K1, bob);
        assertEq(gov.getProposal(id1).electorate, 2 + EXTRA_LIVE, "lapsed token leaves the electorate");
        vm.prank(dave);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotEligible.selector, id1, K3));
        gov.castVote(id1, K3, FOR, _none());
        sbt.setLive(K3, true); // re-proved
        vm.prank(dave);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotEligible.selector, id1, K3));
        gov.castVote(id1, K3, FOR, _none()); // still out of the proposal snapshotted while lapsed
        _skip(1);
        uint256 id2 = _propose(K1, bob);
        assertEq(gov.getProposal(id2).electorate, 3 + EXTRA_LIVE);
        _vote(id2, K3, dave, FOR, _none());
    }

    // Finding 2: the governor holds no SALT, so a proposal carrying value is refused up front.
    function test_valueProposalRefused() public {
        vm.prank(bob);
        vm.expectRevert(SbtGovernor.ValueNotSupported.selector);
        gov.propose(K1, uint8(SbtGovernor.ProposalClass.General), address(box), 1, "");
    }

    // ---------------------------------------------------------------- TOK-AUD A1-5 survivors

    function test_suspendedTokenCannotDelegateOrReceive() public {
        sbt.setLive(K2, false);
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotLive.selector, K2));
        gov.delegate(K2, K1);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotLive.selector, K2));
        gov.delegate(K1, K2);
    }

    function test_undelegateWithoutDelegationReverts() public {
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotDelegating.selector, K2));
        gov.undelegate(K2);
    }

    function test_badSupportReverts() public {
        uint256 id = _propose(K1, bob);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.BadSupport.selector, uint8(3)));
        gov.castVote(id, K1, 3, _none());
    }

    function test_countDelegatedNeedsAVote() public {
        vm.prank(carol);
        gov.delegate(K2, K1);
        _skip(1);
        uint256 id = _propose(K1, bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.HasNotVoted.selector, id, K1));
        gov.countDelegated(id, K1, _one(K2));
    }

    function test_unknownProposalReverts() public {
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.UnknownProposal.selector, 7));
        gov.state(7);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.UnknownProposal.selector, 7));
        gov.tally(7);
    }

    // Defence in depth (INV-V2): if the electorate under-reports its snapshot count, the tally
    // still never exceeds the recorded electorate.
    function test_tallyNeverAboveRecordedElectorate() public {
        sbt.setExtraLive(0);
        sbt.setUnderReport(2); // electorate reports 1 of 3
        _skip(1);
        uint256 id = _propose(K1, bob);
        assertEq(gov.getProposal(id).electorate, 1);
        _vote(id, K1, bob, FOR, _none());
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.TallyAboveElectorate.selector, id));
        gov.castVote(id, K2, FOR, _none());
    }

    function test_failedTargetCallRevertsExecute() public {
        vm.prank(bob);
        uint256 id = gov.propose(K1, uint8(SbtGovernor.ProposalClass.General), address(box), 0,
            abi.encodeCall(Box.boom, ()));
        _vote(id, K1, bob, FOR, _none());
        _skip(VOTING + 1);
        gov.queue(id);
        _skip(TIMELOCK);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.CallFailed.selector,
            abi.encodeWithSignature("Error(string)", "boom")));
        gov.execute(id);
        assertEq(uint8(gov.state(id)), uint8(SbtGovernor.ProposalState.Queued), "still queued after a failed call");
    }

    // ---------------------------------------------------------------- TOK-AUD A1-5 (G1-5 guards)

    function test_badClassReverts() public {
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.BadClass.selector, uint8(3)));
        gov.propose(K1, 3, address(box), 0, "");
    }

    function test_sealedBallotCannotBeOverwritten() public {
        uint256 id = _proposeSealed(uint8(SbtGovernor.ProposalClass.Parameter));
        bytes32 h1 = ballotHashOf(address(gov), id, K1, FOR, keccak256("a"));
        bytes32 h2 = ballotHashOf(address(gov), id, K1, AGAINST, keccak256("b"));
        vm.prank(bob);
        gov.commitVote(id, K1, h1);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.AlreadyCommitted.selector, id, K1));
        gov.commitVote(id, K1, h2);
        assertEq(gov.commitment(id, K1), h1);
    }

    function test_delegatorCannotCommitSealedBallot() public {
        vm.prank(carol);
        gov.delegate(K2, K1);
        _skip(1);
        uint256 id = _proposeSealed(uint8(SbtGovernor.ProposalClass.Attestor));
        bytes32 h = ballotHashOf(address(gov), id, K2, FOR, keccak256("c"));
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.DelegatedAtSnapshot.selector, K2));
        gov.commitVote(id, K2, h);
    }

    function test_ineligibleTokenCannotCommit() public {
        uint256 id;
        sbt.setLive(K3, false);
        _skip(1);
        id = _proposeSealed(uint8(SbtGovernor.ProposalClass.Parameter));
        vm.prank(dave);
        vm.expectRevert(abi.encodeWithSelector(SbtGovernor.NotEligible.selector, id, K3));
        gov.commitVote(id, K3, bytes32(uint256(1)));
    }
}
