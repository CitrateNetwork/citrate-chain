// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";

/// @title SbtGovernor: one live membership SBT, one vote; delegation by token id
/// @notice TOK1B GOV-S1 G1-1. White paper G.7; invariants INV-V2, INV-V3 and the governance
///         half of INV-F2 (planset 03); TLA+ `specs/tla/tok1b/SbtGovernance.tla` (T1-5); BDD
///         04 F5. Lineage: citrate-coop CooperativeGovernor (one member one vote, snapshot
///         electorate, voter cutoff, execution window), keyed here by SBT token id.
///
///         Weight. A token that was live at the snapshot and is still live, and was not
///         delegating at the snapshot, casts 1, plus 1 for each token that was delegating to it
///         at the snapshot and was live then and is still live. The electorate is the live
///         count at the snapshot, so the tally can never exceed it. If a delegate is no longer
///         eligible, its snapshot delegators may vote directly. Liveness "at the snapshot" is the
///         status once every change with time <= snapshot - 1 applied; a delegation edge counts
///         at the snapshot if it opened before the snapshot second and closed after it (an
///         edge closed in the snapshot second does not count, and that token votes directly). Nothing else is read: no SALT balance,
///         no stake, no token-vote checkpoint (tripwire G1-4). Each token counts at most once
///         per proposal, and a proposal's tally never exceeds its snapshotted electorate.
///
///         Delegation. One outgoing edge per token, one hop: a token that delegates cannot
///         receive delegations, and a token that receives cannot delegate, so no chain or
///         cycle can form. Revocable at any time. Every edge is kept in an append-only history
///         with its open and close times, so the edge that was live at a proposal's snapshot
///         is found exactly, whatever happened afterwards. The voter names its delegators
///         (`castVote`, then `countDelegated` for more), and each one is checked against that
///         history.
///
///         Not in G1-1: the delegation cap, the 12-month expiry, the 30-day voter age and
///         commit-reveal ballots (G1-5); bounded, step-limited parameters (G1-2); guardian
///         and emergency roles (G1-3). Parameter and attestor proposals need commit-reveal,
///         so they are refused until G1-5. Timelock, voting period, execution window and
///         quorum are open in salt-economics.toml: they are constructor arguments the
///         genesis builder sets, and zero is refused.
contract SbtGovernor {
    enum ProposalClass {
        General,
        Parameter,
        Attestor
    }

    enum ProposalState {
        Active,
        Defeated,
        Succeeded,
        Queued,
        Executed,
        Expired
    }

    struct Edge {
        uint256 to;
        uint64 since; // opened at (unix s)
        uint64 until; // closed at; type(uint64).max while open
    }

    struct Proposal {
        uint256 proposer;
        ProposalClass class_;
        address target;
        uint256 value;
        bytes data;
        uint64 snapshot;
        uint64 voteEnd;
        uint64 eta;
        uint256 electorate;
        uint256 forVotes;
        uint256 againstVotes;
        uint256 abstainVotes;
        bool executed;
    }

    uint8 public constant AGAINST = 0;
    uint8 public constant FOR = 1;
    uint8 public constant ABSTAIN = 2;
    uint256 internal constant BPS = 10_000;
    uint64 internal constant OPEN = type(uint64).max;

    ISbtElectorate public immutable electorate;
    uint64 public immutable votingPeriod;
    uint64 public immutable timelockDelay;
    uint64 public immutable executionWindow;
    uint16 public immutable quorumBps;

    Proposal[] internal _proposals;
    mapping(uint256 => Edge[]) internal _edges;
    /// @notice Open delegations into a token (its current delegator count).
    mapping(uint256 => uint256) public delegatorCount;
    /// @notice proposal => token => counted (directly or as a delegator).
    mapping(uint256 => mapping(uint256 => bool)) public counted;
    /// @notice proposal => voter => support + 1 (0 = has not voted).
    mapping(uint256 => mapping(uint256 => uint8)) internal _ballot;

    event Delegated(uint256 indexed from, uint256 indexed to, uint64 expiresAt);
    event Undelegated(uint256 indexed from);
    event ProposalCreated(uint256 indexed id, uint256 indexed proposer, uint8 class_);
    event VoteCast(uint256 indexed id, uint256 indexed voter, uint8 support, uint256 weight);
    event ProposalQueued(uint256 indexed id, uint64 eta);
    event ProposalExecuted(uint256 indexed id);

    error BadConfig();
    error NotTokenHolder(uint256 tokenId, address caller);
    error NotLive(uint256 tokenId);
    error SelfDelegation(uint256 tokenId);
    error AlreadyDelegating(uint256 tokenId);
    error DelegateIsDelegating(uint256 tokenId);
    error HasDelegators(uint256 tokenId);
    error NotDelegating(uint256 tokenId);
    error ClassNotEnabled(uint8 class_);
    error BadSupport(uint8 support);
    error UnknownProposal(uint256 id);
    error WrongState(uint256 id);
    error NotEligible(uint256 id, uint256 tokenId);
    error DelegatedAtSnapshot(uint256 tokenId);
    error NotDelegatedAtSnapshot(uint256 delegator, uint256 voter);
    error AlreadyCounted(uint256 id, uint256 tokenId);
    error HasNotVoted(uint256 id, uint256 voter);
    error TallyAboveElectorate(uint256 id);
    error CallFailed(bytes returndata);
    error ValueNotSupported();

    constructor(
        ISbtElectorate electorate_,
        uint64 votingPeriod_,
        uint64 timelockDelay_,
        uint64 executionWindow_,
        uint16 quorumBps_
    ) {
        if (
            address(electorate_) == address(0) || votingPeriod_ == 0 || timelockDelay_ == 0
                || executionWindow_ == 0 || quorumBps_ == 0 || quorumBps_ > BPS
        ) revert BadConfig();
        electorate = electorate_;
        votingPeriod = votingPeriod_;
        timelockDelay = timelockDelay_;
        executionWindow = executionWindow_;
        quorumBps = quorumBps_;
    }

    modifier onlyHolder(uint256 tokenId) {
        if (electorate.ownerOf(tokenId) != msg.sender) revert NotTokenHolder(tokenId, msg.sender);
        _;
    }

    // ---------------------------------------------------------------- delegation

    /// @notice Delegate `from`'s vote to token `to` (one hop, revocable).
    function delegate(uint256 from, uint256 to) external onlyHolder(from) {
        if (from == to) revert SelfDelegation(from);
        if (!electorate.isLive(from)) revert NotLive(from);
        if (!electorate.isLive(to)) revert NotLive(to);
        if (_isOpen(from)) revert AlreadyDelegating(from);
        if (_isOpen(to)) revert DelegateIsDelegating(to);
        if (delegatorCount[from] != 0) revert HasDelegators(from);
        _edges[from].push(Edge({to: to, since: uint64(block.timestamp), until: OPEN}));
        delegatorCount[to] += 1;
        emit Delegated(from, to, OPEN);
    }

    /// @notice Close `from`'s open delegation.
    function undelegate(uint256 from) external onlyHolder(from) {
        if (!_isOpen(from)) revert NotDelegating(from);
        Edge storage e = _edges[from][_edges[from].length - 1];
        e.until = uint64(block.timestamp);
        delegatorCount[e.to] -= 1;
        emit Undelegated(from);
    }

    /// @notice The token `from` currently delegates to (0 when none; token ids start at 1).
    function delegateOf(uint256 from) external view returns (uint256) {
        return _isOpen(from) ? _edges[from][_edges[from].length - 1].to : 0;
    }

    /// @notice The token `from` delegated to at time `t` (0 when none).
    function delegateAt(uint256 from, uint64 t) public view returns (uint256) {
        Edge[] storage h = _edges[from];
        // Edges are appended in time order and never overlap: binary-search the last edge
        // opened strictly before t, then check it was still open after t.
        uint256 lo = 0;
        uint256 hi = h.length;
        while (lo < hi) {
            uint256 mid = (lo + hi) / 2;
            if (h[mid].since < t) lo = mid + 1;
            else hi = mid;
        }
        if (lo == 0) return 0;
        Edge storage e = h[lo - 1];
        return e.until > t ? e.to : 0;
    }

    function _isOpen(uint256 from) internal view returns (bool) {
        uint256 n = _edges[from].length;
        // Open edges carry until = OPEN; a closed edge's until is its close time (<= now).
        return n > 0 && _edges[from][n - 1].until > block.timestamp;
    }

    // ---------------------------------------------------------------- proposals

    /// @notice Open a proposal. The snapshot is now; the electorate is the live count now.
    function propose(uint256 proposer, uint8 class_, address target, uint256 value, bytes calldata data)
        external
        onlyHolder(proposer)
        returns (uint256 id)
    {
        if (class_ != uint8(ProposalClass.General)) revert ClassNotEnabled(class_);
        // The governor holds no SALT (treasury funds sit in the treasury contract, E2-5).
        if (value != 0) revert ValueNotSupported();
        if (!electorate.isLive(proposer) || electorate.mintedAt(proposer) >= block.timestamp) {
            revert NotLive(proposer);
        }
        id = _proposals.length;
        Proposal storage p = _proposals.push();
        p.proposer = proposer;
        p.class_ = ProposalClass(class_);
        p.target = target;
        p.value = value;
        p.data = data;
        p.snapshot = uint64(block.timestamp);
        p.voteEnd = uint64(block.timestamp) + votingPeriod;
        p.electorate = electorate.liveCountAt(uint64(block.timestamp) - 1);
        emit ProposalCreated(id, proposer, class_);
    }

    /// @notice Cast `voter`'s vote and count the named delegators with it.
    function castVote(uint256 id, uint256 voter, uint8 support, uint256[] calldata delegators)
        external
        onlyHolder(voter)
    {
        Proposal storage p = _active(id);
        if (support > ABSTAIN) revert BadSupport(support);
        if (counted[id][voter]) revert AlreadyCounted(id, voter);
        _requireEligible(id, p, voter);
        uint256 rep = delegateAt(voter, p.snapshot);
        // A snapshot delegator votes directly only if its delegate cannot vote on this proposal.
        if (rep != 0 && _eligible(p, rep)) revert DelegatedAtSnapshot(voter);
        counted[id][voter] = true;
        _ballot[id][voter] = support + 1;
        uint256 weight = 1 + _countDelegators(id, p, voter, delegators);
        _add(id, p, voter, support, weight);
    }

    /// @notice Count more delegators for a voter that has already voted, with its support.
    ///         Permissionless: each delegator is checked against the snapshot edge to `voter`,
    ///         so anyone may complete a tally but no one can redirect a vote.
    function countDelegated(uint256 id, uint256 voter, uint256[] calldata delegators) external {
        Proposal storage p = _active(id);
        uint8 b = _ballot[id][voter];
        if (b == 0) revert HasNotVoted(id, voter);
        _add(id, p, voter, b - 1, _countDelegators(id, p, voter, delegators));
    }

    function queue(uint256 id) external {
        if (state(id) != ProposalState.Succeeded) revert WrongState(id);
        Proposal storage p = _proposals[id];
        p.eta = uint64(block.timestamp) + timelockDelay;
        emit ProposalQueued(id, p.eta);
    }

    function execute(uint256 id) external returns (bytes memory ret) {
        Proposal storage p = _get(id);
        if (state(id) != ProposalState.Queued || block.timestamp < p.eta) revert WrongState(id);
        p.executed = true;
        emit ProposalExecuted(id);
        bool ok;
        (ok, ret) = p.target.call{value: p.value}(p.data);
        if (!ok) revert CallFailed(ret);
    }

    // ---------------------------------------------------------------- views

    function state(uint256 id) public view returns (ProposalState) {
        Proposal storage p = _get(id);
        if (p.executed) return ProposalState.Executed;
        if (p.eta != 0) {
            return block.timestamp > uint256(p.eta) + executionWindow ? ProposalState.Expired : ProposalState.Queued;
        }
        if (block.timestamp <= p.voteEnd) return ProposalState.Active;
        return _passed(p) ? ProposalState.Succeeded : ProposalState.Defeated;
    }

    function tally(uint256 id) external view returns (uint256 forVotes, uint256 againstVotes, uint256 abstainVotes) {
        Proposal storage p = _get(id);
        return (p.forVotes, p.againstVotes, p.abstainVotes);
    }

    function getProposal(uint256 id) external view returns (Proposal memory) {
        return _get(id);
    }

    function proposalCount() external view returns (uint256) {
        return _proposals.length;
    }

    // ---------------------------------------------------------------- internals

    function _get(uint256 id) internal view returns (Proposal storage) {
        if (id >= _proposals.length) revert UnknownProposal(id);
        return _proposals[id];
    }

    function _active(uint256 id) internal view returns (Proposal storage p) {
        p = _get(id);
        if (block.timestamp > p.voteEnd) revert WrongState(id);
    }

    /// @dev Live at the snapshot and still live now (T1-5 Weight counts the snapshot set).
    function _requireEligible(uint256 id, Proposal storage p, uint256 tokenId) internal view {
        if (!_eligible(p, tokenId)) revert NotEligible(id, tokenId);
    }

    function _eligible(Proposal storage p, uint256 tokenId) internal view returns (bool) {
        return electorate.liveAt(tokenId, p.snapshot - 1) && electorate.isLive(tokenId);
    }

    function _countDelegators(uint256 id, Proposal storage p, uint256 voter, uint256[] calldata delegators)
        internal
        returns (uint256 n)
    {
        for (uint256 i; i < delegators.length; ++i) {
            uint256 d = delegators[i];
            if (counted[id][d]) revert AlreadyCounted(id, d);
            if (delegateAt(d, p.snapshot) != voter) revert NotDelegatedAtSnapshot(d, voter);
            _requireEligible(id, p, d);
            counted[id][d] = true;
        }
        return delegators.length;
    }

    function _add(uint256 id, Proposal storage p, uint256 voter, uint8 support, uint256 weight) internal {
        if (support == FOR) p.forVotes += weight;
        else if (support == AGAINST) p.againstVotes += weight;
        else p.abstainVotes += weight;
        // INV-V2: votes on a proposal never exceed the live tokens at its snapshot.
        if (p.forVotes + p.againstVotes + p.abstainVotes > p.electorate) revert TallyAboveElectorate(id);
        emit VoteCast(id, voter, support, weight);
    }

    function _passed(Proposal storage p) internal view returns (bool) {
        uint256 total = p.forVotes + p.againstVotes + p.abstainVotes;
        uint256 quorum = (p.electorate * quorumBps + BPS - 1) / BPS;
        return total >= quorum && total != 0 && p.forVotes > p.againstVotes;
    }
}
