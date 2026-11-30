// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
import {SaltEconomics as E} from "../lib/SaltEconomics.sol";
import {PrivilegedSunset} from "./PrivilegedSunset.sol";
import {InitialAdmin} from "../lib/InitialAdmin.sol";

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
///         Limits (G1-5, INV-V4; white paper G.7). A token votes, proposes or counts as a
///         delegator only once it is 30 days old at the snapshot. A delegation lapses 12 months
///         after it is made. No token receives more delegations than max(5, 0.1% of live
///         tokens rounded down) (owner decision 2026-11-30; the floor is a named constant in
///         salt-economics.toml). Parameter and
///         attestor proposals use commit-reveal ballots: commits during the voting period,
///         reveals (with delegators) during the reveal period. These values come from
///         SaltEconomics (generated from salt-economics.toml).
///
///         Guardian (G1-3, INV-P5): may only cancel a queued proposal, and only while
///         PrivilegedSunset says the transitional roles are active (until GM + 12 months).
///         Bounded parameters and the emergency rollback live in GovernedParameters. Timelock, voting and reveal periods, execution window and quorum are open
///         in salt-economics.toml: they are constructor arguments the genesis builder sets,
///         and zero is refused.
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
        Expired,
        Canceled
    }

    struct Edge {
        uint256 to;
        uint64 since; // opened at (unix s)
        uint64 until; // lapses at (since + 12 months), or the revocation time if earlier
        bool settled; // removed from delegatorCount (revoked or pruned after lapsing)
    }

    struct Proposal {
        uint256 proposer;
        ProposalClass class_;
        address target;
        uint256 value;
        bytes data;
        uint64 snapshot;
        uint64 voteEnd;
        uint64 revealEnd;
        uint64 eta;
        uint256 electorate;
        uint256 forVotes;
        uint256 againstVotes;
        uint256 abstainVotes;
        bool executed;
        bool canceled;
    }

    uint8 public constant AGAINST = 0;
    uint8 public constant FOR = 1;
    uint8 public constant ABSTAIN = 2;
    uint256 internal constant BPS = 10_000;
    uint64 public constant MIN_SBT_AGE = uint64(E.GOVERNANCE_VOTER_MIN_SBT_AGE_DAYS * E.UNITS_SECONDS_PER_DAY);
    uint64 public constant DELEGATION_TTL =
        uint64(E.GOVERNANCE_DELEGATION_EXPIRY_MONTHS * E.UNITS_SECONDS_PER_MONTH);
    uint256 public constant DELEGATION_CAP_BPS = E.GOVERNANCE_DELEGATION_CAP_BPS_OF_LIVE_SBTS;
    uint256 public constant DELEGATION_CAP_FLOOR = E.GOVERNANCE_DELEGATION_CAP_FLOOR;
    /// @notice INV-I8: on an Attestor-class proposal the tokens one attestor minted count at most
    ///         3,300 bps of the snapshot electorate (salt-economics.toml
    ///         attestor.governance_share_cap_bps, owner 2026-11-30 06:45Z; becomes the generated
    ///         SaltEconomics constant when the Solidity emitter re-runs over chain#550).
    uint256 public constant ATTESTOR_SHARE_CAP_BPS = 3_300;

    ISbtElectorate public immutable electorate;
    uint64 public immutable votingPeriod;
    uint64 public immutable revealPeriod;
    uint64 public immutable timelockDelay;
    uint64 public immutable executionWindow;
    uint16 public immutable quorumBps;
    /// @notice The guardian (a 2-of-3 multisig); address(0) for none.
    address public immutable guardian;
    PrivilegedSunset public immutable sunset;

    Proposal[] internal _proposals;
    mapping(uint256 => Edge[]) internal _edges;
    /// @notice Open delegations into a token (its current delegator count).
    mapping(uint256 => uint256) public delegatorCount;
    /// @notice proposal => token => counted (directly or as a delegator).
    mapping(uint256 => mapping(uint256 => bool)) public counted;
    /// @notice proposal => voter => support + 1 (0 = has not voted or not yet revealed).
    mapping(uint256 => mapping(uint256 => uint8)) internal _ballot;
    /// @notice proposal => voter => delegators counted with it (capped per proposal, INV-V4).
    mapping(uint256 => mapping(uint256 => uint256)) public delegatedCounted;
    /// @notice proposal => voter => sealed ballot (commit-reveal classes).
    mapping(uint256 => mapping(uint256 => bytes32)) public commitment;
    /// @notice proposal => mint attestor => its tokens counted with weight (Attestor class, INV-I8).
    mapping(uint256 => mapping(address => uint256)) public attestorCounted;
    /// @dev Class + 1 of the proposal being executed; 0 when none.
    uint8 internal _executing;

    event Delegated(uint256 indexed from, uint256 indexed to, uint64 expiresAt);
    event Undelegated(uint256 indexed from);
    event ProposalCreated(uint256 indexed id, uint256 indexed proposer, uint8 class_);
    event VoteCommitted(uint256 indexed id, uint256 indexed voter);
    event DelegationPruned(uint256 indexed from, uint256 indexed to);
    event VoteCast(uint256 indexed id, uint256 indexed voter, uint8 support, uint256 weight);
    event ProposalQueued(uint256 indexed id, uint64 eta);
    event ProposalExecuted(uint256 indexed id);
    event ProposalCanceled(uint256 indexed id);

    error BadConfig();
    error NotTokenHolder(uint256 tokenId, address caller);
    error NotLive(uint256 tokenId);
    error SelfDelegation(uint256 tokenId);
    error AlreadyDelegating(uint256 tokenId);
    error DelegateIsDelegating(uint256 tokenId);
    error HasDelegators(uint256 tokenId);
    error NotDelegating(uint256 tokenId);
    error BadClass(uint8 class_);
    error DelegationCapReached(uint256 to, uint256 cap);
    error NothingToPrune(uint256 from);
    error CommitRevealRequired(uint256 id);
    error NotCommitReveal(uint256 id);
    error AlreadyCommitted(uint256 id, uint256 voter);
    error BadReveal(uint256 id, uint256 voter);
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
    error NotGuardian(address caller);
    error GuardianExpired();
    error RoleOverlap(address account);
    error ValueNotSupported();
    error NoCode(address target);

    constructor(
        ISbtElectorate electorate_,
        uint64 votingPeriod_,
        uint64 revealPeriod_,
        uint64 timelockDelay_,
        uint64 executionWindow_,
        uint16 quorumBps_,
        address guardian_,
        PrivilegedSunset sunset_
    ) {
        if (
            address(electorate_) == address(0) || votingPeriod_ == 0 || revealPeriod_ == 0 || timelockDelay_ == 0
                || executionWindow_ == 0 || quorumBps_ == 0 || quorumBps_ > BPS
                || (guardian_ != address(0) && address(sunset_) == address(0))
        ) revert BadConfig();
        // PBA-L2-002: a set guardian is never zero or the CREATE2 factory, and never the
        // account that records GM (this governor) or the ceremony deployer (powerless after seal).
        guardian = guardian_ == address(0) ? address(0) : InitialAdmin.check(guardian_);
        if (guardian_ != address(0) && (guardian_ == address(this) || guardian_ == sunset_.ceremonyDeployer())) {
            revert RoleOverlap(guardian_);
        }
        // Owner 2026-11-30 05:20Z (Q8): mainnet is recorded by a timelocked governance proposal.
        // The sunset's activator is this governor: the ceremony binds it on the sunset
        // (PrivilegedSunset.bindGovernor checks this governor names that sunset) and seals; no
        // constructor takes the other's address (block-0 deploy method, LEAD DECISION 09:00Z).
        sunset = sunset_;
        electorate = electorate_;
        votingPeriod = votingPeriod_;
        revealPeriod = revealPeriod_;
        timelockDelay = timelockDelay_;
        executionWindow = executionWindow_;
        quorumBps = quorumBps_;
    }

    modifier onlyHolder(uint256 tokenId) {
        if (electorate.ownerOf(tokenId) != msg.sender) revert NotTokenHolder(tokenId, msg.sender);
        _;
    }

    // ---------------------------------------------------------------- delegation

    /// @notice Delegate `from`'s vote to token `to` (one hop, revocable, lapses after 12 months,
    ///         at most 0.1% of live tokens into any one token).
    function delegate(uint256 from, uint256 to) external onlyHolder(from) {
        if (from == to) revert SelfDelegation(from);
        if (!electorate.isLive(from)) revert NotLive(from);
        if (!electorate.isLive(to)) revert NotLive(to);
        if (_isOpen(from)) revert AlreadyDelegating(from);
        if (_isOpen(to)) revert DelegateIsDelegating(to);
        _settleLapsed(from);
        if (delegatorCount[from] != 0) revert HasDelegators(from);
        uint256 cap = delegationCap();
        if (delegatorCount[to] + 1 > cap) revert DelegationCapReached(to, cap);
        uint64 lapses = uint64(block.timestamp) + DELEGATION_TTL;
        _edges[from].push(Edge({to: to, since: uint64(block.timestamp), until: lapses, settled: false}));
        delegatorCount[to] += 1;
        emit Delegated(from, to, lapses);
    }

    /// @notice Most delegations any one token may receive now (INV-V4, owner decision
    ///         2026-11-30, paper G.7 in citrate-compliance#13): max(floor, 0.1% of live tokens).
    function delegationCap() public view returns (uint256) {
        return _capFor(electorate.liveCount());
    }

    function _capFor(uint256 live) internal pure returns (uint256) {
        uint256 share = live * DELEGATION_CAP_BPS / BPS;
        return share > DELEGATION_CAP_FLOOR ? share : DELEGATION_CAP_FLOOR;
    }

    /// @notice Close `from`'s open delegation.
    function undelegate(uint256 from) external onlyHolder(from) {
        if (!_isOpen(from)) revert NotDelegating(from);
        Edge storage e = _edges[from][_edges[from].length - 1];
        e.until = uint64(block.timestamp);
        e.settled = true;
        delegatorCount[e.to] -= 1;
        emit Undelegated(from);
    }

    /// @notice Remove a lapsed delegation from its target's count. Permissionless: it only
    ///         records what the 12-month expiry already decided.
    function prune(uint256 from) external {
        if (!_settleLapsed(from)) revert NothingToPrune(from);
    }

    function _settleLapsed(uint256 from) internal returns (bool) {
        uint256 n = _edges[from].length;
        if (n < 1) return false;
        Edge storage e = _edges[from][n - 1];
        if (e.settled || e.until > block.timestamp) return false;
        e.settled = true;
        delegatorCount[e.to] -= 1;
        emit DelegationPruned(from, e.to);
        return true;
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
        if (n < 1) return false;
        Edge storage e = _edges[from][n - 1];
        return !e.settled && e.until > block.timestamp;
    }

    // ---------------------------------------------------------------- proposals

    /// @notice Open a proposal. The snapshot is now; the electorate is the live count now.
    function propose(uint256 proposer, uint8 class_, address target, uint256 value, bytes calldata data)
        external
        onlyHolder(proposer)
        returns (uint256 id)
    {
        if (class_ > uint8(ProposalClass.Attestor)) revert BadClass(class_);
        // The governor holds no SALT (treasury funds sit in the treasury contract, E2-5).
        if (value != 0) revert ValueNotSupported();
        // A2C-17: a call to an address without code succeeds and does nothing.
        if (target.code.length == 0) revert NoCode(target);
        if (!electorate.isLive(proposer) || uint256(electorate.mintedAt(proposer)) + MIN_SBT_AGE > block.timestamp) {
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
        p.revealEnd = _sealed(ProposalClass(class_)) ? p.voteEnd + revealPeriod : p.voteEnd;
        p.electorate = electorate.liveCountAt(uint64(block.timestamp) - 1);
        emit ProposalCreated(id, proposer, class_);
    }

    /// @notice Cast `voter`'s vote and count the named delegators with it.
    function castVote(uint256 id, uint256 voter, uint8 support, uint256[] calldata delegators)
        external
        onlyHolder(voter)
    {
        Proposal storage p = _active(id);
        if (_sealed(p.class_)) revert CommitRevealRequired(id);
        _cast(id, p, voter, support, delegators);
    }

    /// @notice Seal `voter`'s ballot on a parameter or attestor proposal (voting period).
    ///         h = keccak256(abi.encode(block.chainid, address(this), id, voter, support, salt)),
    ///         computed by the client (A2C-17: no view takes the salt, so it never goes to a node).
    function commitVote(uint256 id, uint256 voter, bytes32 h) external onlyHolder(voter) {
        Proposal storage p = _active(id);
        if (!_sealed(p.class_)) revert NotCommitReveal(id);
        if (commitment[id][voter] != bytes32(0)) revert AlreadyCommitted(id, voter);
        _requireEligible(id, p, voter);
        uint256 rep = delegateAt(voter, p.snapshot);
        if (rep != 0 && _eligible(p, rep)) revert DelegatedAtSnapshot(voter);
        commitment[id][voter] = h;
        emit VoteCommitted(id, voter);
    }

    /// @notice Open a sealed ballot (reveal period) and count the named delegators with it.
    function revealVote(uint256 id, uint256 voter, uint8 support, bytes32 salt, uint256[] calldata delegators)
        external
        onlyHolder(voter)
    {
        Proposal storage p = _revealing(id);
        bytes32 h = commitment[id][voter];
        if (h == bytes32(0) || h != _ballotHash(id, voter, support, salt)) revert BadReveal(id, voter);
        _cast(id, p, voter, support, delegators);
    }

    /// @dev The sealed-ballot hash, bound to chain, governor, proposal and voter (encoding in
    ///      commitVote's NatSpec).
    function _ballotHash(uint256 id, uint256 voter, uint8 support, bytes32 salt) internal view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), id, voter, support, salt));
    }

    function _cast(uint256 id, Proposal storage p, uint256 voter, uint8 support, uint256[] calldata delegators)
        internal
    {
        if (support > ABSTAIN) revert BadSupport(support);
        if (counted[id][voter]) revert AlreadyCounted(id, voter);
        _requireEligible(id, p, voter);
        uint256 rep = delegateAt(voter, p.snapshot);
        // A snapshot delegator votes directly only if its delegate cannot vote on this proposal.
        if (rep != 0 && _eligible(p, rep)) revert DelegatedAtSnapshot(voter);
        counted[id][voter] = true;
        _ballot[id][voter] = support + 1;
        uint256 weight = _weightOf(id, p, voter) + _countDelegators(id, p, voter, delegators);
        _add(id, p, voter, support, weight);
    }

    /// @notice Count more delegators for a voter that has already voted, with its support.
    ///         Permissionless: each delegator is checked against the snapshot edge to `voter`,
    ///         so anyone may complete a tally but no one can redirect a vote.
    function countDelegated(uint256 id, uint256 voter, uint256[] calldata delegators) external {
        Proposal storage p = _get(id);
        if (_sealed(p.class_)) _revealing(id);
        else _active(id);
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
        if (p.target.code.length == 0) revert NoCode(p.target);
        p.executed = true;
        emit ProposalExecuted(id);
        _executing = uint8(p.class_) + 1;
        bool ok;
        (ok, ret) = p.target.call{value: p.value}(p.data);
        _executing = 0;
        if (!ok) revert CallFailed(ret);
    }

    /// @notice Guardian veto: cancel a queued proposal before it executes. Nothing else; and
    ///         never at or after GM + 12 months (INV-P5).
    function cancel(uint256 id) external {
        if (guardian == address(0) || msg.sender != guardian) revert NotGuardian(msg.sender);
        if (!sunset.privilegedActive()) revert GuardianExpired();
        if (state(id) != ProposalState.Queued) revert WrongState(id);
        _proposals[id].canceled = true;
        emit ProposalCanceled(id);
    }

    /// @notice True only while this governor executes a passed proposal of class `c`. Targets
    ///         that must be changed only by one class (GovernedParameters: Parameter, so only by
    ///         a sealed ballot) check it, so a General proposal cannot reach them.
    function isExecuting(ProposalClass c) external view returns (bool) {
        return _executing == uint8(c) + 1;
    }

    // ---------------------------------------------------------------- views

    function state(uint256 id) public view returns (ProposalState) {
        Proposal storage p = _get(id);
        if (p.executed) return ProposalState.Executed;
        if (p.canceled) return ProposalState.Canceled;
        if (p.eta != 0) {
            return block.timestamp > uint256(p.eta) + executionWindow ? ProposalState.Expired : ProposalState.Queued;
        }
        if (block.timestamp <= p.revealEnd) return ProposalState.Active;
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

    function _revealing(uint256 id) internal view returns (Proposal storage p) {
        p = _get(id);
        if (block.timestamp <= p.voteEnd || block.timestamp > p.revealEnd) revert WrongState(id);
    }

    function _sealed(ProposalClass c) internal pure returns (bool) {
        return c == ProposalClass.Parameter || c == ProposalClass.Attestor;
    }

    /// @dev Live at the snapshot and still live now (T1-5 Weight counts the snapshot set), and at
    ///      least 30 days old at the snapshot (INV-V4).
    function _requireEligible(uint256 id, Proposal storage p, uint256 tokenId) internal view {
        if (!_eligible(p, tokenId)) revert NotEligible(id, tokenId);
    }

    function _eligible(Proposal storage p, uint256 tokenId) internal view returns (bool) {
        return electorate.liveAt(tokenId, p.snapshot - 1) && electorate.isLive(tokenId)
            && uint256(electorate.mintedAt(tokenId)) + MIN_SBT_AGE <= p.snapshot;
    }

    /// @return w the weight the named delegators add (each 1, or 0 past its attestor's cap on an
    ///         Attestor-class proposal).
    function _countDelegators(uint256 id, Proposal storage p, uint256 voter, uint256[] calldata delegators)
        internal
        returns (uint256 w)
    {
        for (uint256 i; i < delegators.length; ++i) {
            uint256 d = delegators[i];
            if (counted[id][d]) revert AlreadyCounted(id, d);
            if (delegateAt(d, p.snapshot) != voter) revert NotDelegatedAtSnapshot(d, voter);
            _requireEligible(id, p, d);
            counted[id][d] = true;
            w += _weightOf(id, p, d);
        }
        // INV-V4 per proposal: even if the electorate shrank after the delegations were made,
        // no voter carries more delegators than the cap at this proposal's electorate.
        uint256 total = delegatedCounted[id][voter] + delegators.length;
        uint256 cap = _capFor(p.electorate);
        if (total > cap) revert DelegationCapReached(voter, cap);
        delegatedCounted[id][voter] = total;
    }

    /// @dev One counted token's weight: 1, except on an Attestor-class proposal (INV-I8), where the
    ///      tokens of one mint attestor count only up to min(the SBT's countedForAttestorVoteAt
    ///      the snapshot, floor(ATTESTOR_SHARE_CAP_BPS x the snapshot electorate)); every term is
    ///      fixed at the snapshot, so a sync, suspension or cap change during the vote cannot move
    ///      it. Within that cap ballots count first come (commit order is free; reveal order
    ///      decides which of an over-cap attestor's ballots carry weight); a token past the cap is
    ///      still counted (it cannot vote again) but adds 0.
    function _weightOf(uint256 id, Proposal storage p, uint256 tokenId) internal returns (uint256) {
        if (p.class_ != ProposalClass.Attestor) return 1;
        address a = electorate.mintAttestorOf(tokenId);
        uint256 used = attestorCounted[id][a];
        uint256 cap = p.electorate * ATTESTOR_SHARE_CAP_BPS / BPS;
        uint256 sbtCap = electorate.countedForAttestorVoteAt(a, p.snapshot - 1);
        if (sbtCap < cap) cap = sbtCap;
        if (used >= cap) return 0;
        attestorCounted[id][a] = used + 1;
        return 1;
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
