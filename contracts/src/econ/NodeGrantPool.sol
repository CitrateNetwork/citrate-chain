// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {SaltEconomics as E} from "../lib/SaltEconomics.sol";
import {Burner} from "../lib/Burner.sol";
import {ReentrancyGuard} from "../lib/ReentrancyGuard.sol";

/// @notice Whether a membership token may receive a grant now. Data source: the membership
///         SBT v2 status (crosswalk X5, ID-S3): live, not quarantined, not revoked, with a
///         fresh non-revocation proof (INV-I5). Until X5 is posted this is the whole seam.
interface IGrantEligibility {
    function isEligible(uint256 tokenId) external view returns (bool);
}

/// @title NodeGrantPool: the node grant pool and the validator bond (TOK1B ECON-S2 E2-1)
/// @notice White paper v0.4 G.3; planset 02 s4; TLA+ `specs/tla/tok1b/GrantPool.tla` (T1-3);
///         BDD 04 F4; crosswalk X8. Replaces the `MembershipStakeVault` grant for the 1B genesis.
///
///         The pool holds native SALT: the NODE_GRANT_POOL genesis bucket, credited to this
///         contract in block 0 (GEN-S1 N1-3), plus treasury top-ups. A grant moves
///         `grantGrains` from `available` to the bond of a membership token id. The bond is
///         the node's validator stake: the granted part plus any self-stake the bond owner adds.
///         Granted SALT never leaves this contract (INV-G1): on exit it returns to `available`
///         (INV-G2); on a slash the self-stake is burned first and the granted part returns to
///         `available`, never to a wallet (INV-G3); a slashed token id is never granted again
///         (INV-G5). Treasury top-ups are capped at 1% of maximum supply per year (INV-G4).
///
///         Locks are timestamp-only: block heights on the BlockDAG are not a clock. Self-stake
///         leaves only to the bond owner, `unbondingSeconds` after exit, so equivocation
///         evidence that arrives after an exit can still slash it.
///
///         Roles: `orchestrator` (the grant orchestrator) grants; `registry` (ValidatorRegistry
///         v2, CONS-S1 C1-1) releases and slashes; `treasury` (the E2-5 Treasury contract) tops
///         up; `governance` (the SbtGovernor executor) may rotate the orchestrator. The weight
///         function f(self_stake) stays in the registry; it reads `bondOf`.
///
///         Accounting: `available()` is the balance minus every bonded grain, so value forced
///         into the contract (a self-destruct send) only adds to the pool; it is not a top-up
///         and does not count toward INV-G4, which governs the treasury path.
contract NodeGrantPool is ReentrancyGuard {
    enum Status {
        None,
        Active,
        Unbonding,
        Exited,
        Suspended
    }

    struct Bond {
        Status status;
        address owner;
        uint64 unbondAt;
        uint256 granted;
        uint256 selfStake;
    }

    uint256 internal constant BPS = 10_000;

    address public immutable governance;
    address public immutable registry;
    address public immutable treasury;
    IGrantEligibility public immutable eligibility;
    Burner public immutable burner;
    /// @notice Per-node grant in grains. Genesis-builder input from salt-economics.toml
    ///         (`grant_pool.grant_salt`, [open] until the owner sets it).
    uint256 public immutable grantGrains;
    /// @notice Self-stake unbonding time after exit, seconds. Genesis-builder input.
    uint64 public immutable unbondingSeconds;
    /// @notice Origin of the INV-G4 year windows.
    uint64 public immutable deployedAt;

    address public orchestrator;
    uint256 public totalGranted;
    uint256 public totalSelfStake;
    mapping(uint256 => Bond) internal _bonds;
    mapping(uint256 => bool) public slashed;
    mapping(uint256 => uint256) public toppedUpIn;

    event Granted(uint256 indexed tokenId, address indexed owner, uint256 amount);
    event SelfStaked(uint256 indexed tokenId, uint256 amount, uint256 total);
    event Released(uint256 indexed tokenId, uint256 grantReturned, uint256 selfStakeUnbonding, uint64 unbondAt);
    event Slashed(uint256 indexed tokenId, bytes32 indexed evidence, uint256 selfStakeBurned, uint256 grantReturned);
    event SelfStakeWithdrawn(uint256 indexed tokenId, address indexed owner, uint256 amount);
    event ToppedUp(uint256 indexed year, uint256 amount, uint256 yearTotal);
    event OrchestratorSet(address indexed previous, address indexed next);

    error ZeroAddress();
    error ZeroAmount();
    error GrantAboveBucket();
    error Unauthorized(address caller);
    error NotEligible(uint256 tokenId);
    error SlashedIdentity(uint256 tokenId);
    error BadStatus(uint256 tokenId, Status status);
    error PoolShort(uint256 available, uint256 needed);
    error StillLocked(uint64 unbondAt);
    error TopUpCapExceeded(uint256 year, uint256 yearTotal, uint256 amount);
    error PaymentFailed();
    error PlainTransfer();

    modifier only(address who) {
        if (msg.sender != who) revert Unauthorized(msg.sender);
        _;
    }

    constructor(
        address governance_,
        address orchestrator_,
        address registry_,
        address treasury_,
        IGrantEligibility eligibility_,
        Burner burner_,
        uint256 grantGrains_,
        uint64 unbondingSeconds_
    ) {
        if (
            governance_ == address(0) || orchestrator_ == address(0) || registry_ == address(0)
                || treasury_ == address(0) || address(eligibility_) == address(0) || address(burner_) == address(0)
        ) revert ZeroAddress();
        if (grantGrains_ == 0 || unbondingSeconds_ == 0) revert ZeroAmount();
        if (grantGrains_ > E.ALLOCATION_NODE_GRANT_POOL_GRAINS) revert GrantAboveBucket();
        governance = governance_;
        orchestrator = orchestrator_;
        registry = registry_;
        treasury = treasury_;
        eligibility = eligibility_;
        burner = burner_;
        grantGrains = grantGrains_;
        unbondingSeconds = unbondingSeconds_;
        deployedAt = uint64(block.timestamp);
        emit OrchestratorSet(address(0), orchestrator_);
    }

    // ------------------------------------------------------------------ grant lifecycle

    /// @notice Bond `grantGrains` of the pool to `tokenId`'s node (BDD F4 "Grant on onboarding").
    ///         The bond owner is the member wallet that may add and later withdraw self-stake;
    ///         it never receives granted SALT.
    function grant(uint256 tokenId, address owner) external only(orchestrator) {
        if (owner == address(0)) revert ZeroAddress();
        if (slashed[tokenId]) revert SlashedIdentity(tokenId);
        Bond storage b = _bonds[tokenId];
        if (b.status != Status.None && b.status != Status.Exited) revert BadStatus(tokenId, b.status);
        if (!eligibility.isEligible(tokenId)) revert NotEligible(tokenId);
        uint256 avail = available();
        if (avail < grantGrains) revert PoolShort(avail, grantGrains);

        b.status = Status.Active;
        b.owner = owner;
        b.unbondAt = 0;
        b.granted = grantGrains;
        totalGranted += grantGrains;
        emit Granted(tokenId, owner, grantGrains);
    }

    /// @notice The bond owner adds self-stake to an active bond.
    function addSelfStake(uint256 tokenId) external payable {
        Bond storage b = _bonds[tokenId];
        if (b.status != Status.Active) revert BadStatus(tokenId, b.status);
        if (msg.sender != b.owner) revert Unauthorized(msg.sender);
        if (msg.value == 0) revert ZeroAmount();
        b.selfStake += msg.value;
        totalSelfStake += msg.value;
        emit SelfStaked(tokenId, msg.value, b.selfStake);
    }

    /// @notice The node left the validator set (BDD F4 "Grant returns on exit", INV-G2).
    function release(uint256 tokenId) external only(registry) {
        Bond storage b = _bonds[tokenId];
        if (b.status != Status.Active) revert BadStatus(tokenId, b.status);
        uint256 g = b.granted;
        b.granted = 0;
        totalGranted -= g;
        if (b.selfStake == 0) {
            b.status = Status.Exited;
        } else {
            b.status = Status.Unbonding;
            b.unbondAt = uint64(block.timestamp) + unbondingSeconds;
        }
        emit Released(tokenId, g, b.selfStake, b.unbondAt);
    }

    /// @notice Equivocation or another slashable breach proven to the registry (INV-G3, INV-G5).
    ///         Self-stake is burned first; the granted stake returns to the pool; the token id
    ///         is suspended from validation and never granted again.
    function slash(uint256 tokenId, bytes32 evidence) external only(registry) nonReentrant {
        Bond storage b = _bonds[tokenId];
        if (b.status != Status.Active && b.status != Status.Unbonding) revert BadStatus(tokenId, b.status);
        uint256 s = b.selfStake;
        uint256 g = b.granted;
        b.selfStake = 0;
        b.granted = 0;
        b.unbondAt = 0;
        b.status = Status.Suspended;
        slashed[tokenId] = true;
        totalSelfStake -= s;
        totalGranted -= g;
        emit Slashed(tokenId, evidence, s, g);
        if (s != 0) burner.burn{value: s}();
    }

    /// @notice After the unbonding time the bond owner takes back exactly the self-stake.
    function withdrawSelfStake(uint256 tokenId) external nonReentrant {
        Bond storage b = _bonds[tokenId];
        if (b.status != Status.Unbonding) revert BadStatus(tokenId, b.status);
        if (msg.sender != b.owner) revert Unauthorized(msg.sender);
        if (block.timestamp < b.unbondAt) revert StillLocked(b.unbondAt);
        uint256 s = b.selfStake;
        b.selfStake = 0;
        b.unbondAt = 0;
        b.status = Status.Exited;
        totalSelfStake -= s;
        emit SelfStakeWithdrawn(tokenId, msg.sender, s);
        (bool ok,) = msg.sender.call{value: s}("");
        if (!ok) revert PaymentFailed();
    }

    // ------------------------------------------------------------------ replenishment (INV-G4)

    /// @notice Treasury replenishment, at most 1% of maximum supply per year from deployment.
    function topUp() external payable only(treasury) {
        if (msg.value == 0) revert ZeroAmount();
        uint256 year = currentYear();
        uint256 total = toppedUpIn[year] + msg.value;
        if (total > topUpCapPerYear()) revert TopUpCapExceeded(year, toppedUpIn[year], msg.value);
        toppedUpIn[year] = total;
        emit ToppedUp(year, msg.value, total);
    }

    function topUpCapPerYear() public pure returns (uint256) {
        return topUpCapFor(E.MAX_SUPPLY_GRAINS);
    }

    /// @notice INV-G4 cap as a fraction of a supply (SALT SUPPLY SCALE: no literal amount).
    function topUpCapFor(uint256 maxSupplyGrains) public pure returns (uint256) {
        return maxSupplyGrains * E.GRANT_POOL_TREASURY_TOPUP_CAP_BPS_PER_YEAR / BPS;
    }

    function currentYear() public view returns (uint256) {
        return (block.timestamp - deployedAt) / E.UNITS_SECONDS_PER_YEAR;
    }

    // ------------------------------------------------------------------ admin

    function setOrchestrator(address next) external only(governance) {
        if (next == address(0)) revert ZeroAddress();
        emit OrchestratorSet(orchestrator, next);
        orchestrator = next;
    }

    // ------------------------------------------------------------------ views

    /// @notice Pool SALT not bonded to any token id.
    function available() public view returns (uint256) {
        return address(this).balance - totalGranted - totalSelfStake;
    }

    /// @notice The NODE_GRANT_POOL genesis bucket in grains (generated SaltEconomics), for
    ///         readers that must not copy the constant (core grant_status.rs, X8).
    function grantPoolAllocation() external pure returns (uint256) {
        return E.ALLOCATION_NODE_GRANT_POOL_GRAINS;
    }

    /// @notice The granted bond per node in grains: the stake a grant places, s_min for the
    ///         registry's stake factor. Successor of MembershipStakeVault's
    ///         VALIDATOR_STAKE_REQUIREMENT for the 1B genesis.
    function bondRequirement() external view returns (uint256) {
        return grantGrains;
    }

    /// @notice Grain budget left for new grants (same as `available`).
    function remainingGrantBudget() external view returns (uint256) {
        return available();
    }

    /// @notice How many more grants the remaining budget covers.
    function grantsRemaining() external view returns (uint256) {
        return available() / grantGrains;
    }

    function bondOf(uint256 tokenId)
        external
        view
        returns (Status status, address owner, uint256 granted, uint256 selfStake, uint64 unbondAt)
    {
        Bond storage b = _bonds[tokenId];
        return (b.status, b.owner, b.granted, b.selfStake, b.unbondAt);
    }

    /// @dev Value enters only through addSelfStake and topUp (and the genesis balance).
    receive() external payable {
        revert PlainTransfer();
    }
}
