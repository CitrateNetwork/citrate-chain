// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {SaltEconomics as E} from "../lib/SaltEconomics.sol";
import {Burner} from "../lib/Burner.sol";
import {ReentrancyGuard} from "../lib/ReentrancyGuard.sol";
import {InitialAdmin} from "../lib/InitialAdmin.sol";
import {IPausable} from "../governance/IPausable.sol";

/// @notice Whether a membership token may receive a grant now. Data source: the membership
///         SBT v2 status (crosswalk X5, ID-S3): live, not quarantined, not revoked, with a
///         fresh non-revocation proof (INV-I5). Until X5 is posted this is the whole seam.
///         `identityOf` is the identity key INV-G5 is enforced on: the attestor-bound
///         membership nullifier (H(secret, "citrate-sbt")), which a renewal keeps (planset 02
///         s2.2), so a slashed person cannot come back under a new token id. Zero means unknown
///         and is refused.
interface IGrantEligibility {
    function isEligible(uint256 tokenId) external view returns (bool);
    function identityOf(uint256 tokenId) external view returns (bytes32);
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
///         Locks are timestamp-only: block heights on the BlockDAG are not a clock (owner
///         2026-11-30 06:45Z). The granted stake is soulbound to the node and never withdrawable:
///         on exit it stays bonded, and slashable, for `evidenceWindowSeconds`, then returns to
///         the pool (`returnGrant`, permissionless). Self-stake unbonds over `unbondingSeconds`,
///         which is strictly longer than the evidence window, and leaves only to the bond owner.
///         The token id cannot be granted again before the evidence window has passed. Evidence
///         that reaches the registry later still slashes: a slash on an Exited bond records the
///         identity as slashed (nothing left to burn), so it is never granted again (INV-G5).
///
///         INV-G4 windows are fixed 365.25-day years counted from deployment (as in the TLA+
///         model, where NewYear resets the count), not a rolling window: across a window
///         boundary the treasury may top up twice the yearly cap within a short time.
///
///         Roles: `orchestrator` (the grant orchestrator) grants; `registry` (ValidatorRegistry
///         v2, CONS-S1 C1-1) releases and slashes; `treasury` (the E2-5 Treasury contract) tops
///         up; `governance` (the SbtGovernor executor) may rotate the orchestrator. The weight
///         function f(self_stake) stays in the registry; it reads `bondOf`.
///
///         Ceremony (canonical TOK1B BIND/SEAL INTERFACE, codex LOG 08:41Z): EmergencyPause is
///         deployed after this contract, so the immutable `ceremonyDeployer` binds it once with
///         `bindPause` and then calls `seal()`, which reverts BindMissing without it. Nothing
///         that changes state works before seal (NotSealed); afterwards the deployer has no
///         power. `grant` is the named pause function: it reverts ContractPaused(this) while
///         EmergencyPause pauses this contract (owner Q9: at most 72 h, named contracts only).
///         Release, slash, withdrawals and top-ups are never paused, so a pause cannot hold
///         members' self-stake or block slashing.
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
        uint64 grantReturnAt;
        bytes32 identity;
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
    /// @notice How long after an offence equivocation evidence may still land, seconds.
    ///         Genesis-builder input from salt-economics.toml `committee_evidence_window_seconds`
    ///         ([open]). `unbondingSeconds` must be STRICTLY greater (TLA+ EquivocationSlashing
    ///         `_unbond` negative: with equal values an equivocator withdraws before the evidence
    ///         lands).
    uint64 public immutable evidenceWindowSeconds;
    /// @notice Origin of the INV-G4 year windows.
    uint64 public immutable deployedAt;
    /// @notice The ceremony account that binds the pause and seals; powerless once sealed.
    address public immutable ceremonyDeployer;
    /// @notice EmergencyPause (IPausable), bound once by the ceremony.
    IPausable public pause;
    bool public isSealed;

    address public orchestrator;
    uint256 public totalGranted;
    uint256 public totalSelfStake;
    mapping(uint256 => Bond) internal _bonds;
    mapping(uint256 => bool) public slashed;
    /// @notice INV-G5, per identity (IGrantEligibility.identityOf), permanent.
    mapping(bytes32 => bool) public slashedIdentity;
    mapping(uint256 => uint256) public toppedUpIn;

    event Granted(uint256 indexed tokenId, address indexed owner, uint256 amount);
    event SelfStaked(uint256 indexed tokenId, uint256 amount, uint256 total);
    event Released(
        uint256 indexed tokenId, uint256 grantHeld, uint256 selfStakeUnbonding, uint64 grantReturnAt, uint64 unbondAt
    );
    event GrantReturned(uint256 indexed tokenId, uint256 amount);
    event Slashed(
        uint256 indexed tokenId, bytes32 indexed identity, bytes32 evidence, uint256 selfStakeBurned, uint256 grantReturned
    );
    event SelfStakeWithdrawn(uint256 indexed tokenId, address indexed owner, uint256 amount);
    event ToppedUp(uint256 indexed year, uint256 amount, uint256 yearTotal);
    event OrchestratorSet(address indexed previous, address indexed next);
    event PauseBound(address indexed pause);
    event CeremonySealed();

    error ZeroAddress();
    error ZeroAmount();
    error GrantAboveBucket();
    error UnbondingNotAboveEvidenceWindow(uint64 unbondingSeconds, uint64 evidenceWindowSeconds);
    error Unauthorized(address caller);
    error NotEligible(uint256 tokenId);
    error SlashedIdentity(uint256 tokenId);
    error BadStatus(uint256 tokenId, Status status);
    error PoolShort(uint256 available, uint256 needed);
    error StillLocked(uint64 unbondAt);
    error TopUpCapExceeded(uint256 year, uint256 yearTotal, uint256 amount);
    error PaymentFailed();
    error PlainTransfer();
    error NotCeremonyDeployer(address caller);
    error AlreadyBound();
    error BindMissing();
    error Sealed();
    error NotSealed();
    error RoleOverlap(address account);

    modifier only(address who) {
        if (msg.sender != who) revert Unauthorized(msg.sender);
        _;
    }

    modifier whenSealed() {
        if (!isSealed) revert NotSealed();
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
        uint64 unbondingSeconds_,
        uint64 evidenceWindowSeconds_,
        address ceremonyDeployer_
    ) {
        if (
            governance_ == address(0) || orchestrator_ == address(0) || registry_ == address(0)
                || treasury_ == address(0) || address(eligibility_) == address(0) || address(burner_) == address(0)
        ) revert ZeroAddress();
        // Block 0 deploys through the CREATE2 ceremony: refuse the factory as any role.

        if (grantGrains_ == 0 || unbondingSeconds_ == 0 || evidenceWindowSeconds_ == 0) revert ZeroAmount();
        if (unbondingSeconds_ <= evidenceWindowSeconds_) {
            revert UnbondingNotAboveEvidenceWindow(unbondingSeconds_, evidenceWindowSeconds_);
        }
        if (grantGrains_ > E.ALLOCATION_NODE_GRANT_POOL_GRAINS) revert GrantAboveBucket();
        // Block 0 deploys through the CREATE2 ceremony: refuse the factory as any role.
        governance = InitialAdmin.check(governance_);
        orchestrator = InitialAdmin.check(orchestrator_);
        registry = InitialAdmin.check(registry_);
        treasury = InitialAdmin.check(treasury_);
        // An explicit argument: under the CREATE2 factory msg.sender is the factory.
        ceremonyDeployer = InitialAdmin.check(ceremonyDeployer_);
        if (
            ceremonyDeployer_ == governance_ || ceremonyDeployer_ == orchestrator_ || ceremonyDeployer_ == registry_
                || ceremonyDeployer_ == treasury_
        ) revert RoleOverlap(ceremonyDeployer_);
        eligibility = eligibility_;
        burner = burner_;
        grantGrains = grantGrains_;
        unbondingSeconds = unbondingSeconds_;
        evidenceWindowSeconds = evidenceWindowSeconds_;
        deployedAt = uint64(block.timestamp);
        emit OrchestratorSet(address(0), orchestrator_);
    }

    // ------------------------------------------------------------------ ceremony

    /// @notice Bind EmergencyPause. Ceremony only, once, before seal.
    function bindPause(IPausable pause_) external {
        if (msg.sender != ceremonyDeployer) revert NotCeremonyDeployer(msg.sender);
        if (isSealed) revert Sealed();
        if (address(pause) != address(0)) revert AlreadyBound();
        pause = IPausable(InitialAdmin.check(address(pause_)));
        emit PauseBound(address(pause_));
    }

    /// @notice End the ceremony; the deployer has no power afterwards.
    function seal() external {
        if (msg.sender != ceremonyDeployer) revert NotCeremonyDeployer(msg.sender);
        if (isSealed) revert Sealed();
        if (address(pause) == address(0)) revert BindMissing();
        isSealed = true;
        emit CeremonySealed();
    }

    // ------------------------------------------------------------------ grant lifecycle

    /// @notice Bond `grantGrains` of the pool to `tokenId`'s node (BDD F4 "Grant on onboarding").
    ///         The bond owner is the member wallet that may add and later withdraw self-stake;
    ///         it never receives granted SALT.
    function grant(uint256 tokenId, address owner) external whenSealed only(orchestrator) {
        if (pause.isPaused(address(this))) revert IPausable.ContractPaused(address(this));
        if (owner == address(0)) revert ZeroAddress();
        if (slashed[tokenId]) revert SlashedIdentity(tokenId);
        Bond storage b = _bonds[tokenId];
        if (b.status == Status.Unbonding && b.selfStake == 0 && block.timestamp >= b.grantReturnAt) {
            // A grant-only bond past its evidence window: complete the exit first.
            _returnGrant(tokenId, b);
        }
        if (b.status != Status.None && b.status != Status.Exited) revert BadStatus(tokenId, b.status);
        if (!eligibility.isEligible(tokenId)) revert NotEligible(tokenId);
        bytes32 identity = eligibility.identityOf(tokenId);
        if (identity == bytes32(0)) revert NotEligible(tokenId);
        if (slashedIdentity[identity]) revert SlashedIdentity(tokenId);
        uint256 avail = available();
        if (avail < grantGrains) revert PoolShort(avail, grantGrains);

        b.status = Status.Active;
        b.owner = owner;
        b.unbondAt = 0;
        b.identity = identity;
        b.granted = grantGrains;
        totalGranted += grantGrains;
        emit Granted(tokenId, owner, grantGrains);
    }

    /// @notice The bond owner adds self-stake to an active bond.
    function addSelfStake(uint256 tokenId) external whenSealed payable {
        Bond storage b = _bonds[tokenId];
        if (b.status != Status.Active) revert BadStatus(tokenId, b.status);
        if (msg.sender != b.owner) revert Unauthorized(msg.sender);
        if (msg.value == 0) revert ZeroAmount();
        b.selfStake += msg.value;
        totalSelfStake += msg.value;
        emit SelfStaked(tokenId, msg.value, b.selfStake);
    }

    /// @notice The node left the validator set (BDD F4 "Grant returns on exit", INV-G2).
    function release(uint256 tokenId) external whenSealed only(registry) {
        Bond storage b = _bonds[tokenId];
        if (b.status != Status.Active) revert BadStatus(tokenId, b.status);
        // The grant stays bonded (slashable) through the evidence window; self-stake unbonds
        // over the longer unbonding time.
        b.status = Status.Unbonding;
        b.grantReturnAt = uint64(block.timestamp) + evidenceWindowSeconds;
        b.unbondAt = b.selfStake > 0 ? uint64(block.timestamp) + unbondingSeconds : 0;
        emit Released(tokenId, b.granted, b.selfStake, b.grantReturnAt, b.unbondAt);
    }

    /// @notice After the evidence window the granted stake returns to the pool (INV-G2), never
    ///         to a wallet. Anyone may call it.
    function returnGrant(uint256 tokenId) external whenSealed {
        Bond storage b = _bonds[tokenId];
        if (b.status != Status.Unbonding || b.granted == 0) revert BadStatus(tokenId, b.status);
        if (block.timestamp < b.grantReturnAt) revert StillLocked(b.grantReturnAt);
        _returnGrant(tokenId, b);
    }

    function _returnGrant(uint256 tokenId, Bond storage b) internal {
        uint256 g = b.granted;
        b.granted = 0;
        b.grantReturnAt = 0;
        totalGranted -= g;
        if (b.selfStake == 0) {
            b.status = Status.Exited;
            b.unbondAt = 0;
        }
        emit GrantReturned(tokenId, g);
    }

    /// @notice Equivocation or another slashable breach proven to the registry (INV-G3, INV-G5).
    ///         Self-stake is burned first; the granted stake returns to the pool; the token id
    ///         is suspended from validation and never granted again. Evidence for an Exited
    ///         bond still records the slash (nothing is left to burn or return).
    function slash(uint256 tokenId, bytes32 evidence) external whenSealed only(registry) nonReentrant {
        Bond storage b = _bonds[tokenId];
        if (b.status != Status.Active && b.status != Status.Unbonding && b.status != Status.Exited) {
            revert BadStatus(tokenId, b.status);
        }
        uint256 s = b.selfStake;
        uint256 g = b.granted;
        b.selfStake = 0;
        b.granted = 0;
        b.unbondAt = 0;
        b.grantReturnAt = 0;
        b.status = Status.Suspended;
        slashed[tokenId] = true;
        slashedIdentity[b.identity] = true;
        totalSelfStake -= s;
        totalGranted -= g;
        emit Slashed(tokenId, b.identity, evidence, s, g);
        if (s != 0) burner.burn{value: s}();
    }

    /// @notice After the unbonding time the bond owner takes back exactly the self-stake.
    function withdrawSelfStake(uint256 tokenId) external whenSealed nonReentrant {
        Bond storage b = _bonds[tokenId];
        if (b.status != Status.Unbonding) revert BadStatus(tokenId, b.status);
        if (msg.sender != b.owner) revert Unauthorized(msg.sender);
        uint256 s = b.selfStake;
        if (s == 0) revert ZeroAmount();
        if (block.timestamp < b.unbondAt) revert StillLocked(b.unbondAt);
        // unbondAt > grantReturnAt (constructor), so the grant goes back to the pool first.
        if (b.granted != 0) _returnGrant(tokenId, b);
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
    function topUp() external whenSealed payable only(treasury) {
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

    function setOrchestrator(address next) external whenSealed only(governance) {
        if (next == address(0)) revert ZeroAddress();
        emit OrchestratorSet(orchestrator, next);
        orchestrator = InitialAdmin.check(next);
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

    /// @notice ValidatorRegistryV2 `IValidatorStake` (X8): granted plus self stake of an
    ///         ACTIVE bond; zero once the node has left (exiting stake carries no weight).
    function stakeOf(uint256 tokenId) external view returns (uint256) {
        Bond storage b = _bonds[tokenId];
        return b.status == Status.Active ? b.granted + b.selfStake : 0;
    }

    /// @notice ValidatorRegistryV2 `IValidatorStake` (X8): s_min, the grant size; stake s_min
    ///         gives weight 1.
    function minStake() external view returns (uint256) {
        return grantGrains;
    }

    /// @notice When an exiting bond's grant returns to the pool and its self-stake unlocks.
    function exitTimes(uint256 tokenId) external view returns (uint64 grantReturnAt, uint64 unbondAt) {
        Bond storage b = _bonds[tokenId];
        return (b.grantReturnAt, b.unbondAt);
    }

    /// @notice The identity key recorded at the token's last grant (zero if never granted).
    function identityOfBond(uint256 tokenId) external view returns (bytes32) {
        return _bonds[tokenId].identity;
    }

    /// @dev Value enters only through addSelfStake and topUp (and the genesis balance).
    receive() external payable {
        revert PlainTransfer();
    }
}
