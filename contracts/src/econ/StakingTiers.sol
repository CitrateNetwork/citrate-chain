// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {SaltEconomics as E} from "../lib/SaltEconomics.sol";
import {ReentrancyGuard} from "../lib/ReentrancyGuard.sol";
import {IFeeShareSink} from "./FeeRouter.sol";

/// @title StakingTiers: staking for the marketplace fee share (TOK1B ECON-S2 E2-3)
/// @notice White paper v0.4 G.4; planset 02 s4; TLA+ `specs/tla/tok1b/FeeRouter.tla` (T1-4,
///         PrincipalKept); crosswalk X9. Holders stake native SALT flexibly or for 3, 6 or 12
///         months; each position earns the stakers' 25% of the marketplace fee (FeeRouter) in
///         proportion to principal x the tier multiplier (1.0, 1.1, 1.25, 1.5), all from the
///         generated `SaltEconomics.stakingTier` table (INV-F5: multipliers fixed by tier).
///         Principal is returned exactly on exit, never reduced (INV-F5). A position gives no
///         consensus weight and no votes (INV-F2): nothing here is read by the registry or the
///         governor.
///
///         Fee share only: each fee share is streamed to stakers over `rewardPeriodSeconds`
///         (added to whatever is still streaming), and accrues per second per unit of weight
///         (principal x multiplier bps), so a position earns only for the time it is staked: a
///         stake and unstake wrapped around one FeeRouter settlement captures almost nothing
///         of it (internal audit A2C-10). Shares that stream while nothing is staked, and
///         integer remainders, are carried into the next stream, so the contract never pays
///         out more than it received. `rewardPeriodSeconds` is a constructor input (no source
///         fixes it yet; `staking.reward_period_seconds` asked of the owner).
///
///         Any holder may stake and payouts need no membership token (owner 2026-11-30 06:45Z,
///         Q22 (a)); the loyalty multiplier is 1.0x, so there is none to apply. Not upgradeable;
///         no owner.
contract StakingTiers is IFeeShareSink, ReentrancyGuard {
    struct Position {
        address owner;
        uint8 tier;
        uint64 unlockAt;
        uint256 principal;
        uint256 weight;
        uint256 debt;
    }

    /// @dev 1e18 keeps weight x accPerWeight far below 2^256 even when a one-grain position
    ///      absorbs large fee shares (weight <= 1.5e31, so accPerWeight may reach 7e45); the
    ///      precision lost per distribution is carried, not dropped.
    uint256 internal constant ACC = 1e18;

    uint256 public immutable rewardPeriodSeconds;

    uint256 public accPerWeight;
    uint256 public totalWeight;
    uint256 public totalPrincipal;
    /// @notice Fee share received but not yet streamed (whole grains).
    uint256 public carry;
    /// @notice Stream rate in grains x ACC per second, until `periodFinish`.
    uint256 public rateScaled;
    uint64 public periodFinish;
    uint64 public lastUpdate;
    uint256 public positionCount;
    mapping(uint256 => Position) internal _positions;

    event Staked(uint256 indexed id, address indexed owner, uint8 tier, uint256 principal, uint64 unlockAt);
    event RewardNotified(address indexed from, uint256 amount, uint256 carried);
    event Claimed(uint256 indexed id, address indexed owner, uint256 amount);
    event Unstaked(uint256 indexed id, address indexed owner, uint256 principal, uint256 reward);

    error BadTier(uint256 tier);
    error ZeroAmount();
    error Unauthorized(address caller);
    error NoPosition(uint256 id);
    error StillLocked(uint64 unlockAt);
    error PaymentFailed();
    error PlainTransfer();

    constructor(uint256 rewardPeriodSeconds_) {
        if (rewardPeriodSeconds_ == 0) revert ZeroAmount();
        rewardPeriodSeconds = rewardPeriodSeconds_;
        lastUpdate = uint64(block.timestamp);
    }

    // ------------------------------------------------------------------ intake

    /// @notice The FeeRouter's stakers share (anyone may add to it).
    function notifyReward() external payable {
        _update();
        uint256 total = (msg.value + carry) * ACC;
        carry = 0;
        if (periodFinish > block.timestamp) total += (periodFinish - block.timestamp) * rateScaled;
        rateScaled = total / rewardPeriodSeconds;
        // The integer remainder of the rate (under one grain) is carried in whole grains.
        // `%` is exactly total - rateScaled * rewardPeriodSeconds, without dividing first.
        carry = (total % rewardPeriodSeconds) / ACC;
        periodFinish = uint64(block.timestamp + rewardPeriodSeconds);
        lastUpdate = uint64(block.timestamp);
        emit RewardNotified(msg.sender, msg.value, carry);
    }

    /// @dev Stream from lastUpdate to min(now, periodFinish) into the accumulator, or into
    ///      `carry` while nothing is staked.
    function _update() internal {
        uint256 t = block.timestamp < periodFinish ? block.timestamp : periodFinish;
        if (t <= lastUpdate) return;
        uint256 streamed = (t - lastUpdate) * rateScaled;
        if (totalWeight == 0) {
            carry += streamed / ACC;
        } else {
            uint256 inc = streamed / totalWeight;
            accPerWeight += inc;
            // What the floored increment leaves undistributed goes back to carry
            // (`%` is exactly streamed - inc * totalWeight).
            carry += (streamed % totalWeight) / ACC;
        }
        lastUpdate = uint64(t);
    }

    // ------------------------------------------------------------------ positions

    function stake(uint8 tier) external payable returns (uint256 id) {
        if (tier >= E.STAKING_TIER_COUNT) revert BadTier(tier);
        if (msg.value == 0) revert ZeroAmount();
        _update();
        (uint256 lockMonths, uint256 multiplierBps) = E.stakingTier(tier);
        uint64 unlockAt = uint64(block.timestamp + lockMonths * E.UNITS_SECONDS_PER_MONTH);
        uint256 weight = msg.value * multiplierBps;
        id = ++positionCount;
        _positions[id] = Position({
            owner: msg.sender,
            tier: tier,
            unlockAt: unlockAt,
            principal: msg.value,
            weight: weight,
            // Rounded up, so a position never claims a grain distributed before it joined.
            debt: _ceilDiv(weight * accPerWeight, ACC)
        });
        totalWeight += weight;
        totalPrincipal += msg.value;
        emit Staked(id, msg.sender, tier, msg.value, unlockAt);
    }

    function claim(uint256 id) external nonReentrant {
        _update();
        Position storage p = _owned(id);
        uint256 r = _pending(p);
        p.debt += r;
        emit Claimed(id, msg.sender, r);
        _pay(msg.sender, r);
    }

    /// @notice Exit after the lock: exactly the principal plus the accrued fee share.
    function unstake(uint256 id) external nonReentrant {
        _update();
        Position storage p = _owned(id);
        if (block.timestamp < p.unlockAt) revert StillLocked(p.unlockAt);
        uint256 principal = p.principal;
        uint256 r = _pending(p);
        totalWeight -= p.weight;
        totalPrincipal -= principal;
        delete _positions[id];
        emit Unstaked(id, msg.sender, principal, r);
        _pay(msg.sender, principal + r);
    }

    // ------------------------------------------------------------------ views

    function pending(uint256 id) external view returns (uint256) {
        Position storage p = _positions[id];
        if (p.owner == address(0)) revert NoPosition(id);
        uint256 acc = accPerWeight;
        uint256 t = block.timestamp < periodFinish ? block.timestamp : periodFinish;
        if (t > lastUpdate && totalWeight != 0) acc += (t - lastUpdate) * rateScaled / totalWeight;
        uint256 accrued = p.weight * acc / ACC;
        return accrued > p.debt ? accrued - p.debt : 0;
    }

    function positionOf(uint256 id)
        external
        view
        returns (address owner, uint8 tier, uint64 unlockAt, uint256 principal, uint256 weight)
    {
        Position storage p = _positions[id];
        return (p.owner, p.tier, p.unlockAt, p.principal, p.weight);
    }

    // ------------------------------------------------------------------ internal

    function _owned(uint256 id) internal view returns (Position storage p) {
        p = _positions[id];
        if (p.owner == address(0)) revert NoPosition(id);
        if (p.owner != msg.sender) revert Unauthorized(msg.sender);
    }

    function _pending(Position storage p) internal view returns (uint256) {
        uint256 accrued = p.weight * accPerWeight / ACC;
        return accrued > p.debt ? accrued - p.debt : 0;
    }

    function _ceilDiv(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > 0 ? (a - 1) / b + 1 : 0;
    }

    function _pay(address to, uint256 amount) internal {
        if (amount > 0) {
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert PaymentFailed();
        }
    }

    /// @dev Value enters only through `stake` and `notifyReward`.
    receive() external payable {
        revert PlainTransfer();
    }
}
