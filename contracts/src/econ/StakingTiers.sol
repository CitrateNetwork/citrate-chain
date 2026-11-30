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
///         Fee share only: rewards accrue per unit of weight (principal x multiplier bps) with
///         a 1e18 accumulator. Fee shares that arrive while nothing is staked, and the integer
///         remainder of each distribution, are carried to the next distribution, so the
///         contract never pays out more than it received.
///
///         Not here, by the sources: the loyalty multiplier (`staking.loyalty_multiplier` is
///         [open] in salt-economics.toml). Not upgradeable; no owner.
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

    uint256 public accPerWeight;
    uint256 public totalWeight;
    uint256 public totalPrincipal;
    /// @notice Fee share received but not yet credited to any weight.
    uint256 public carry;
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

    // ------------------------------------------------------------------ intake

    /// @notice The FeeRouter's stakers share (anyone may add to it).
    function notifyReward() external payable {
        uint256 amount = msg.value + carry;
        if (totalWeight == 0 || amount == 0) {
            carry = amount;
            emit RewardNotified(msg.sender, msg.value, carry);
            return;
        }
        uint256 inc = amount * ACC / totalWeight;
        accPerWeight += inc;
        // Count the distributed part rounded up, so the positions' floored shares never sum
        // above what this contract received; the rest is carried.
        carry = amount - _ceilDiv(inc * totalWeight, ACC);
        emit RewardNotified(msg.sender, msg.value, carry);
    }

    // ------------------------------------------------------------------ positions

    function stake(uint8 tier) external payable returns (uint256 id) {
        if (tier >= E.STAKING_TIER_COUNT) revert BadTier(tier);
        if (msg.value == 0) revert ZeroAmount();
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
        Position storage p = _owned(id);
        uint256 r = _pending(p);
        p.debt += r;
        emit Claimed(id, msg.sender, r);
        _pay(msg.sender, r);
    }

    /// @notice Exit after the lock: exactly the principal plus the accrued fee share.
    function unstake(uint256 id) external nonReentrant {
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
        return _pending(p);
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
        return a == 0 ? 0 : (a - 1) / b + 1;
    }

    function _pay(address to, uint256 amount) internal {
        if (amount == 0) return;
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert PaymentFailed();
    }

    /// @dev Value enters only through `stake` and `notifyReward`.
    receive() external payable {
        revert PlainTransfer();
    }
}
