// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {SaltEconomics as E} from "../lib/SaltEconomics.sol";
import {Burner} from "../lib/Burner.sol";
import {ReentrancyGuard} from "../lib/ReentrancyGuard.sol";
import {InitialAdmin} from "../lib/InitialAdmin.sol";
import {IPausable} from "../governance/IPausable.sol";

/// @notice The staking contract's fee-share intake (E2-3 StakingTiers).
interface IFeeShareSink {
    function notifyReward() external payable;
}

/// @notice GovernedParameters (TOK1B GOV-S1 G1-2, chain#517): the governed marketplace fee.
interface IGovernedFee {
    function MARKETPLACE_FEE_BPS() external view returns (bytes32);
    function value(bytes32 id) external view returns (uint256);
}

/// @notice The treasury contract's intake (E2-5 Treasury).
interface ITreasuryDeposit {
    function deposit() external payable;
}

/// @title FeeRouter: the marketplace fee split (TOK1B ECON-S2 E2-2)
/// @notice White paper v0.4 H.6; planset 02 s4; TLA+ `specs/tla/tok1b/FeeRouter.tla` (T1-4);
///         BDD 04 F6; crosswalk X9.
///
///         A marketplace settles a job by sending its CLEARING amount v (what the job settled
///         at, never the poster's maximum; the marketplace refunds the rest itself) with
///         `settle`. The fee is v x 10%; of it 50% is burned, 25% goes to stakers and the
///         treasury takes the remainder, so burn + stakers + treasury = fee exactly and
///         fee + provider = v exactly (INV-F1). The provider's 90% is credited and pulled with
///         `withdraw`, so a payee that cannot receive never blocks settlement.
///
///         Burn: fees paid in SALT are burned directly through `Burner` (planset 02 s4). The
///         market buy-and-burn path for fees paid in other assets (an on-chain wSALT/USDC pool
///         within an oracle band, INV-F4) is not here: its delay and band are [open] in
///         salt-economics.toml and wait for the E2-6 oracle ADR. This router accepts SALT only.
///         The owner set that path's bounds on 2026-11-30 06:45Z (delay 86,400 s, band 200 bps);
///         they apply when the market path lands, not here.
///
///         Fee rate: read on every split from GovernedParameters (G1-2), where governance moves
///         it within [0, 1500] bps by at most 100 a change (INV-P1, INV-P3; owner 06:45Z). The
///         router fails closed: a value above FEES_MARKETPLACE_FEE_MAX_BPS reverts (A2C-09).
///
///         Shares are fractions of v from the generated SaltEconomics constants, so they scale
///         with the supply (SALT SUPPLY SCALE). Not upgradeable.
///
///         Ceremony (canonical TOK1B BIND/SEAL INTERFACE, codex LOG 08:41Z): the immutable
///         `ceremonyDeployer` binds EmergencyPause once with `bindPause`, then `seal()` (reverts
///         BindMissing without it). Nothing works before seal (NotSealed). `withdraw` is the
///         named pause function; `settle` is never paused, so the marketplace keeps settling
///         and providers' credits stay recorded during a pause.
contract FeeRouter is ReentrancyGuard {
    struct Split {
        uint256 fee;
        uint256 burn;
        uint256 stakers;
        uint256 treasury;
        uint256 provider;
    }

    uint256 internal constant BPS = 10_000;

    Burner public immutable burner;
    IFeeShareSink public immutable stakers;
    ITreasuryDeposit public immutable treasury;
    IGovernedFee public immutable params;
    bytes32 public immutable feeParamId;
    /// @notice The ceremony account that binds the pause and seals; powerless once sealed.
    address public immutable ceremonyDeployer;
    IPausable public pause;
    bool public isSealed;

    mapping(address => uint256) public owed;
    uint256 public totalOwed;

    event Settled(
        bytes32 indexed ref,
        address indexed payer,
        address indexed payee,
        uint256 value,
        uint256 burn,
        uint256 stakers,
        uint256 treasury,
        uint256 provider
    );
    event Withdrawn(address indexed payee, uint256 amount);
    event PauseBound(address indexed pause);
    event CeremonySealed();


    error ZeroAddress();
    error ZeroAmount();
    error NothingOwed();
    error PaymentFailed();
    error PlainTransfer();
    error FeeOutOfBounds(uint256 bps);
    error NotCeremonyDeployer(address caller);
    error AlreadyBound();
    error BindMissing();
    error Sealed();
    error NotSealed();

    modifier whenSealed() {
        if (!isSealed) revert NotSealed();
        _;
    }

    constructor(
        Burner burner_,
        IFeeShareSink stakers_,
        ITreasuryDeposit treasury_,
        IGovernedFee params_,
        address ceremonyDeployer_
    ) {
        if (
            address(burner_) == address(0) || address(stakers_) == address(0) || address(treasury_) == address(0)
                || address(params_) == address(0)
        ) {
            revert ZeroAddress();
        }
        burner = burner_;
        stakers = stakers_;
        treasury = treasury_;
        params = params_;
        feeParamId = params_.MARKETPLACE_FEE_BPS();
        // An explicit argument: under the CREATE2 factory msg.sender is the factory.
        ceremonyDeployer = InitialAdmin.check(ceremonyDeployer_);
    }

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

    /// @notice The governed fee in bps, bounded (fail closed).
    function feeBps() public view returns (uint256 bps) {
        bps = params.value(feeParamId);
        if (bps > E.FEES_MARKETPLACE_FEE_MAX_BPS) revert FeeOutOfBounds(bps);
    }

    /// @notice The INV-F1 split of a job value v. Treasury takes the remainder of the fee.
    function split(uint256 v) public view returns (Split memory s) {
        s = splitAt(v, feeBps());
    }

    /// @notice The split of v at a given fee rate.
    function splitAt(uint256 v, uint256 feeBps_) public pure returns (Split memory s) {
        s.fee = v * feeBps_ / BPS;
        s.burn = s.fee * E.FEES_BURN_SHARE_BPS / BPS;
        s.stakers = s.fee * E.FEES_STAKERS_SHARE_BPS / BPS;
        s.treasury = s.fee - s.burn - s.stakers;
        s.provider = v - s.fee;
    }

    /// @notice Settle one job at its clearing amount `msg.value` for `payee`.
    /// @param ref The marketplace's job reference, for the event log only.
    function settle(bytes32 ref, address payee) external payable whenSealed nonReentrant returns (Split memory s) {
        if (msg.value == 0) revert ZeroAmount();
        if (payee == address(0)) revert ZeroAddress();
        s = split(msg.value);
        owed[payee] += s.provider;
        totalOwed += s.provider;
        emit Settled(ref, msg.sender, payee, msg.value, s.burn, s.stakers, s.treasury, s.provider);
        if (s.burn != 0) burner.burn{value: s.burn}();
        if (s.stakers != 0) stakers.notifyReward{value: s.stakers}();
        if (s.treasury != 0) treasury.deposit{value: s.treasury}();
    }

    /// @notice Pull everything credited to the caller.
    function withdraw() external whenSealed nonReentrant {
        if (pause.isPaused(address(this))) revert IPausable.ContractPaused(address(this));
        uint256 amount = owed[msg.sender];
        if (amount == 0) revert NothingOwed();
        owed[msg.sender] = 0;
        totalOwed -= amount;
        emit Withdrawn(msg.sender, amount);
        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert PaymentFailed();
    }

    /// @dev Value enters only through `settle`.
    receive() external payable {
        revert PlainTransfer();
    }
}
