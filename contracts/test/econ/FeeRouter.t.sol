// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";
import {Burner} from "../../src/lib/Burner.sol";
import {FeeRouter, IFeeShareSink, ITreasuryDeposit, IGovernedFee} from "../../src/econ/FeeRouter.sol";
import {IPausable} from "../../src/governance/IPausable.sol";
import {InitialAdmin} from "../../src/lib/InitialAdmin.sol";
import {PauseCheck} from "../helpers/PauseSwitch.sol";

/// @dev Test fixture: the GovernedParameters fee slot (chain#517 enforces bounds and steps;
///      this fixture lets the test set any value to prove the router reads it and fails closed).
contract FeeParamFixture is IGovernedFee {
    bytes32 public constant MARKETPLACE_FEE_BPS = keccak256("fees.marketplace_fee_bps");
    uint256 public v = E.FEES_MARKETPLACE_FEE_BPS;

    function set(uint256 x) external {
        v = x;
    }

    function value(bytes32 id) external view returns (uint256) {
        require(id == MARKETPLACE_FEE_BPS, "unknown id");
        return v;
    }
}

/// @dev Test fixture: records what the staking contract (E2-3) is sent.
contract SinkFixture is IFeeShareSink, ITreasuryDeposit {
    uint256 public notified;
    uint256 public deposited;

    function notifyReward() external payable {
        notified += msg.value;
    }

    function deposit() external payable {
        deposited += msg.value;
    }
}

/// @dev Test fixture: a marketplace that escrows the poster's maximum and settles at the
///         clearing price through the router, refunding the rest (the L8 WorkMarket pattern).
contract MarketFixture {
    FeeRouter internal router;
    mapping(address => uint256) public refunds;

    constructor(FeeRouter r) {
        router = r;
    }

    function postAndSettle(address provider, uint256 clearing) external payable {
        require(clearing <= msg.value, "clearing above max");
        router.settle{value: clearing}(keccak256(abi.encode(provider, clearing)), provider);
        refunds[msg.sender] += msg.value - clearing;
    }
}

/// @dev Test fixture: a payee that re-enters on withdrawal.
contract ReenteringPayee {
    FeeRouter internal router;

    constructor(FeeRouter r) {
        router = r;
    }

    function pull() external {
        router.withdraw();
    }

    receive() external payable {
        router.withdraw();
    }
}

/// @title FeeRouterTest: TOK1B ECON-S2 E2-2, BDD 04 F6, TLA+ FeeRouter (T1-4)
/// @notice INV-F1: burn + stakers + treasury = fee exactly, fee + provider = job value; the
///         treasury share is the remainder so no grain is lost (the `floor_each` negative).
///         SALT-paid fees burn directly (INV-F4's market path waits for the oracle ADR).
contract FeeRouterTest is PauseCheck {
    uint256 internal constant BPS = 10_000;

    Burner internal burner;
    SinkFixture internal stakers;
    SinkFixture internal treasury;
    FeeRouter internal router;
    address internal provider = makeAddr("provider");
    address internal poster = makeAddr("poster");
    FeeParamFixture internal params;
    address internal ceremony = makeAddr("ceremonyDeployer");

    function setUp() public {
        burner = new Burner();
        stakers = new SinkFixture();
        treasury = new SinkFixture();
        params = new FeeParamFixture();
        router = new FeeRouter(burner, stakers, treasury, params, ceremony);
        _deployPauseSwitch();
        vm.prank(ceremony);
        router.bindPause(IPausable(address(pauseSwitch)));
        vm.prank(ceremony);
        router.seal();
        vm.deal(poster, E.MAX_SUPPLY_GRAINS);
    }

    function test_constructorRefusesZero() public {
        vm.expectRevert(FeeRouter.ZeroAddress.selector);
        new FeeRouter(Burner(payable(address(0))), stakers, treasury, params, ceremony);
        vm.expectRevert(FeeRouter.ZeroAddress.selector);
        new FeeRouter(burner, IFeeShareSink(address(0)), treasury, params, ceremony);
        vm.expectRevert(FeeRouter.ZeroAddress.selector);
        new FeeRouter(burner, stakers, ITreasuryDeposit(address(0)), params, ceremony);
        vm.expectRevert(FeeRouter.ZeroAddress.selector);
        new FeeRouter(burner, stakers, treasury, IGovernedFee(address(0)), ceremony);
    }

    // ---------------------------------------------------------------- ceremony bind/seal + pause

    function test_nothingWorksBeforeSeal() public {
        FeeRouter r = new FeeRouter(burner, stakers, treasury, params, ceremony);
        vm.prank(poster);
        vm.expectRevert(FeeRouter.NotSealed.selector);
        r.settle{value: 1000}(bytes32("x"), provider);
        vm.prank(provider);
        vm.expectRevert(FeeRouter.NotSealed.selector);
        r.withdraw();
    }

    function test_bindAndSealOnlyCeremonyOnce() public {
        FeeRouter r = new FeeRouter(burner, stakers, treasury, params, ceremony);
        IPausable sw = IPausable(address(pauseSwitch));
        vm.prank(poster);
        vm.expectRevert(abi.encodeWithSelector(FeeRouter.NotCeremonyDeployer.selector, poster));
        r.bindPause(sw);
        vm.prank(ceremony);
        vm.expectRevert(FeeRouter.BindMissing.selector);
        r.seal();
        vm.prank(ceremony);
        r.bindPause(sw);
        vm.prank(ceremony);
        vm.expectRevert(FeeRouter.AlreadyBound.selector);
        r.bindPause(sw);
        vm.prank(ceremony);
        r.seal();
        vm.prank(ceremony);
        vm.expectRevert(FeeRouter.Sealed.selector);
        r.seal();
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        new FeeRouter(burner, stakers, treasury, params, InitialAdmin.CREATE2_FACTORY);
    }

    /// withdraw is the named pause function; settle keeps working during a pause.
    function test_withdrawHonoursThePauseSettleDoesNot() public {
        vm.prank(poster);
        router.settle{value: 1000}(bytes32("a"), provider);
        assertPauseBlocks(address(router), provider, abi.encodeCall(FeeRouter.withdraw, ()));
        pauseSwitch.set(address(router), true);
        vm.prank(poster);
        router.settle{value: 1000}(bytes32("b"), provider);
        assertEq(router.owed(provider), 1800, "credits still recorded while paused");
        pauseSwitch.set(address(router), false);
        vm.prank(provider);
        router.withdraw();
        assertEq(router.owed(provider), 0);
    }

    // A2C-09: the split reads the governed fee (owner 06:45Z: [0, 1500] bps) and fails closed.
    function test_splitReadsGovernedFee() public {
        assertEq(router.feeBps(), E.FEES_MARKETPLACE_FEE_BPS);
        params.set(1500);
        FeeRouter.Split memory s = router.split(1000);
        assertEq(s.fee, 150);
        assertEq(s.burn + s.stakers + s.treasury, s.fee);
        params.set(0);
        assertEq(router.split(1000).provider, 1000, "fee 0: provider takes all");
        params.set(E.FEES_MARKETPLACE_FEE_MAX_BPS + 1);
        vm.expectRevert(abi.encodeWithSelector(FeeRouter.FeeOutOfBounds.selector, E.FEES_MARKETPLACE_FEE_MAX_BPS + 1));
        router.split(1000);
        vm.deal(poster, 1000);
        vm.prank(poster);
        vm.expectRevert(abi.encodeWithSelector(FeeRouter.FeeOutOfBounds.selector, E.FEES_MARKETPLACE_FEE_MAX_BPS + 1));
        router.settle{value: 1000}(bytes32("x"), provider);
    }

    function testFuzz_splitExactAtAnyGovernedRate(uint256 v, uint256 bps) public view {
        v = bound(v, 0, E.MAX_SUPPLY_GRAINS);
        bps = bound(bps, 0, E.FEES_MARKETPLACE_FEE_MAX_BPS);
        FeeRouter.Split memory s = router.splitAt(v, bps);
        assertEq(s.burn + s.stakers + s.treasury, s.fee);
        assertEq(s.fee + s.provider, v);
    }

    // F6 "Fee split is exact": fee 0.10 V; 0.05 V burn, 0.025 V stakers, 0.025 V treasury.
    function test_splitMatchesThePaperOnARoundJob() public view {
        uint256 v = 1000 * E.GRAINS_PER_SALT;
        FeeRouter.Split memory s = router.split(v);
        assertEq(s.fee, v * E.FEES_MARKETPLACE_FEE_BPS / BPS, "10%");
        assertEq(s.burn, v * 5 / 100, "5% of V burned");
        assertEq(s.stakers, v * 25 / 1000, "2.5% of V to stakers");
        assertEq(s.treasury, v * 25 / 1000, "2.5% of V to treasury");
        assertEq(s.provider, v * 9 / 10, "90% to the provider");
    }

    // The FeeRouter negative (floor_each): flooring each share would lose a grain here.
    function test_remainderGoesToTreasuryNoGrainLost() public view {
        uint256 v = 30; // fee 3 grains: burn 1, stakers 0, treasury 2
        FeeRouter.Split memory s = router.split(v);
        assertEq(s.fee, 3);
        assertEq(s.burn, 1);
        assertEq(s.stakers, 0);
        assertEq(s.treasury, 2, "remainder, not floor(0.75)");
        assertEq(s.burn + s.stakers + s.treasury, s.fee);
        uint256 flooredEach = s.fee * E.FEES_BURN_SHARE_BPS / BPS + s.fee * E.FEES_STAKERS_SHARE_BPS / BPS
            + s.fee * E.FEES_TREASURY_SHARE_BPS / BPS;
        assertLt(flooredEach, s.fee, "the seeded bug would leak");
    }

    function testFuzz_splitIsExact(uint256 v) public view {
        v = bound(v, 0, E.MAX_SUPPLY_GRAINS);
        FeeRouter.Split memory s = router.split(v);
        assertEq(s.burn + s.stakers + s.treasury, s.fee, "INV-F1");
        assertEq(s.fee + s.provider, v, "fee + provider = job value");
        assertLe(s.fee, v * E.FEES_MARKETPLACE_FEE_BPS / BPS);
    }

    function testFuzz_settleMovesEveryGrain(uint256 v) public {
        v = bound(v, 1, E.MAX_SUPPLY_GRAINS / 10);
        FeeRouter.Split memory s = router.split(v);
        vm.prank(poster);
        router.settle{value: v}(bytes32("job"), provider);
        assertEq(address(burner).balance, s.burn, "burned");
        assertEq(stakers.notified(), s.stakers, "stakers");
        assertEq(treasury.deposited(), s.treasury, "treasury");
        assertEq(router.owed(provider), s.provider, "provider credited");
        assertEq(address(router).balance, router.totalOwed(), "router holds only what it owes");
        assertEq(router.totalOwed(), s.provider);
    }

    // The marketplace pays the clearing price, not the poster's maximum.
    function test_marketPaysClearingPriceNotMaximum() public {
        MarketFixture m = new MarketFixture(router);
        uint256 maxPrice = 500 * E.GRAINS_PER_SALT;
        uint256 clearing = 320 * E.GRAINS_PER_SALT;
        vm.prank(poster);
        m.postAndSettle{value: maxPrice}(provider, clearing);
        FeeRouter.Split memory s = router.split(clearing);
        assertEq(s.fee + s.provider, clearing);
        assertEq(router.owed(provider), clearing * 9 / 10);
        assertEq(address(burner).balance + stakers.notified() + treasury.deposited(), clearing / 10, "fee on clearing");
        assertEq(m.refunds(poster), maxPrice - clearing, "the rest goes back to the poster");
    }

    function test_settleRefusesZero() public {
        vm.prank(poster);
        vm.expectRevert(FeeRouter.ZeroAmount.selector);
        router.settle{value: 0}(bytes32(0), provider);
        vm.prank(poster);
        vm.expectRevert(FeeRouter.ZeroAddress.selector);
        router.settle{value: 1}(bytes32(0), address(0));
    }

    function test_withdrawPaysOwedOnce() public {
        uint256 v = 100 * E.GRAINS_PER_SALT;
        vm.prank(poster);
        router.settle{value: v}(bytes32("a"), provider);
        vm.prank(poster);
        router.settle{value: v}(bytes32("b"), provider);
        uint256 before = provider.balance;
        vm.prank(provider);
        router.withdraw();
        assertEq(provider.balance - before, 2 * v * 9 / 10);
        assertEq(router.owed(provider), 0);
        assertEq(address(router).balance, 0);
        vm.prank(provider);
        vm.expectRevert(FeeRouter.NothingOwed.selector);
        router.withdraw();
    }

    function test_withdrawNotReentrant() public {
        ReenteringPayee evil = new ReenteringPayee(router);
        vm.prank(poster);
        router.settle{value: 1000}(bytes32("x"), address(evil));
        vm.expectRevert(FeeRouter.PaymentFailed.selector);
        evil.pull();
        assertEq(router.owed(address(evil)), 900, "credit kept");
    }

    function test_plainTransferReverts() public {
        vm.prank(poster);
        (bool ok,) = address(router).call{value: 1}("");
        assertFalse(ok);
    }

    // SALT SUPPLY SCALE: the split is a fraction of the job value, so a 1/1000 scale of a
    // job divides every share by exactly 1,000 and the smallest SALT-sized job keeps a fee.
    function test_splitScalesWithSupply() public view {
        uint256 v = E.MAX_SUPPLY_GRAINS / 1_000_000; // any job size that is a multiple of 1e7 grains
        FeeRouter.Split memory big = router.split(v);
        FeeRouter.Split memory small = router.split(v / 1000);
        assertEq(small.fee * 1000, big.fee);
        assertEq(small.burn * 1000, big.burn);
        assertEq(small.stakers * 1000, big.stakers);
        assertEq(small.treasury * 1000, big.treasury);
        assertEq(small.provider * 1000, big.provider);
        assertGt(router.split(E.GRAINS_PER_SALT).stakers, 0, "one SALT job still pays every share");
    }
}
