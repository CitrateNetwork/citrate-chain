// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import "forge-std/Test.sol";

/// @title GrantedStakeHandler: TOK1B A1-3 property suite for the node grant pool
/// @notice INV-G1 granted stake is never circulating and never transferable; INV-G2 released granted
///         stake returns to the pool; INV-G3 slashing takes self-stake first and slashed granted
///         stake returns to the pool, never paid out; INV-G4 treasury top-ups per year <= 1% of
///         supply; INV-G5 a slashed identity cannot receive a new grant.
///         Target-agnostic: a concrete handler wires one pool in through the hooks below. The
///         handler is the grant orchestrator, the evidence submitter and the treasury. Token id i
///         is held by actors[i]. Supply and the grant size are named constants of the handler
///         (the generated SaltEconomics constants replace them when E0-2 lands).
abstract contract GrantedStakeHandler is Test {
    uint256 public constant N = 4;
    uint256 public constant INITIAL_ACTOR_BALANCE = 1_000 ether;

    address[] public actors;
    address public attacker = address(uint160(0xBAD0));

    // ghosts
    uint256 public funded; // genesis bucket + every successful top-up
    mapping(uint256 => uint256) public toppedUpInYear;
    uint256 public topUpCapBreaches; // INV-G4
    mapping(uint256 => uint256) public selfBonded; // actor's own SALT currently bonded
    mapping(uint256 => uint256) public selfSlashed; // actor's own SALT taken by slashing
    mapping(uint256 => bool) public everSlashed;
    uint256 public grantAfterSlash; // INV-G5
    uint256 public exitLeftGranted; // INV-G2
    uint256 public slashOrderBreaches; // INV-G3
    uint256 public attackerSuccesses; // INV-G1 (non-transferable)

    constructor() {
        for (uint256 i = 0; i < N; i++) {
            address a = address(uint160(0xC0FFEE0 + i));
            actors.push(a);
            vm.deal(a, INITIAL_ACTOR_BALANCE);
        }
    }

    // ---- hooks ----
    function supply() public view virtual returns (uint256);
    function custody() public view virtual returns (address);
    function pool() public view virtual returns (uint256);
    function granted(uint256 id) public view virtual returns (uint256);
    function selfStake(uint256 id) public view virtual returns (uint256);
    function _grant(uint256 id) internal virtual returns (bool);
    function _bondSelf(uint256 id, uint256 amount) internal virtual returns (bool);
    /// Release or exit. Self-stake may come back now or only after an unbonding withdraw.
    function _exit(uint256 id) internal virtual returns (bool);
    /// Withdraw unbonded self-stake to the holder. A pool that returns it at exit returns false.
    function _withdrawSelf(uint256) internal virtual returns (bool) {
        return false;
    }
    /// Slash `amount` (the pool may take more, e.g. the whole bond). Returns the amount it took.
    function _slash(uint256 id, uint256 amount) internal virtual returns (bool ok, uint256 taken);
    function _topUp(uint256 amount) internal virtual returns (bool);
    /// The pool's INV-G4 year window for the current block (default: 365-day years from time 0).
    function _year() internal view virtual returns (uint256) {
        return block.timestamp / 365 days;
    }
    /// A non-authorised caller tries value-moving path `which` on token `id`. True = it succeeded.
    function _attack(address caller, uint256 id, uint8 which) internal virtual returns (bool);

    function totalGranted() public view returns (uint256 t) {
        for (uint256 i = 0; i < N; i++) t += granted(i);
    }

    // ---- fuzzed actions ----
    function grant(uint256 seed) external {
        uint256 id = seed % N;
        bool slashedBefore = everSlashed[id];
        if (_grant(id) && slashedBefore) grantAfterSlash++;
    }

    function bondSelf(uint256 seed, uint256 amount) external {
        uint256 id = seed % N;
        amount = bound(amount, 1, actors[id].balance == 0 ? 1 : actors[id].balance);
        if (actors[id].balance < amount) return;
        if (_bondSelf(id, amount)) selfBonded[id] += amount;
    }

    function exit(uint256 seed) external {
        uint256 id = seed % N;
        uint256 s0 = selfStake(id);
        if (!_exit(id)) return;
        if (granted(id) != 0) exitLeftGranted++;
        selfBonded[id] -= s0 - selfStake(id); // self-stake is the member's own and may come back
    }

    function withdrawSelf(uint256 seed) external {
        uint256 id = seed % N;
        uint256 s0 = selfStake(id);
        if (_withdrawSelf(id)) selfBonded[id] -= s0 - selfStake(id);
    }

    function slash(uint256 seed, uint256 amount) external {
        uint256 id = seed % N;
        uint256 s0 = selfStake(id);
        uint256 g0 = granted(id);
        amount = bound(amount, 1, s0 + g0 + 1);
        (bool ok, uint256 taken) = _slash(id, amount);
        if (!ok) return;
        everSlashed[id] = true;
        amount = taken;
        uint256 fromSelf = amount < s0 ? amount : s0;
        uint256 rest = amount - fromSelf;
        uint256 fromGrant = rest < g0 ? rest : g0;
        if (selfStake(id) != s0 - fromSelf || granted(id) != g0 - fromGrant) slashOrderBreaches++;
        selfBonded[id] -= fromSelf;
        selfSlashed[id] += fromSelf;
    }

    function topUp(uint256 amount) external {
        amount = bound(amount, 1, supply() / 50);
        vm.deal(address(this), address(this).balance + amount);
        if (!_topUp(amount)) return;
        funded += amount;
        uint256 y = _year();
        toppedUpInYear[y] += amount;
        if (toppedUpInYear[y] > supply() / 100) topUpCapBreaches++;
    }

    function attack(uint256 seed, uint8 which) external {
        address caller = (seed % 2 == 0) ? attacker : actors[(seed / 2 + 1) % N];
        if (_attack(caller, seed % N, which)) attackerSuccesses++;
    }

    function warp(uint256 dt) external {
        vm.warp(block.timestamp + bound(dt, 1, 120 days));
    }

    // ---- properties ----
    /// INV-G1/G2/G3: granted principal never leaves the pool system: pool + granted = funded.
    function checkGrantedPrincipalConserved() public view returns (bool) {
        return pool() + totalGranted() == funded;
    }

    /// INV-G1: the SALT behind pool and grants is held by the custody contract, not by anyone else.
    function checkCustodyHoldsPoolAndGrants() public view returns (bool) {
        return custody().balance >= pool() + totalGranted();
    }

    /// INV-G1 (non-circulating): a member's wallet holds exactly what it started with, less its own
    /// bonded and slashed self-stake. Any granted SALT that reached a wallet breaks this.
    function checkNoGrantReachesAWallet() public view returns (bool) {
        for (uint256 i = 0; i < N; i++) {
            if (actors[i].balance != INITIAL_ACTOR_BALANCE - selfBonded[i] - selfSlashed[i]) return false;
        }
        return true;
    }

    function checkExitReturnsGrantToPool() public view returns (bool) {
        return exitLeftGranted == 0;
    }

    function checkSlashOrder() public view returns (bool) {
        return slashOrderBreaches == 0;
    }

    function checkTopUpCap() public view returns (bool) {
        return topUpCapBreaches == 0;
    }

    function checkNoGrantAfterSlash() public view returns (bool) {
        return grantAfterSlash == 0;
    }

    function checkAttackerNeverSucceeds() public view returns (bool) {
        return attackerSuccesses == 0;
    }
}
