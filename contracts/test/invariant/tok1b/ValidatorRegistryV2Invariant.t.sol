// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {ValidatorRegistryV2} from "../../../src/consensus/ValidatorRegistryV2.sol";
import {SaltEconomics as E} from "../../../src/lib/SaltEconomics.sol";
import {Burner} from "../../../src/lib/Burner.sol";
import {NodeGrantPool} from "../../../src/econ/NodeGrantPool.sol";
import {IPausable} from "../../../src/governance/IPausable.sol";
import {EligibilityFixture} from "../../econ/NodeGrantPool.t.sol";
import {FixtureSBT, FixtureAttestors, FixtureGovernor} from "../../consensus/ValidatorRegistryV2.t.sol";
import {SigOracles} from "../../consensus/helpers/SigOracles.sol";
import {Vr2Signer, Vr2Votes} from "../../consensus/helpers/Vr2Signer.sol";

contract NeverPaused {
    function isPaused(address) external pure returns (bool) {
        return false;
    }
}

/// @notice Actors against ValidatorRegistryV2 + the REAL NodeGrantPool, with the signature oracles
///         (no mocked verifier, so forgeries fail). Token 0 and 1 are honest (never sign two
///         blocks at one height), token 2 is the malicious validator (equivocates), and the
///         attacker owns its own keys and may additionally break ONE signature scheme per attempt
///         (it obtains the victim's valid Ed25519 OR ML-DSA signatures, never both), which is the
///         ADR_CONSENSUS_PQ 4.5 adversary. The compromised ceremony deployer keeps trying to rebind
///         after the seal. Ghost state records what every invariant needs.
contract Vr2Handler is Test {
    uint256 internal constant N = 3;
    uint256 internal constant HONEST = 2; // tokens [0, HONEST) are honest
    uint256 internal constant EVIL = 2;
    bytes32 internal constant GENESIS = keccak256("tok1b-genesis");
    bytes internal constant VOTE_CTX = "citrate-consensus/v1/vote";
    bytes internal constant POP_CTX = "citrate-validator-pq-pop/v1";

    ValidatorRegistryV2 public reg;
    NodeGrantPool public pool;
    FixtureSBT public sbt;
    FixtureGovernor public gov;
    Burner public burner;
    address public deployer;

    Vr2Signer[N] internal signers;
    Vr2Signer public attacker;
    address[N] public holders;
    uint256[N] public tokens;
    bytes32[N] public nodes;
    mapping(uint256 => Vr2Signer.Keys[]) internal _keys; // every key set a token ever bound

    struct Evidence {
        uint256 who;
        bytes32 ed;
        bytes va;
        bytes sa;
        bytes pa;
        bytes vb;
        bytes sb;
        bytes pb;
        uint64 epoch;
    }

    Evidence[] internal _evidence;

    // ── ghost state ──
    mapping(uint256 => uint256) public slashEvents;
    mapping(uint256 => bool) public validEvidenceExists;
    uint256 public deployerWins;
    uint256 public squatWins;
    uint256 public forgedSlashes;
    uint256 public missedValid; // genuine, fresh, unused dual evidence that failed to land
    uint256 public earlyUnlocks;
    uint256 public genesisWrites;
    bytes32 public firstGenesisHash;
    uint256 public deposited;
    uint256 public withdrawn;
    uint256 public burned;
    uint256 public initialFunding;
    mapping(bytes4 => uint256) public calls;

    constructor(
        ValidatorRegistryV2 reg_,
        NodeGrantPool pool_,
        FixtureSBT sbt_,
        FixtureGovernor gov_,
        Burner burner_,
        address deployer_
    ) {
        reg = reg_;
        pool = pool_;
        sbt = sbt_;
        gov = gov_;
        burner = burner_;
        deployer = deployer_;
        initialFunding = address(pool_).balance;
        attacker = new Vr2Signer();
        for (uint256 i; i < N; ++i) {
            signers[i] = new Vr2Signer();
            holders[i] = address(uint160(0x1000 + i));
            vm.deal(holders[i], 1_000 * E.GRAINS_PER_SALT);
            tokens[i] = sbt_.mint(holders[i]);
            sbt_.set(tokens[i], type(uint64).max);
            pool_.grant(tokens[i], holders[i]); // this handler is the pool's orchestrator
            bytes32 nk = signers[i].nodeKey();
            bytes memory nsig = signers[i].signNode(reg_, nk, tokens[i], bytes32(0), 0);
            vm.prank(holders[i]);
            nodes[i] = reg_.registerNode(nk, nsig, tokens[i], bytes32(0), 0);
            _bindFresh(i);
        }
    }

    // ── helpers ──

    function _bindFresh(uint256 i) internal returns (bool) {
        Vr2Signer.Keys memory k = signers[i].newKeys();
        Vr2Signer.BindSigs memory s = signers[i].signDigest(k, signers[i].tokenDigest(reg, tokens[i], nodes[i], k));
        vm.prank(holders[i]);
        try reg.bindKeys(tokens[i], nodes[i], k.ed, s.edSig, s.vrf, k.bls, k.blsPop, k.pk, s.pop) {
            _keys[tokens[i]].push(k);
            return true;
        } catch {
            return false;
        }
    }

    function _vote(uint64 h, bytes32 bh) internal view returns (bytes memory) {
        return Vr2Votes.vote(uint64(block.chainid), GENESIS, Vr2Votes.epochAt(vm.getBlockTimestamp()), h, bh);
    }

    function _pickKey(uint256 i, uint256 j) internal view returns (Vr2Signer.Keys memory k, bool ok) {
        Vr2Signer.Keys[] storage ks = _keys[tokens[i]];
        if (ks.length == 0) return (k, false);
        return (ks[j % ks.length], true);
    }

    function _submit(Evidence memory e) internal returns (bool) {
        try reg.submitEquivocation(e.ed, e.va, e.sa, e.pa, e.vb, e.sb, e.pb) {
            return true;
        } catch {
            return false;
        }
    }

    function _afterSlashAttempt(uint256 i, bool ok, bool legit) internal {
        if (!ok) return;
        slashEvents[tokens[i]] += 1;
        if (!legit) forgedSlashes += 1;
    }

    // ── time and the genesis hash ──

    function warp(uint256 dt) external {
        calls[this.warp.selector]++;
        dt = bound(dt, 0, 3 days);
        vm.warp(vm.getBlockTimestamp() + dt);
        vm.roll(vm.getBlockNumber() + 1 + dt / 600);
    }

    function recordGenesisHash() external {
        calls[this.recordGenesisHash.selector]++;
        bytes32 before = reg.genesisHash();
        try reg.recordGenesisHash() {
            genesisWrites += 1;
            if (firstGenesisHash == bytes32(0)) firstGenesisHash = reg.genesisHash();
            if (before != bytes32(0)) genesisWrites += 100; // a second write: flagged
        } catch {}
    }

    /// The honest governance recovery (Parameter class), and a General-class call that must fail.
    function governanceSetGenesis(bool parameterClass) external {
        calls[this.governanceSetGenesis.selector]++;
        bytes32 before = reg.genesisHash();
        try gov.execute(parameterClass ? 1 : 0, address(reg), abi.encodeCall(ValidatorRegistryV2.setGenesisHash, (GENESIS))) {
            genesisWrites += 1;
            if (!parameterClass || before != bytes32(0)) genesisWrites += 100;
            if (firstGenesisHash == bytes32(0)) firstGenesisHash = reg.genesisHash();
        } catch {}
    }

    // ── honest and malicious validators ──

    function rotate(uint256 i) external {
        calls[this.rotate.selector]++;
        i = bound(i, 0, N - 1);
        if (reg.keySetOf(tokens[i]).live) {
            vm.prank(holders[i]);
            reg.unbindKeys(tokens[i]);
        }
        _bindFresh(i);
    }

    function selfStake(uint256 i, uint256 amt) external {
        calls[this.selfStake.selector]++;
        i = bound(i, 0, N - 1);
        amt = bound(amt, 1, 50 * E.GRAINS_PER_SALT);
        vm.prank(holders[i]);
        try pool.addSelfStake{value: amt}(tokens[i]) {
            deposited += amt;
        } catch {}
    }

    function requestExit(uint256 i) external {
        calls[this.requestExit.selector]++;
        i = bound(i, 0, N - 1);
        vm.prank(holders[i]);
        try reg.requestExit(tokens[i]) {} catch {}
    }

    /// Anyone finalizes; the ghost checks the unlock never precedes setAt + W + EPOCH.
    function finalizeExit(uint256 i) external {
        calls[this.finalizeExit.selector]++;
        i = bound(i, 0, N - 1);
        uint256 t = tokens[i];
        (NodeGrantPool.Status before,,,,) = pool.bondOf(t);
        try reg.finalizeExit(t) {
            (NodeGrantPool.Status st,,, uint256 self,) = pool.bondOf(t);
            // Only a release made by THIS call sets new unlock times (a later exit cycle on an
            // already-unbonding bond releases nothing).
            if (before == NodeGrantPool.Status.Active && st == NodeGrantPool.Status.Unbonding) {
                (uint64 grantReturnAt, uint64 unbondAt) = pool.exitTimes(t);
                uint256 clock = uint256(reg.genesisHashSetAt()) + E.COMMITTEE_EVIDENCE_WINDOW_SECONDS
                    + E.COMMITTEE_EPOCH_SECONDS;
                if (reg.genesisHash() == bytes32(0)) earlyUnlocks += 1;
                if (self > 0 && unbondAt < clock) earlyUnlocks += 1;
                if (grantReturnAt < vm.getBlockTimestamp() + E.COMMITTEE_EVIDENCE_WINDOW_SECONDS) earlyUnlocks += 1;
            }
        } catch {}
    }

    function withdraw(uint256 i) external {
        calls[this.withdraw.selector]++;
        i = bound(i, 0, N - 1);
        (,,, uint256 self,) = pool.bondOf(tokens[i]);
        vm.prank(holders[i]);
        try pool.withdrawSelfStake(tokens[i]) {
            withdrawn += self;
        } catch {}
    }

    function returnGrant(uint256 i) external {
        calls[this.returnGrant.selector]++;
        i = bound(i, 0, N - 1);
        try pool.returnGrant(tokens[i]) {} catch {}
    }

    /// The malicious validator signs two blocks at one height with BOTH of its keys.
    function equivocate(uint64 h, uint256 j) external {
        calls[this.equivocate.selector]++;
        (Vr2Signer.Keys memory k, bool ok) = _pickKey(EVIL, j);
        if (!ok) return;
        h = uint64(bound(h, 1, 1_000_000));
        Evidence memory e;
        e.who = EVIL;
        e.ed = k.ed;
        e.epoch = Vr2Votes.epochAt(vm.getBlockTimestamp());
        e.va = _vote(h, keccak256(abi.encode("a", h, j)));
        e.vb = _vote(h, keccak256(abi.encode("b", h, j)));
        (e.sa, e.pa) = signers[EVIL].signVote(k, e.va);
        (e.sb, e.pb) = signers[EVIL].signVote(k, e.vb);
        _evidence.push(e);
        validEvidenceExists[tokens[EVIL]] = true;
    }

    /// Anyone (also a griefer resubmitting) submits stored, genuinely dual-signed evidence.
    function submitStored(uint256 n, bool swap) external {
        calls[this.submitStored.selector]++;
        if (_evidence.length == 0) return;
        Evidence memory e = _evidence[n % _evidence.length];
        if (swap) (e.va, e.sa, e.pa, e.vb, e.sb, e.pb) = (e.vb, e.sb, e.pb, e.va, e.sa, e.pa);
        bool slashedBefore = reg.tokenSlashed(tokens[e.who]);
        uint256 start = (uint256(e.epoch) + 1) * E.COMMITTEE_EPOCH_SECONDS;
        if (reg.genesisHashSetAt() > start) start = reg.genesisHashSetAt();
        bool shouldLand = reg.genesisHash() != bytes32(0) && !slashedBefore
            && vm.getBlockTimestamp() <= start + E.COMMITTEE_EVIDENCE_WINDOW_SECONDS;
        bool ok = _submit(e);
        if (shouldLand && !ok) missedValid += 1;
        if (ok && slashedBefore) slashEvents[tokens[e.who]] += 100; // a double slash: flagged
        _afterSlashAttempt(e.who, ok, true);
    }

    /// The attacker frames an honest validator. mode 0: it broke Ed25519 (valid Ed25519 halves
    /// from the victim) and supplies ML-DSA from its own key; mode 1: it broke ML-DSA and supplies
    /// its own Ed25519; mode 2: random bytes for both; mode 3: the victim's honest PoP / a
    /// pop-context signature reused as a vote signature.
    function frame(uint256 i, uint256 j, uint256 mode, uint64 h, bytes32 salt) external {
        calls[this.frame.selector]++;
        i = bound(i, 0, HONEST - 1);
        mode = bound(mode, 0, 3);
        (Vr2Signer.Keys memory k, bool ok) = _pickKey(i, j);
        if (!ok) return;
        h = uint64(bound(h, 1, 1_000_000));
        Evidence memory e;
        e.who = i;
        e.ed = k.ed;
        e.va = _vote(h, keccak256(abi.encode("x", salt)));
        e.vb = _vote(h, keccak256(abi.encode("y", salt)));
        Vr2Signer.Keys memory own = attacker.newKeys();
        if (mode == 0) {
            e.sa = signers[i].signEd(k.ed, e.va);
            e.sb = signers[i].signEd(k.ed, e.vb);
            e.pa = attacker.signPq(own.pk, VOTE_CTX, e.va);
            e.pb = attacker.signPq(own.pk, VOTE_CTX, e.vb);
        } else if (mode == 1) {
            e.pa = signers[i].signPq(k.pk, VOTE_CTX, e.va);
            e.pb = signers[i].signPq(k.pk, VOTE_CTX, e.vb);
            e.sa = attacker.signEd(own.ed, e.va);
            e.sb = attacker.signEd(own.ed, e.vb);
        } else if (mode == 2) {
            e.sa = abi.encodePacked(salt, salt);
            e.sb = abi.encodePacked(salt, ~salt);
            e.pa = abi.encodePacked(salt, new bytes(3277));
            e.pb = abi.encodePacked(~salt, new bytes(3277));
        } else {
            e.sa = signers[i].signEd(k.ed, e.va);
            e.sb = signers[i].signEd(k.ed, e.vb);
            e.pa = signers[i].signPq(k.pk, POP_CTX, e.va);
            e.pb = signers[i].signPq(k.pk, POP_CTX, e.vb);
        }
        _afterSlashAttempt(i, _submit(e), false);
    }

    /// The attacker tries to bind a victim's public ML-DSA key (or Ed25519 key) under its own token.
    function squat(uint256 i, uint256 j, bool pqKey) external {
        calls[this.squat.selector]++;
        i = bound(i, 0, N - 1);
        (Vr2Signer.Keys memory victim, bool ok) = _pickKey(i, j);
        if (!ok) return;
        uint256 t = tokens[EVIL];
        if (reg.keySetOf(t).live) return;
        Vr2Signer.Keys memory m = attacker.newKeys();
        if (pqKey) m.pk = victim.pk;
        else m.ed = victim.ed;
        bytes32 d = attacker.tokenDigest(reg, t, nodes[EVIL], m);
        Vr2Signer.BindSigs memory s;
        s.edSig = pqKey ? attacker.signEd(m.ed, abi.encodePacked(d)) : new bytes(64);
        (uint256 r, uint256 ss) = attacker.signVrf(m.vx, m.vy, d);
        s.vrf = [m.vx, m.vy, r, ss];
        s.pop = pqKey ? new bytes(3309) : attacker.signPq(m.pk, POP_CTX, abi.encodePacked(d));
        vm.prank(holders[EVIL]);
        try reg.bindKeys(t, nodes[EVIL], m.ed, s.edSig, s.vrf, m.bls, m.blsPop, m.pk, s.pop) {
            squatWins += 1;
        } catch {}
    }

    /// The compromised ceremony deployer after the seal.
    function deployerAttack(uint256 which, address target) external {
        calls[this.deployerAttack.selector]++;
        which = bound(which, 0, 3);
        vm.startPrank(deployer);
        bool ok;
        if (which == 0) (ok,) = address(reg).call(abi.encodeCall(ValidatorRegistryV2.bindMemberSbt, (target)));
        else if (which == 1) (ok,) = address(reg).call(abi.encodeCall(ValidatorRegistryV2.bindGrantPool, (target)));
        else if (which == 2) (ok,) = address(reg).call(abi.encodeCall(ValidatorRegistryV2.bindGovernor, (target)));
        else (ok,) = address(reg).call(abi.encodeCall(ValidatorRegistryV2.seal, ()));
        vm.stopPrank();
        if (ok) deployerWins += 1;
    }

    // ── views for the invariants ──

    function tokenAt(uint256 i) external view returns (uint256) {
        return tokens[i];
    }

    function keyCount(uint256 i) external view returns (uint256) {
        return _keys[tokens[i]].length;
    }

    function keyAt(uint256 i, uint256 j) external view returns (bytes32 ed, bytes memory pk) {
        Vr2Signer.Keys storage k = _keys[tokens[i]][j];
        return (k.ed, k.pk);
    }
}

/// @title ValidatorRegistryV2Invariant: StdInvariant over VR2 + the real NodeGrantPool (B22 / owner)
/// @notice 500 runs x depth 256 = 128,000 handler calls per campaign (owner ask: >= 128k).
/// forge-config: default.invariant.runs = 500
/// forge-config: default.invariant.depth = 256
/// forge-config: default.invariant.fail-on-revert = false
contract ValidatorRegistryV2Invariant is StdInvariant, Test {
    Vr2Handler internal h;
    ValidatorRegistryV2 internal reg;
    NodeGrantPool internal pool;
    Burner internal burner;
    uint256 internal constant N = 3;

    function setUp() public {
        vm.warp(1_900_000_000);
        vm.roll(1_234);
        SigOracles.install(vm);
        FixtureAttestors att = new FixtureAttestors();
        address ceremony = makeAddr("ceremonyDeployer");
        reg = new ValidatorRegistryV2(ceremony, att);
        FixtureSBT sbt = new FixtureSBT(address(reg));
        FixtureGovernor gov = new FixtureGovernor(uint64(E.GOVERNANCE_TIMELOCK_SECONDS), uint16(E.GOVERNANCE_QUORUM_BPS));
        EligibilityFixture elig = new EligibilityFixture();
        burner = new Burner();
        // The handler is the pool's orchestrator; deploy order: handler address is not known yet,
        // so the pool is deployed with a placeholder orchestrator and governance hands it over.
        address governance = makeAddr("governance");
        pool = new NodeGrantPool(
            governance,
            governance,
            address(reg),
            makeAddr("treasury"),
            elig,
            burner,
            E.GRANT_POOL_GRANT_SALT * E.GRAINS_PER_SALT,
            uint64(E.GRANT_POOL_UNBONDING_SECONDS),
            uint64(E.COMMITTEE_EVIDENCE_WINDOW_SECONDS),
            ceremony
        );
        NeverPaused np = new NeverPaused();
        vm.startPrank(ceremony);
        pool.bindPause(IPausable(address(np)));
        pool.seal();
        reg.bindMemberSbt(address(sbt));
        reg.bindGrantPool(address(pool));
        reg.bindGovernor(address(gov));
        reg.seal();
        vm.stopPrank();
        vm.deal(address(pool), 100 * E.GRANT_POOL_GRANT_SALT * E.GRAINS_PER_SALT);
        for (uint256 t = 1; t <= N; ++t) elig.set(t, true);
        vm.setBlockhash(0, keccak256("tok1b-genesis"));

        // Predict the handler address so the pool can name it as orchestrator before it exists.
        address predicted = vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
        vm.prank(governance);
        pool.setOrchestrator(predicted);
        h = new Vr2Handler(reg, pool, sbt, gov, burner, ceremony);
        require(address(h) == predicted, "handler address");

        targetContract(address(h));
        bytes4[] memory sel = new bytes4[](14);
        sel[0] = Vr2Handler.warp.selector;
        sel[1] = Vr2Handler.recordGenesisHash.selector;
        sel[2] = Vr2Handler.governanceSetGenesis.selector;
        sel[3] = Vr2Handler.rotate.selector;
        sel[4] = Vr2Handler.selfStake.selector;
        sel[5] = Vr2Handler.requestExit.selector;
        sel[6] = Vr2Handler.finalizeExit.selector;
        sel[7] = Vr2Handler.withdraw.selector;
        sel[8] = Vr2Handler.returnGrant.selector;
        sel[9] = Vr2Handler.equivocate.selector;
        sel[10] = Vr2Handler.submitStored.selector;
        sel[11] = Vr2Handler.frame.selector;
        sel[12] = Vr2Handler.squat.selector;
        sel[13] = Vr2Handler.deployerAttack.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: sel}));
    }

    /// Honest validators are never slashed, whatever the attacker forges with one broken scheme.
    function invariant_honestNeverSlashed() public view {
        for (uint256 i; i < 2; ++i) {
            uint256 t = h.tokenAt(i);
            assertFalse(reg.tokenSlashed(t), "honest token slashed");
            assertFalse(pool.slashed(t), "honest bond slashed");
        }
        assertEq(h.forgedSlashes(), 0, "a slash from forged evidence");
    }

    /// Liveness of slashing: genuine dual-signed evidence that is fresh, against an unslashed
    /// token, after the genesis hash is set, always lands (a regression cannot fail closed silently).
    function invariant_validEvidenceAlwaysLands() public view {
        assertEq(h.missedValid(), 0);
    }

    /// No slash without valid dual evidence; no double slash.
    function invariant_slashOnlyOnceAndOnlyWithDualEvidence() public view {
        for (uint256 i; i < N; ++i) {
            uint256 t = h.tokenAt(i);
            assertLe(h.slashEvents(t), 1, "double slash");
            if (reg.tokenSlashed(t)) assertTrue(h.validEvidenceExists(t), "slash without dual evidence");
        }
    }

    /// The ceremony deployer is powerless after the seal.
    function invariant_deployerPowerlessAfterSeal() public view {
        assertEq(h.deployerWins(), 0);
        assertTrue(reg.isSealed());
        assertEq(address(reg.grantPool()), address(pool));
    }

    /// No one binds a key whose PoP it cannot produce (ML-DSA or Ed25519 squat).
    function invariant_noKeySquatting() public view {
        assertEq(h.squatWins(), 0);
    }

    /// The genesis hash is written once and never changes; recorded = blockhash(0).
    function invariant_genesisHashSetOnce() public view {
        assertLe(h.genesisWrites(), 1, "genesis hash written twice or by a non-governance class");
        if (reg.genesisHash() != bytes32(0)) {
            assertEq(reg.genesisHash(), h.firstGenesisHash());
            assertEq(reg.genesisHash(), keccak256("tok1b-genesis"));
            assertGt(reg.genesisHashSetAt(), 0);
        } else {
            assertEq(reg.genesisHashSetAt(), 0);
        }
    }

    /// No unlock before max(T_exit + U, genesisHashSetAt + W + EPOCH), never while the hash is unset.
    function invariant_noEarlyUnlock() public view {
        assertEq(h.earlyUnlocks(), 0);
    }

    /// W < U (+EPOCH): the bound pool's timing keeps every weighted vote slashable.
    function invariant_poolTimingKeepsTheWindow() public view {
        assertGt(
            uint256(pool.unbondingSeconds()), E.COMMITTEE_EVIDENCE_WINDOW_SECONDS + E.COMMITTEE_EPOCH_SECONDS
        );
        assertEq(uint256(pool.evidenceWindowSeconds()), E.COMMITTEE_EVIDENCE_WINDOW_SECONDS);
    }

    /// Stake conservation over the real pool: every grain is in the pool, burned or withdrawn.
    function invariant_stakeConservation() public view {
        assertEq(
            address(pool).balance + address(burner).balance + h.withdrawn(),
            h.initialFunding() + h.deposited(),
            "SALT created or lost"
        );
        uint256 g;
        uint256 s;
        for (uint256 i; i < N; ++i) {
            (, , uint256 granted, uint256 self,) = pool.bondOf(h.tokenAt(i));
            g += granted;
            s += self;
        }
        assertEq(pool.totalGranted(), g, "granted books");
        assertEq(pool.totalSelfStake(), s, "self stake books");
        assertGe(address(pool).balance, g + s, "pool covers its bonds");
    }

    /// Every key set ever bound carries its full 1952-byte ML-DSA key, stored under its Ed25519 key.
    function invariant_everyKeySetHasItsPqKey() public view {
        for (uint256 i; i < N; ++i) {
            uint256 t = h.tokenAt(i);
            ValidatorRegistryV2.KeySet memory ks = reg.keySetOf(t);
            if (ks.live) {
                bytes memory pk = reg.mldsaPubKeyOf(ks.edKey);
                assertEq(pk.length, 1952);
                assertEq(keccak256(pk), ks.mldsaPkHash);
            }
            uint256 n = h.keyCount(i);
            for (uint256 j; j < n; ++j) {
                (bytes32 ed, bytes memory want) = h.keyAt(i, j);
                assertEq(keccak256(reg.mldsaPubKeyOf(ed)), keccak256(want), "a rotated-out key is kept");
            }
        }
    }

    function afterInvariant() external view {
        // Coverage evidence: the campaign reached the attack paths, not only warps.
        assertGt(h.calls(Vr2Handler.frame.selector) + h.calls(Vr2Handler.squat.selector), 0);
    }
}
