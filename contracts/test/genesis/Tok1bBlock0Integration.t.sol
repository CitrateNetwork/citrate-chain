// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {AttestorRegistry} from "../../src/identity/AttestorRegistry.sol";
import {MemberSBTv2} from "../../src/identity/MemberSBTv2.sol";
import {CitrateMembershipVerifier} from "../../src/identity/zk/CitrateMembershipVerifier.sol";
import {ValidatorRegistryV2, IAttestationFreshness, IValidatorStake, IAttestorScopes} from
    "../../src/consensus/ValidatorRegistryV2.sol";
import {NodeGrantPool, IGrantEligibility} from "../../src/econ/NodeGrantPool.sol";
import {Treasury, IPrivilegedSunset} from "../../src/econ/Treasury.sol";
import {SbtGovernor} from "../../src/governance/SbtGovernor.sol";
import {ISbtElectorate} from "../../src/governance/ISbtElectorate.sol";
import {PrivilegedSunset} from "../../src/governance/PrivilegedSunset.sol";
import {EmergencyPause} from "../../src/governance/EmergencyPause.sol";
import {Burner} from "../../src/lib/Burner.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";
import {SignalBoundSemaphoreVerifier} from "../identity/fixtures/SignalBoundSemaphoreVerifier.sol";
import {Tok1bCeremony} from "../../script/lib/Tok1bCeremony.sol";
import {DeployTok1bGenesis} from "../../script/DeployTok1bGenesis.s.sol";

/// @title TOK1B block-0 INTEGRATION test (GEN-S1 N1-3 part 2; internal audit A2C-03, P1)
/// @notice The block-0 contracts were each tested against stand-ins of the others. This test
///         runs the ONE reference ceremony (script/lib/Tok1bCeremony.sol): every TOK1B block-0
///         contract deployed by CREATE2 through the Arachnid factory with its real init code,
///         the cyclic links set by one-shot binds from the ceremony deployer, then sealed (lead
///         decision BLOCK-0 DEPLOY METHOD). No address is predicted from a nonce. It then runs
///         the member and node lifecycle through the real contracts: mint, bond, key bind, vote,
///         exit (release at exitEffective), equivocation (slash + suspend), a treasury spend
///         through the governor, and a pause of a named contract; and the GenesisCheck
///         assertions (every pair bound, every contract sealed, the deployer holds no role and
///         no SALT, treasury controller == the governor, the 2027-12-31 backstop).
///
///         A failing step names its gap ("GAP <owner> ...") so each author sees exactly what is
///         missing. The ceremony stops at its first failing step and every lifecycle test then
///         fails with that step; `test_00b_eachContractExposesTheBindSealInterface` checks each
///         contract's interface on its own, so every author's gap is visible at once. Functions
///         not on the PR heads yet are reached by low-level calls, so this file compiles today
///         and goes green as the fixes land.
///
///         Test-only parts: SignalBoundSemaphoreVerifier (the Groth16 pairing check under the
///         REAL CitrateMembershipVerifier; the ceremony deploys the vendored SemaphoreVerifier,
///         gated on C2-7), and mocks of the 0x0120 ed25519 precompile and the P-256 verifier
///         (the Citrate EVM has them; Foundry's EVM does not).
contract Tok1bBlock0IntegrationTest is Test {
    // ── harness values (not ceremony values: those come from salt-economics.toml / inputs) ──
    uint64 internal constant T0 = 1_800_000_000; // 2027-01-15
    /// G1-3 latest-mainnet backstop: 2027-12-31T23:59:59Z (owner 2026-11-30 05:20Z).
    uint64 internal constant BACKSTOP = 1_830_297_599;
    uint64 internal constant WINDOW = 180 days; // attestation window d (harness)
    uint64 internal constant GRACE = 1 hours;
    uint64 internal constant VOTING = 3 days;
    uint64 internal constant REVEAL = 1 days;
    uint64 internal constant TIMELOCK = 2 days;
    uint64 internal constant EXEC_WINDOW = 7 days;
    uint16 internal constant QUORUM_BPS = 2000;
    uint64 internal constant TREASURY_DELAY = 14 days; // owner: 14 d (X9)
    uint256 internal constant GRANT = 1_000 ether; // harness grant size
    uint64 internal constant UNBONDING = 21 days;
    uint64 internal constant EVIDENCE_WINDOW = 7 days;
    uint256 internal constant ROOT = 99;
    uint256 internal constant DEPTH = 20;
    address internal constant P256_VERIFIER = 0xc2b78104907F722DABAc4C69f826a522B2754De4;
    bytes32 internal constant ARACHNID_CODEHASH = keccak256(
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
    );
    address internal constant ED25519 = address(0x0120);

    address internal guardian = address(0x6A7D);
    address internal emergency = address(0xE3E3);
    address internal orchestrator = address(0x0C);
    address internal kycA = address(0xA1);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);
    address internal carol = address(0xCA201);

    PrivilegedSunset internal sunset;
    AttestorRegistry internal attestors;
    SignalBoundSemaphoreVerifier internal sem;
    CitrateMembershipVerifier internal ver;
    ValidatorRegistryV2 internal vr;
    MemberSBTv2 internal sbt;
    Burner internal burner;
    NodeGrantPool internal pool;
    SbtGovernor internal gov;
    Treasury internal treasury;
    EmergencyPause internal pauser;

    uint256 internal tA;
    uint256 internal tB;
    uint256 internal tC;

    address internal deployer = address(0xCE2E);
    Tok1bCeremony.Run internal run;

    // ───────────────────────────── the ceremony (CREATE2) ─────────────────────────────

    function _params() internal returns (Tok1bCeremony.Params memory p) {
        p.ceremonyDeployer = deployer;
        p.guardian = guardian;
        p.emergency = emergency;
        p.orchestrator = orchestrator;
        p.latestGm = BACKSTOP;
        p.mintEpochSeconds = 3600; // owner 2026-11-30 06:45Z (uint64)
        p.maxMintCap = 500;
        p.maxGovCapBps = 3300;
        p.initialAttestors = new AttestorRegistry.InitialAttestor[](1);
        p.initialAttestors[0] = AttestorRegistry.InitialAttestor(kycA, 1, 100, 3300);
        p.semaphoreVerifier = address(sem);
        p.rootGrace = GRACE;
        p.revocationLimit = WINDOW;
        p.votingPeriod = VOTING;
        p.revealPeriod = REVEAL;
        p.timelockDelay = TIMELOCK;
        p.executionWindow = EXEC_WINDOW;
        p.quorumBps = QUORUM_BPS;
        p.treasuryDelay = TREASURY_DELAY;
        p.grantGrains = GRANT;
        p.unbondingSeconds = UNBONDING;
        p.evidenceWindowSeconds = EVIDENCE_WINDOW;
    }

    function setUp() public {
        vm.warp(T0);
        vm.roll(12); // the ceremony devnet has mined blocks before the dump (never block 0)
        vm.mockCall(ED25519, bytes(""), abi.encode(uint256(1)));
        vm.mockCall(P256_VERIFIER, bytes(""), abi.encode(uint256(1)));
        assertEq(keccak256(Tok1bCeremony.ARACHNID.code), ARACHNID_CODEHASH, "the Arachnid factory runtime");
        sem = new SignalBoundSemaphoreVerifier();
        vm.startPrank(deployer, deployer);
        run = Tok1bCeremony.run(_params());
        vm.stopPrank();
        if (bytes(run.failure).length != 0) return;
        sunset = PrivilegedSunset(run.sunset);
        attestors = AttestorRegistry(run.attestors);
        ver = CitrateMembershipVerifier(run.membershipVerifier);
        vr = ValidatorRegistryV2(run.validatorRegistry);
        sbt = MemberSBTv2(run.memberSbt);
        gov = SbtGovernor(run.governor);
        treasury = Treasury(payable(run.treasury));
        burner = Burner(payable(run.burner));
        pool = NodeGrantPool(payable(run.grantPool));
        pauser = EmergencyPause(run.emergencyPause);
        // The buckets the lifecycle touches hold their grains in block 0 (INV-T2).
        vm.deal(address(pool), E.ALLOCATION_NODE_GRANT_POOL_GRAINS);
        vm.deal(address(treasury), 1_000_000 ether);
        _commit(kycA, 7, ROOT);
    }

    /// Every lifecycle step needs the ceremony: fail with its first gap until it completes.
    function _ready() internal {
        if (bytes(run.failure).length != 0) {
            fail(string.concat("GAP (ceremony) ", run.failure));
        }
    }

    // ───────────────────────────── helpers ─────────────────────────────

    function _tryCall(address t, bytes memory d) internal returns (bool ok, bytes memory ret) {
        (ok, ret) = t.call(d);
    }

    /// A required step: fails the test with the named gap and the revert data.
    function _step(address t, bytes memory d, string memory gap) internal returns (bytes memory ret) {
        bool ok;
        (ok, ret) = t.call(d);
        if (!ok) {
            emit log_named_bytes("revert data", ret);
            fail(string.concat("GAP ", gap));
        }
    }

    function _addrView(address t, string memory sig) internal view returns (bool ok, address v) {
        bytes memory ret;
        (ok, ret) = t.staticcall(abi.encodeWithSignature(sig));
        if (ok && ret.length == 32) v = abi.decode(ret, (address));
        else ok = false;
    }

    function _commit(address att, uint256 c, uint256 root) internal {
        uint256[] memory a = new uint256[](1);
        a[0] = c;
        vm.prank(att);
        attestors.commit(1, a, root);
    }

    function _h(uint256 x) internal pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(x))) >> 8;
    }

    function _mint(address to, uint256 nullifier) internal returns (uint256) {
        CitrateMembershipVerifier.MembershipProof memory p;
        p.merkleTreeDepth = DEPTH;
        p.merkleTreeRoot = ROOT;
        p.nullifier = nullifier;
        p.scope = ver.sbtScope();
        p.points[0] = sem.expected([ROOT, nullifier, _h(ver.mintMessage(address(sbt), to)), _h(p.scope)], DEPTH);
        return sbt.mint(kycA, p, to);
    }

    function _members() internal {
        tA = _mint(alice, 4242);
        tB = _mint(bob, 5151);
        tC = _mint(carol, 6161);
    }

    function _bond(uint256 id, address holder) internal {
        vm.prank(orchestrator);
        pool.grant(id, holder);
    }

    function _node(uint256 id, address holder, bytes32 nodeKey) internal returns (bytes32 nodeId) {
        vm.prank(holder);
        nodeId = vr.registerNode(nodeKey, new bytes(64), id, bytes32(0), 0);
    }

    function _vrf(uint256 x) internal pure returns (uint256[4] memory v) {
        v = [x, x + 1, uint256(7), uint256(9)];
    }

    function _bls(bytes32 seed) internal pure returns (bytes memory k) {
        k = abi.encodePacked(seed, bytes16(seed)); // 48 bytes (BLS key; its PoP is checked by nodes)
    }

    function _bindKeys(uint256 id, address holder, bytes32 nodeId, bytes32 edKey) internal {
        vm.prank(holder);
        vr.bindKeys(
            id, nodeId, edKey, new bytes(64), _vrf(uint256(edKey) >> 8), _bls(edKey), abi.encodePacked(edKey, edKey, edKey)
        );
    }

    /// A General proposal by `tA`, voted FOR by the three members, queued and executed.
    function _pass(address target, bytes memory data) internal returns (bytes memory) {
        vm.prank(alice);
        uint256 id = gov.propose(tA, 0, target, 0, data);
        uint256[] memory none = new uint256[](0);
        vm.prank(alice);
        gov.castVote(id, tA, 1, none);
        vm.prank(bob);
        gov.castVote(id, tB, 1, none);
        vm.prank(carol);
        gov.castVote(id, tC, 1, none);
        vm.warp(block.timestamp + VOTING + 1);
        gov.queue(id);
        vm.warp(block.timestamp + TIMELOCK + 1);
        return gov.execute(id);
    }

    function _le64(uint64 x) internal pure returns (bytes memory out) {
        out = new bytes(8);
        for (uint256 i = 0; i < 8; ++i) {
            out[i] = bytes1(uint8(x >> (8 * i)));
        }
    }

    function _vote(bytes32 genesis, uint64 height, bytes32 blockHash) internal view returns (bytes memory) {
        return abi.encodePacked(
            "CITRATE-CHECKPOINT-V2",
            _le64(uint64(block.chainid)),
            genesis,
            _le64(3),
            _le64(height),
            blockHash,
            bytes32(uint256(5)),
            bytes32(0)
        );
    }

    function _status(uint256 id) internal view returns (NodeGrantPool.Status s) {
        (s,,,,) = pool.bondOf(id);
    }

    // ───────────────────────────── 00: the ceremony ─────────────────────────────

    /// The whole ceremony completes: deploy (CREATE2, real init codes), bind, seal.
    function test_00_ceremonyCompletes() public {
        _ready();
        address[10] memory a = Tok1bCeremony.addresses(run);
        for (uint256 i; i < a.length; ++i) {
            assertTrue(a[i] != address(0) && a[i].code.length != 0, Tok1bCeremony.names()[i]);
        }
    }

    /// Each contract's bind/seal interface on its own (the posted interface), so every
    /// author's gap shows even while an earlier ceremony step still fails.
    function test_00b_eachContractExposesTheBindSealInterface() public {
        Tok1bCeremony.Params memory p = _params();
        address peer = address(0x9EE9); // a stand-in peer: the shape check needs no real one
        string memory gaps;
        gaps = _shape(gaps, "Genesis.PrivilegedSunset#t", Tok1bCeremony.sunsetInit(p), "bindGovernor(address)", "TOK-GOV-B #519 PrivilegedSunset");
        gaps = _shape(gaps, "Genesis.AttestorRegistry#t", Tok1bCeremony.attestorsInit(p), "bindGovernor(address)", "TOK-ID2 #521 AttestorRegistry");
        gaps = _shape(gaps, "Genesis.AttestorRegistry#t2", Tok1bCeremony.attestorsInit(p), "bindSunset(address)", "TOK-ID2 #521 AttestorRegistry");
        gaps = _shape(gaps, "Genesis.AttestorRegistry#t3", Tok1bCeremony.attestorsInit(p), "bindMinter(address)", "TOK-ID2 #521 AttestorRegistry");
        gaps = _shape(gaps, "Genesis.ValidatorRegistryV2#t", Tok1bCeremony.registryInit(p, peer), "bindMemberSbt(address)", "TOK-CONS #524 ValidatorRegistryV2");
        gaps = _shape(gaps, "Genesis.ValidatorRegistryV2#t2", Tok1bCeremony.registryInit(p, peer), "bindGrantPool(address)", "TOK-CONS #524 ValidatorRegistryV2");
        // MemberSBTv2's constructor reads verifier.rootSource(): give it a real registry + verifier.
        address arShape = Tok1bCeremony.create2("Genesis.AttestorRegistry#v", Tok1bCeremony.attestorsInit(p));
        address verShape = arShape == address(0)
            ? address(0)
            : Tok1bCeremony.create2("Genesis.CitrateMembershipVerifier#v", Tok1bCeremony.verifierInit(p, arShape));
        if (verShape == address(0)) {
            gaps = string.concat(gaps, " | TOK-ID2 #521: no AttestorRegistry/verifier for the MemberSBTv2 shape check");
        } else {
            gaps = _shape(gaps, "Genesis.MemberSBTv2#t", Tok1bCeremony.sbtInit(p, arShape, verShape, peer), "bindGovernor(address)", "TOK-ID2 #530 MemberSBTv2");
        }
        if (bytes(gaps).length != 0) fail(string.concat("GAP", gaps));
    }

    /// Deploys `init` by CREATE2 and checks: it deploys, `ceremonyDeployer()` is the deployer,
    /// a stranger's `bind` and `seal()` revert with an error (not a missing function), and the
    /// deployer's bind of a stand-in peer is accepted or refused only on the peer's checks.
    function _shape(string memory gaps, string memory name, bytes memory init, string memory bindSig, string memory who)
        internal
        returns (string memory)
    {
        address a = Tok1bCeremony.create2(name, init);
        if (a == address(0)) return string.concat(gaps, " | ", who, ": constructor is not the posted shape");
        (bool okD, address d) = _addrView(a, "ceremonyDeployer()");
        if (!okD || d != deployer) return string.concat(gaps, " | ", who, ": no ceremonyDeployer() == the deployer");
        vm.prank(address(0xBAD));
        (bool okB, bytes memory rb) = a.call(abi.encodeWithSignature(bindSig, address(0x9EE9)));
        if (okB || rb.length < 4) gaps = string.concat(gaps, " | ", who, ": no ", bindSig, " (or callable by anyone)");
        vm.prank(address(0xBAD));
        (bool okS, bytes memory rs) = a.call(abi.encodeWithSignature("seal()"));
        if (okS || rs.length < 4) gaps = string.concat(gaps, " | ", who, ": no seal() (or callable by anyone)");
        (bool okSealed,) = a.staticcall(abi.encodeWithSignature("isSealed()"));
        if (!okSealed) gaps = string.concat(gaps, " | ", who, ": no isSealed() view");
        return gaps;
    }

    // ───────────────────────────── 01..08: the lifecycle ─────────────────────────────

    function test_01_memberMint() public {
        _ready();
        if (bytes(run.failure).length != 0) return;
        _members();
        assertTrue(sbt.isLive(tA) && sbt.isLive(tB) && sbt.isLive(tC), "three live members");
        assertEq(sbt.ownerOf(tA), alice);
        assertTrue(sbt.isEligible(tA), "a fresh member is grant-eligible");
    }

    function test_02_nodeBondGivesWeight() public {
        _ready();
        if (bytes(run.failure).length != 0) return;
        _members();
        _bond(tA, alice);
        assertEq(uint8(_status(tA)), uint8(NodeGrantPool.Status.Active));
        _node(tA, alice, keccak256("node-A"));
        assertGt(
            vr.individualWeight(tA),
            0,
            "GAP TOK-CONS/TOK-ECON2 (#524/#528): a bonded, attested member with a live node has no weight (VR2 must read NodeGrantPool stakeOf/minStake or bondOf/bondRequirement)"
        );
        assertEq(vr.individualWeight(tB), 0, "no bond, no node, no weight");
    }

    function test_03_keyBind() public {
        _ready();
        if (bytes(run.failure).length != 0) return;
        _members();
        _bond(tA, alice);
        bytes32 nodeId = _node(tA, alice, keccak256("node-A"));
        _bindKeys(tA, alice, nodeId, keccak256("ed-A"));
        assertTrue(vr.keySetOf(tA).live, "the key set is live");
        ValidatorRegistryV2.KeyHolder memory k = vr.keyHolderOf(keccak256("ed-A"));
        assertEq(k.tokenId, tA, "the ed25519 key resolves to its token (the evidence path reads this)");
    }

    function test_04_vote() public {
        _ready();
        if (bytes(run.failure).length != 0) return;
        _members();
        vm.warp(block.timestamp + gov.MIN_SBT_AGE() + 1);
        _pass(address(treasury), abi.encodeCall(Treasury.setCategory, (bytes32("grants"), address(0), bytes4(0), 100 ether, true)));
        assertEq(uint8(gov.state(0)), uint8(SbtGovernor.ProposalState.Executed), "one live SBT, one vote: passed and executed");
        (,, bool enabled,,) = treasury.categories(bytes32("grants"));
        assertTrue(enabled, "the governor's call reached the treasury");
    }

    function test_05_exitReleasesAtExitEffective() public {
        _ready();
        if (bytes(run.failure).length != 0) return;
        _members();
        _bond(tA, alice);
        _node(tA, alice, keccak256("node-A"));
        vm.prank(alice);
        _step(address(vr), abi.encodeWithSignature("requestExit(uint256)", tA), "TOK-CONS (#524): VR2.requestExit(tokenId) is missing (amendment 8 (2))");
        assertEq(uint8(_status(tA)), uint8(NodeGrantPool.Status.Active), "the token keeps its bond until exitEffective");
        (bool okAt, bytes memory at) =
            address(vr).staticcall(abi.encodeWithSignature("exitEffectiveAt(uint256)", tA));
        uint256 when = okAt && at.length == 32 ? abi.decode(at, (uint256)) : block.timestamp + 30 days;
        vm.warp(when);
        _step(address(vr), abi.encodeWithSignature("finalizeExit(uint256)", tA), "TOK-CONS (#524): VR2.finalizeExit(tokenId) is missing or does not call NodeGrantPool.release (amendment 8 (2))");
        assertEq(
            uint8(_status(tA)),
            uint8(NodeGrantPool.Status.Unbonding),
            "GAP TOK-CONS (#524): finalizeExit did not release the bond (NodeGrantPool.release is only callable by VR2)"
        );
    }

    function test_06_equivocationSlashesAndSuspends() public {
        _ready();
        if (bytes(run.failure).length != 0) return;
        _members();
        _bond(tA, alice);
        bytes32 nodeId = _node(tA, alice, keccak256("node-A"));
        bytes32 edKey = keccak256("ed-A");
        _bindKeys(tA, alice, nodeId, edKey);
        bytes32 genesis = keccak256("block-0");
        vm.setBlockhash(0, genesis);
        vm.roll(1);
        _step(address(vr), abi.encodeWithSignature("recordGenesisHash()"), "TOK-CONS (#524): VR2.recordGenesisHash() is missing (amendment 8 (4))");
        bytes memory a = _vote(genesis, 100, bytes32(uint256(0xa1)));
        bytes memory b = _vote(genesis, 100, bytes32(uint256(0xb2)));
        bytes memory sa = new bytes(64);
        bytes memory sb = new bytes(64);
        sa[0] = 0x01;
        sb[0] = 0x02;
        _step(
            address(vr),
            abi.encodeWithSignature("submitEquivocation(bytes32,bytes,bytes,bytes,bytes)", edKey, a, sa, b, sb),
            "TOK-CONS (#524): VR2.submitEquivocation(edKey, voteA, sigA, voteB, sigB) is missing (amendment 8 (2), #547 library)"
        );
        assertEq(
            uint8(_status(tA)),
            uint8(NodeGrantPool.Status.Suspended),
            "GAP TOK-CONS/TOK-ECON2 (#524/#528): equivocation did not slash the bond (NodeGrantPool.slash is only callable by VR2)"
        );
        assertFalse(sbt.isLive(tA), "GAP TOK-CONS/TOK-ID2 (#524/#530): equivocation did not suspend the SBT (MemberSBTv2.suspend by the slasher, VR2)");
    }

    function test_07_treasurySpendThroughTheGovernor() public {
        _ready();
        if (bytes(run.failure).length != 0) return;
        _members();
        vm.warp(block.timestamp + gov.MIN_SBT_AGE() + 1);
        address payee = address(0xFEE);
        _pass(address(treasury), abi.encodeCall(Treasury.setCategory, (bytes32("grants"), address(0), bytes4(0), 100 ether, true)));
        bytes memory ret = _pass(address(treasury), abi.encodeCall(Treasury.propose, (bytes32("grants"), payee, 10 ether)));
        uint256 spendId = abi.decode(ret, (uint256));
        vm.warp(block.timestamp + TREASURY_DELAY + 1);
        treasury.execute(spendId);
        assertEq(payee.balance, 10 ether, "the spend reached the payee only through the governor and the delay");
        vm.prank(guardian);
        vm.expectRevert();
        treasury.propose(bytes32("grants"), payee, 1 ether); // nobody but the governor proposes
    }

    function test_08_pauseHoldsANamedContract() public {
        _ready();
        if (bytes(run.failure).length != 0) return;
        _members();
        vm.prank(emergency);
        pauser.pause(address(pool), 72 hours);
        assertTrue(pauser.isPaused(address(pool)));
        vm.prank(orchestrator);
        (bool granted,) = address(pool).call(abi.encodeCall(NodeGrantPool.grant, (tA, alice)));
        assertFalse(
            granted,
            "GAP TOK-GOV/TOK-ECON2 (#519/#528, A2C-08): NodeGrantPool ignores EmergencyPause.isPaused (a paused named contract still grants)"
        );
        vm.warp(block.timestamp + 72 hours + 1);
        assertFalse(pauser.isPaused(address(pool)), "the pause expires on its own (owner Q9)");
    }

    // ───────────────────────────── 09: GenesisCheck assertions ─────────────────────────────

    /// The block-0 assertions the GenesisCheck real-value module (N1-4) and the book test make.
    function test_09_genesisCheckAssertions() public {
        _ready();
        if (bytes(run.failure).length != 0) return;
        (bool okS, address s) = _addrView(address(vr), "sbt()");
        assertTrue(okS && s == address(sbt), "VR2.sbt() == MemberSBTv2");
        (bool okF, address fr) = _addrView(address(vr), "freshness()");
        assertTrue(okF && fr == address(sbt), "VR2.freshness() == MemberSBTv2 (attestedUntil lives on it)");
        assertEq(sbt.slasher(), address(vr), "MemberSBTv2.slasher() == VR2");
        assertEq(pool.registry(), address(vr), "NodeGrantPool.registry() == VR2");
        (bool okG, address gp) = _addrView(address(vr), "grantPool()");
        if (!okG) (okG, gp) = _addrView(address(vr), "stake()");
        assertTrue(okG && gp == address(pool), "VR2's grant pool == NodeGrantPool");
        address[4] memory sealedOnes = [address(sunset), address(attestors), address(sbt), address(vr)];
        for (uint256 i; i < sealedOnes.length; ++i) {
            (bool okSl, bytes memory sl) = sealedOnes[i].staticcall(abi.encodeWithSignature("isSealed()"));
            assertTrue(okSl && sl.length == 32 && abi.decode(sl, (bool)), "every block-0 contract with binds is sealed");
        }
        vm.prank(deployer);
        (bool rebound,) = address(vr).call(abi.encodeWithSignature("bindMemberSbt(address)", address(0xBEEF)));
        assertFalse(rebound, "after seal the deployer cannot bind");
        // The ceremony deployer holds no role and no SALT.
        assertEq(deployer.balance, 0, "the deployer holds no SALT");
        assertTrue(treasury.governance() != deployer && treasury.guardian() != deployer, "deployer: no treasury role");
        assertTrue(sunset.activator() != deployer, "deployer: not the GM activator");
        assertTrue(pool.governance() != deployer && pool.orchestrator() != deployer, "deployer: no grant-pool role");
        assertTrue(gov.guardian() != deployer, "deployer: not the governor's guardian");
        (bool okGv, address sbtGov) = _addrView(address(sbt), "governance()");
        assertTrue(okGv && sbtGov == address(gov), "MemberSBTv2 governance == the governor");
        (bool okAg, address arGov) = _addrView(address(attestors), "governor()");
        assertTrue(okAg && arGov == address(gov), "AttestorRegistry governor == the governor");
        (bool okAs, address arSun) = _addrView(address(attestors), "sunset()");
        assertTrue(okAs && arSun == address(sunset), "AttestorRegistry sunset == PrivilegedSunset");
        (bool okMi, bytes memory mi) = address(attestors).staticcall(abi.encodeWithSignature("minterOf(uint8)", uint8(1)));
        assertTrue(okMi && mi.length == 32 && abi.decode(mi, (address)) == address(sbt), "the KYC minter == MemberSBTv2");
        assertEq(treasury.controller(), address(gov), "Treasury.controller() == the governor (its timelock)");
        assertEq(treasury.governance(), address(gov), "Treasury.governance() == the governor");
        assertEq(sunset.latestGm(), BACKSTOP, "the latest-mainnet backstop is 2027-12-31T23:59:59Z");
        assertEq(sunset.activator(), address(gov), "mainnet is recorded by a governance proposal");
        assertEq(address(gov.electorate()), address(sbt), "the electorate is MemberSBTv2");
        assertEq(pauser.governor(), address(gov), "only the governor re-arms a pause");
    }

    // ───────────────────────────── 10: the phase book (X22 rule) ─────────────────────────────

    /// An absent contract is refused, never written as the zero address.
    function test_10a_theBookRefusesAnAbsentContract() public {
        DeployTok1bGenesis script = new DeployTok1bGenesis();
        Tok1bCeremony.Run memory empty;
        vm.expectRevert(bytes("book: AttestorRegistry is absent"));
        script.bookJson(deployer, empty);
    }

    /// The ceremony's book names every block-0 contract at its CREATE2 address, none zero.
    function test_10b_theBookHasEveryContractAndNoZeroAddress() public {
        _ready();
        if (bytes(run.failure).length != 0) return;
        DeployTok1bGenesis script = new DeployTok1bGenesis();
        string memory book = script.bookJson(deployer, run);
        assertFalse(vm.contains(book, "0x0000000000000000000000000000000000000000"), "no zero address");
        string[10] memory n = Tok1bCeremony.names();
        address[10] memory a = Tok1bCeremony.addresses(run);
        for (uint256 i; i < n.length; ++i) {
            assertEq(vm.parseJsonAddress(book, string.concat(".contracts.", n[i])), a[i], n[i]);
        }
    }

    /// The script refuses any backstop but the owner's.
    function test_10c_theScriptRefusesAnotherBackstop() public {
        DeployTok1bGenesis script = new DeployTok1bGenesis();
        vm.setEnv("DEPLOYER_ADDRESS", vm.toString(deployer));
        vm.setEnv("TOK1B_GUARDIAN", vm.toString(guardian));
        vm.setEnv("TOK1B_EMERGENCY", vm.toString(emergency));
        vm.setEnv("TOK1B_ORCHESTRATOR", vm.toString(orchestrator));
        vm.setEnv("GENESIS_MAINNET_BACKSTOP_TIMESTAMP", "1830211200");
        vm.expectRevert();
        script.params();
    }
}
