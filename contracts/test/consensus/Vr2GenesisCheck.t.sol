// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {ValidatorRegistryV2} from "../../src/consensus/ValidatorRegistryV2.sol";
import {Vr2GenesisCheck} from "../../src/consensus/Vr2GenesisCheck.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";
import {FixtureSBT, FixturePool, FixtureAttestors, FixtureGovernor} from "./ValidatorRegistryV2.t.sol";
import {SigOracles} from "./helpers/SigOracles.sol";
import {Vr2Signer} from "./helpers/Vr2Signer.sol";

/// External wrapper so a library revert can be expected.
contract GenesisCheckHarness {
    function block0(ValidatorRegistryV2 vr, Vr2GenesisCheck.Book memory b) external view {
        Vr2GenesisCheck.assertBlock0(vr, b);
    }

    function keySet(ValidatorRegistryV2 vr, uint256 t) external view {
        Vr2GenesisCheck.assertKeySetPq(vr, t);
    }

    function instKeySet(ValidatorRegistryV2 vr, bytes32 g) external view {
        Vr2GenesisCheck.assertInstKeySetPq(vr, g);
    }
}

/// @title Vr2GenesisCheckTest: the block-0 registry assertions and the storage-layout tripwire
/// @notice The Rust genesis builder (chain#561) reads isSealed at slot 3 offset 20 and
///         genesisHash / genesisHashSetAt at slots 11 / 12 straight from the alloc; the dry run
///         and Tok1bBlock0Integration call Vr2GenesisCheck. A storage move or a weaker block-0
///         state fails here first.
contract Vr2GenesisCheckTest is Test {
    bytes32 internal constant GENESIS = keccak256("tok1b-genesis");

    ValidatorRegistryV2 internal reg;
    FixtureSBT internal sbt;
    FixturePool internal stk;
    FixtureGovernor internal gov;
    FixtureAttestors internal att;
    GenesisCheckHarness internal gc;
    Vr2Signer internal keys;
    address internal alice = address(0xA11CE);

    function setUp() public {
        vm.warp(1_900_000_000);
        SigOracles.install(vm);
        att = new FixtureAttestors();
        reg = new ValidatorRegistryV2(address(this), att);
        sbt = new FixtureSBT(address(reg));
        stk = new FixturePool(address(reg));
        gov = new FixtureGovernor(14 days, 2000);
        gc = new GenesisCheckHarness();
        keys = new Vr2Signer();
    }

    function _sealAll() internal {
        reg.bindMemberSbt(address(sbt));
        reg.bindGrantPool(address(stk));
        reg.bindGovernor(address(gov));
        reg.seal();
    }

    function _book() internal view returns (Vr2GenesisCheck.Book memory) {
        return Vr2GenesisCheck.Book(address(reg), address(sbt), address(stk), address(gov), address(att), address(this));
    }

    /// Block 0 on TOK1B has no code at the verifier precompiles (the oracles are a test fixture).
    function _noStubs() internal {
        vm.etch(address(0x0120), "");
        vm.etch(address(0x0123), "");
    }

    function _expectFail(bytes32 what) internal {
        vm.expectRevert(abi.encodeWithSelector(Vr2GenesisCheck.GenesisCheckFailed.selector, what));
    }

    // ─────────────────────────── layout tripwire ───────────────────────────

    /// TRIPWIRE: the positions the genesis builder reads. If this fails, update the builder
    /// (core/economics tok1b GenesisCheck) and Vr2GenesisCheck together, never one of them.
    function test_TRIPWIRE_storageLayoutTheBuilderReads() public {
        assertEq(Vr2GenesisCheck.SEALED_SLOT, 3);
        assertEq(Vr2GenesisCheck.SEALED_OFFSET, 20);
        assertEq(Vr2GenesisCheck.GENESIS_HASH_SLOT, 11);
        assertEq(Vr2GenesisCheck.GENESIS_HASH_SET_AT_SLOT, 12);
        assertEq(Vr2GenesisCheck.MLDSA_PK_SLOT, 37);

        bytes32 s3 = vm.load(address(reg), bytes32(Vr2GenesisCheck.SEALED_SLOT));
        assertEq(uint8(uint256(s3) >> (8 * Vr2GenesisCheck.SEALED_OFFSET)), 0, "unsealed before the ceremony seal");
        _sealAll();
        s3 = vm.load(address(reg), bytes32(Vr2GenesisCheck.SEALED_SLOT));
        assertEq(uint8(uint256(s3) >> (8 * Vr2GenesisCheck.SEALED_OFFSET)), 1, "isSealed at slot 3 offset 20");
        assertEq(address(uint160(uint256(s3))), address(gov), "governor in the low 20 bytes of slot 3");

        assertEq(vm.load(address(reg), bytes32(Vr2GenesisCheck.GENESIS_HASH_SLOT)), bytes32(0));
        assertEq(vm.load(address(reg), bytes32(Vr2GenesisCheck.GENESIS_HASH_SET_AT_SLOT)), bytes32(0));
        vm.roll(10);
        vm.setBlockhash(0, GENESIS);
        reg.recordGenesisHash();
        assertEq(vm.load(address(reg), bytes32(Vr2GenesisCheck.GENESIS_HASH_SLOT)), GENESIS, "genesisHash at slot 11");
        assertEq(
            uint64(uint256(vm.load(address(reg), bytes32(Vr2GenesisCheck.GENESIS_HASH_SET_AT_SLOT)))),
            uint64(vm.getBlockTimestamp()),
            "genesisHashSetAt at slot 12"
        );

        // _mldsaPkOf[edKey]: a long `bytes` value stores 2*len+1 at keccak(edKey . slot).
        uint256 t = sbt.mint(alice);
        sbt.set(t, uint64(vm.getBlockTimestamp() + 30 days));
        stk.set(t, 10_000 ether);
        bytes32 nk = keys.nodeKey();
        bytes memory nsig = keys.signNode(reg, nk, t, bytes32(0), 0);
        vm.prank(alice);
        bytes32 node = reg.registerNode(nk, nsig, t, bytes32(0), 0);
        Vr2Signer.Keys memory k = keys.newKeys();
        Vr2Signer.BindSigs memory s = keys.signDigest(k, keys.tokenDigest(reg, t, node, k));
        vm.prank(alice);
        reg.bindKeys(t, node, k.ed, s.edSig, s.vrf, k.pk, s.pop);
        bytes32 at = keccak256(abi.encode(k.ed, Vr2GenesisCheck.MLDSA_PK_SLOT));
        assertEq(uint256(vm.load(address(reg), at)), 2 * 1952 + 1, "_mldsaPkOf at slot 37");
        bytes32 first = vm.load(address(reg), keccak256(abi.encode(at)));
        bytes memory pk = k.pk;
        bytes32 want;
        assembly ("memory-safe") {
            want := mload(add(pk, 32))
        }
        assertEq(first, want, "first word of the stored key");

        // _keys[tokenId] (KeySet, no BLS fields): nodeId +0, edKey +1, vrfX +2, vrfY +3,
        // bindSeq (uint64) + live (bool) packed at +4, mldsaPkHash +5.
        bytes32 base = keccak256(abi.encode(t, Vr2GenesisCheck.KEYS_SLOT));
        assertEq(Vr2GenesisCheck.KEYS_SLOT, 13);
        assertEq(vm.load(address(reg), base), node, "KeySet.nodeId at +0");
        assertEq(vm.load(address(reg), bytes32(uint256(base) + 1)), k.ed, "KeySet.edKey at +1");
        assertEq(uint256(vm.load(address(reg), bytes32(uint256(base) + 2))), k.vx, "KeySet.vrfX at +2");
        assertEq(uint256(vm.load(address(reg), bytes32(uint256(base) + 3))), k.vy, "KeySet.vrfY at +3");
        uint256 w4 = uint256(vm.load(address(reg), bytes32(uint256(base) + 4)));
        assertEq(uint64(w4), reg.keySetOf(t).bindSeq, "KeySet.bindSeq low 8 bytes of +4");
        assertEq(uint8(w4 >> 64), 1, "KeySet.live at +4 offset 8");
        assertEq(vm.load(address(reg), bytes32(uint256(base) + 5)), keccak256(k.pk), "KeySet.mldsaPkHash at +5");
        assertEq(vm.load(address(reg), bytes32(uint256(base) + 6)), bytes32(0), "nothing after mldsaPkHash");
    }

    // ─────────────────────────── assertBlock0 ───────────────────────────

    function test_block0PassesOnASealedUnrecordedRegistry() public {
        _sealAll();
        _noStubs();
        gc.block0(reg, _book());
    }

    function test_block0RefusesUnsealed() public {
        reg.bindMemberSbt(address(sbt));
        reg.bindGrantPool(address(stk));
        reg.bindGovernor(address(gov));
        _expectFail("sealed");
        _noStubs();
        gc.block0(reg, _book());
    }

    /// A registry dumped from a devnet that recorded ITS genesis hash would carry the wrong hash.
    function test_block0RefusesARecordedGenesisHash() public {
        _sealAll();
        vm.roll(10);
        vm.setBlockhash(0, keccak256("devnet"));
        reg.recordGenesisHash();
        _expectFail("genesisHash");
        _noStubs();
        gc.block0(reg, _book());
    }

    function test_block0RefusesASetAtStamp() public {
        _sealAll();
        vm.store(address(reg), bytes32(Vr2GenesisCheck.GENESIS_HASH_SET_AT_SLOT), bytes32(uint256(1)));
        _expectFail("genesisHashSetAt");
        _noStubs();
        gc.block0(reg, _book());
    }

    /// Every bound peer and the deployer must equal the ceremony book.
    function test_block0RefusesABookMismatch() public {
        _sealAll();
        Vr2GenesisCheck.Book memory b = _book();
        address stranger = address(new FixtureAttestors());
        bytes32[6] memory tags = [bytes32("registry"), "sbt", "grantPool", "governor", "attestors", "ceremonyDeployer"];
        for (uint256 i; i < 6; ++i) {
            Vr2GenesisCheck.Book memory w = Vr2GenesisCheck.Book(b.registry, b.sbt, b.grantPool, b.governor, b.attestors, b.ceremonyDeployer);
            if (i == 0) w.registry = stranger;
            if (i == 1) w.sbt = stranger;
            if (i == 2) w.grantPool = stranger;
            if (i == 3) w.governor = stranger;
            if (i == 4) w.attestors = stranger;
            if (i == 5) w.ceremonyDeployer = stranger;
            _expectFail(tags[i]);
            _noStubs();
        gc.block0(reg, w);
        }
    }

    function test_block0RefusesPoolTimingThatBreaksTheWindow() public {
        _sealAll();
        stk.setUnbondingSeconds(uint64(E.COMMITTEE_EVIDENCE_WINDOW_SECONDS + E.COMMITTEE_EPOCH_SECONDS));
        _expectFail("pool.unbonding");
        _noStubs();
        gc.block0(reg, _book());
        stk.setUnbondingSeconds(uint64(E.GRANT_POOL_UNBONDING_SECONDS));
        stk.setEvidenceWindowSeconds(uint64(E.COMMITTEE_EVIDENCE_WINDOW_SECONDS - 1));
        _expectFail("pool.window");
        _noStubs();
        gc.block0(reg, _book());
    }

    function test_block0RefusesWeakGovernorTerms() public {
        _sealAll();
        // The fixture governor's terms are immutable after bind; a different book governor with
        // weak terms but the same bound address is impossible, so check the view path directly.
        vm.store(address(gov), bytes32(uint256(0)), bytes32(uint256(1 days)));
        _expectFail("governor.terms");
        _noStubs();
        gc.block0(reg, _book());
    }

    /// F-1 (ToB review): a stub left at a verifier precompile address (for example an always-valid
    /// one from a ceremony devnet without 0x0123) would shadow the precompile in block 0.
    function test_block0RefusesCodeAtTheVerifierPrecompiles() public {
        _sealAll();
        vm.etch(address(0x0120), hex"600160005260206000f3"); // returns 1: an always-valid stub
        vm.etch(address(0x0123), "");
        _expectFail("ed25519.code");
        gc.block0(reg, _book());
        vm.etch(address(0x0120), "");
        vm.etch(address(0x0123), hex"600160005260206000f3");
        _expectFail("mldsa65.code");
        gc.block0(reg, _book());
    }

    /// F-2 (ToB review): a token that rotated during the ceremony has a retired key set the
    /// book does not list; block 0 requires the first and only bind.
    function test_keySetPqRefusesARotatedCeremonyKey() public {
        _sealAll();
        uint256 t = sbt.mint(alice);
        sbt.set(t, uint64(vm.getBlockTimestamp() + 30 days));
        stk.set(t, 10_000 ether);
        bytes32 nk = keys.nodeKey();
        bytes memory nsig = keys.signNode(reg, nk, t, bytes32(0), 0);
        vm.prank(alice);
        bytes32 node = reg.registerNode(nk, nsig, t, bytes32(0), 0);
        for (uint256 i; i < 2; ++i) {
            Vr2Signer.Keys memory k = keys.newKeys();
            Vr2Signer.BindSigs memory s = keys.signDigest(k, keys.tokenDigest(reg, t, node, k));
            vm.prank(alice);
            reg.bindKeys(t, node, k.ed, s.edSig, s.vrf, k.pk, s.pop);
            if (i == 0) {
                gc.keySet(reg, t);
                vm.prank(alice);
                reg.unbindKeys(t);
            }
        }
        _expectFail("keys.nonce");
        gc.keySet(reg, t);
    }

    // ─────────────────────────── key sets ───────────────────────────

    function test_keySetPqAcceptsABoundSetAndRefusesNone() public {
        _sealAll();
        uint256 t = sbt.mint(alice);
        sbt.set(t, uint64(vm.getBlockTimestamp() + 30 days));
        stk.set(t, 10_000 ether);
        _expectFail("keys.live");
        gc.keySet(reg, t);
        bytes32 nk = keys.nodeKey();
        bytes memory nsig = keys.signNode(reg, nk, t, bytes32(0), 0);
        vm.prank(alice);
        bytes32 node = reg.registerNode(nk, nsig, t, bytes32(0), 0);
        Vr2Signer.Keys memory k = keys.newKeys();
        Vr2Signer.BindSigs memory s = keys.signDigest(k, keys.tokenDigest(reg, t, node, k));
        vm.prank(alice);
        reg.bindKeys(t, node, k.ed, s.edSig, s.vrf, k.pk, s.pop);
        gc.keySet(reg, t);
        // a tampered stored key (a bad block-0 state write) is caught
        bytes32 at = keccak256(abi.encode(k.ed, Vr2GenesisCheck.MLDSA_PK_SLOT));
        vm.store(address(reg), keccak256(abi.encode(at)), keccak256("tampered"));
        _expectFail("mldsa.hash");
        gc.keySet(reg, t);
        vm.store(address(reg), at, bytes32(uint256(2 * 1951 + 1)));
        _expectFail("mldsa.length");
        gc.keySet(reg, t);
        _expectFail("instKeys.live");
        gc.instKeySet(reg, keccak256("no-group"));
    }
}
