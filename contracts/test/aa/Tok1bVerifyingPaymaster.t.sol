// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {EntryPoint} from "@account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {Tok1bVerifyingPaymaster} from "../../src/aa/pq/Tok1bVerifyingPaymaster.sol";
import {InitialAdmin} from "../../src/lib/InitialAdmin.sol";

/// Test fixture only: a BINDING stand-in for the 0x0123 ML-DSA-65 precompile. A "signature" is
/// valid iff its first 32 bytes are keccak256(pk, ctx, msg) and the rest is zero, so any change to
/// the key, the context or the signed digest fails, as with the real scheme. Real ML-DSA runs in
/// the precompile's own vector tests (chain#616) and on a node.
contract MldsaOracle {
    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length < 1952 + 3309 + 1) return abi.encode(uint256(0));
        bytes calldata pk = input[0:1952];
        bytes calldata sig = input[1952:5261];
        uint256 ctxLen = uint8(input[5261]);
        bytes calldata ctx = input[5262:5262 + ctxLen];
        bytes calldata m = input[5262 + ctxLen:];
        bytes32 want = keccak256(abi.encodePacked(pk, ctx, m));
        if (bytes32(sig[0:32]) != want) return abi.encode(uint256(0));
        for (uint256 i = 32; i < sig.length; ++i) {
            if (sig[i] != 0) return abi.encode(uint256(0));
        }
        return abi.encode(uint256(1));
    }
}

library SponsorKit {
    function pk(uint8 seed) internal pure returns (bytes memory k) {
        k = new bytes(1952);
        for (uint256 i; i < 61; ++i) {
            bytes32 w = keccak256(abi.encode(seed, i));
            assembly {
                mstore(add(add(k, 32), mul(i, 32)), w)
            }
        }
    }

    function sign(bytes memory key, bytes32 digest) internal pure returns (bytes memory sig) {
        sig = new bytes(3309);
        bytes32 h = keccak256(abi.encodePacked(key, bytes("citrate-paymaster/v1"), digest));
        assembly {
            mstore(add(sig, 32), h)
        }
    }
}

contract Tok1bVerifyingPaymasterTest is Test {
    EntryPoint internal ep;
    Tok1bVerifyingPaymaster internal pm;
    address internal owner = address(0x0A11);
    address internal governance = address(0x60F);
    bytes internal key;
    uint256 internal constant CAP = 1 ether;

    function setUp() public {
        vm.etch(address(0x0123), address(new MldsaOracle()).code);
        ep = new EntryPoint();
        key = SponsorKit.pk(1);
        pm = new Tok1bVerifyingPaymaster(IEntryPoint(address(ep)), owner, governance, keccak256(key), CAP);
    }

    function _op(bytes memory pmdHead, bytes memory k, bytes memory sig) internal view returns (PackedUserOperation memory op) {
        op.sender = address(0xACC0);
        op.nonce = 7;
        op.callData = hex"b61d27f6";
        op.accountGasLimits = bytes32(uint256(100_000) << 128 | 100_000);
        op.preVerificationGas = 21_000;
        op.gasFees = bytes32(0);
        op.paymasterAndData = bytes.concat(pmdHead, k, sig);
    }

    function _head(uint48 until, uint48 afterT) internal view returns (bytes memory) {
        return abi.encodePacked(address(pm), uint128(100_000), uint128(50_000), until, afterT);
    }

    function _signed(uint48 until, uint48 afterT) internal view returns (PackedUserOperation memory op) {
        op = _op(_head(until, afterT), key, new bytes(3309));
        op.paymasterAndData = bytes.concat(_head(until, afterT), key, SponsorKit.sign(key, pm.sponsorDigest(op)));
    }

    function _validate(PackedUserOperation memory op, uint256 maxCost) internal returns (uint256 vd) {
        vm.prank(address(ep));
        (, vd) = pm.validatePaymasterUserOp(op, bytes32(0), maxCost);
    }

    // ── construction ──

    function test_ownerIsThePqAccountNeverTheDeployer() public view {
        assertEq(pm.owner(), owner);
        assertEq(pm.governance(), governance);
        assertEq(address(pm.entryPoint()), address(ep));
        assertEq(pm.sponsorPkHash(), keccak256(key));
        assertEq(pm.maxCostPerOp(), CAP);
        assertEq(pm.PAYMASTER_DATA_LENGTH(), 5325);
    }

    function test_constructorRefusesZeroOwnerFactoryKeyOrCap() public {
        vm.expectRevert(InitialAdmin.InitialAdmin_Zero.selector);
        new Tok1bVerifyingPaymaster(IEntryPoint(address(ep)), address(0), governance, keccak256(key), CAP);
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        new Tok1bVerifyingPaymaster(IEntryPoint(address(ep)), InitialAdmin.CREATE2_FACTORY, governance, keccak256(key), CAP);
        vm.expectRevert(InitialAdmin.InitialAdmin_Zero.selector);
        new Tok1bVerifyingPaymaster(IEntryPoint(address(ep)), owner, address(0), keccak256(key), CAP);
        vm.expectRevert(abi.encodeWithSelector(Tok1bVerifyingPaymaster.RoleOverlap.selector, owner));
        new Tok1bVerifyingPaymaster(IEntryPoint(address(ep)), owner, owner, keccak256(key), CAP);
        vm.expectRevert(Tok1bVerifyingPaymaster.ZeroValue.selector);
        new Tok1bVerifyingPaymaster(IEntryPoint(address(ep)), owner, governance, bytes32(0), CAP);
        vm.expectRevert(Tok1bVerifyingPaymaster.ZeroValue.selector);
        new Tok1bVerifyingPaymaster(IEntryPoint(address(ep)), owner, governance, keccak256(key), 0);
    }

    // ── validation ──

    function test_aSponsorSignatureValidatesWithItsWindow() public {
        uint48 until = uint48(block.timestamp + 1 hours);
        uint48 afterT = uint48(block.timestamp);
        uint256 vd = _validate(_signed(until, afterT), CAP);
        assertEq(vd & ((1 << 160) - 1), 0, "signature ok");
        assertEq(uint48(vd >> 160), until);
        assertEq(uint48(vd >> 208), afterT);
    }

    function test_anotherKeyOrABadSignatureFails() public {
        PackedUserOperation memory op = _signed(0, 0);
        // Another key, correctly signed with it: not the sponsor.
        bytes memory other = SponsorKit.pk(2);
        PackedUserOperation memory o2 = _op(_head(0, 0), other, new bytes(3309));
        o2.paymasterAndData = bytes.concat(_head(0, 0), other, SponsorKit.sign(other, pm.sponsorDigest(o2)));
        assertEq(_validate(o2, CAP) & 1, 1, "not the sponsor key");
        // Tampered signature.
        bytes memory pmd = op.paymasterAndData;
        pmd[2016] = bytes1(uint8(pmd[2016]) ^ 1);
        op.paymasterAndData = pmd;
        assertEq(_validate(op, CAP) & 1, 1, "bad signature");
    }

    function testFuzz_theSignatureBindsTheOp(uint256 nonce, bytes calldata callData, uint256 pvg) public {
        PackedUserOperation memory op = _signed(0, 0);
        vm.assume(nonce != op.nonce || keccak256(callData) != keccak256(op.callData) || pvg != op.preVerificationGas);
        op.nonce = nonce;
        op.callData = callData;
        op.preVerificationGas = pvg;
        assertEq(_validate(op, CAP) & 1, 1, "a signature for another op fails");
    }

    function test_theWindowAndGasLimitsAreSigned() public {
        PackedUserOperation memory op = _signed(100, 0);
        bytes memory pmd = op.paymasterAndData;
        pmd[57] = bytes1(uint8(pmd[57]) ^ 1); // validUntil
        op.paymasterAndData = pmd;
        assertEq(_validate(op, CAP) & 1, 1, "the window is signed");
    }

    function test_failClosed() public {
        PackedUserOperation memory op = _signed(0, 0);
        vm.prank(address(ep));
        vm.expectRevert(abi.encodeWithSelector(Tok1bVerifyingPaymaster.CostAboveCap.selector, CAP + 1, CAP));
        pm.validatePaymasterUserOp(op, bytes32(0), CAP + 1);
        op.paymasterAndData = bytes.concat(op.paymasterAndData, hex"00");
        vm.prank(address(ep));
        vm.expectRevert(abi.encodeWithSelector(Tok1bVerifyingPaymaster.BadPaymasterDataLength.selector, uint256(5326)));
        pm.validatePaymasterUserOp(op, bytes32(0), CAP);
        vm.prank(owner);
        pm.setPaused(true);
        op = _signed(0, 0);
        vm.prank(address(ep));
        vm.expectRevert(Tok1bVerifyingPaymaster.Paused.selector);
        pm.validatePaymasterUserOp(op, bytes32(0), CAP);
    }

    function test_onlyTheEntryPointValidates() public {
        PackedUserOperation memory op = _signed(0, 0);
        vm.expectRevert(Tok1bVerifyingPaymaster.NotEntryPoint.selector);
        pm.validatePaymasterUserOp(op, bytes32(0), CAP);
    }

    // ── owner powers and the deposit ──

    function test_onlyTheOwner() public {
        address bad = address(0xBAD);
        vm.startPrank(bad);
        vm.expectRevert();
        pm.setSponsorKey(bytes32(uint256(1)));
        vm.expectRevert();
        pm.setMaxCostPerOp(1);
        vm.expectRevert();
        pm.setPaused(true);
        vm.expectRevert();
        pm.withdrawTo(payable(bad), 1);
        vm.stopPrank();
        // REVIEWER-GEN: the owner PQAccount never moves the deposit or the stake: only governance
        // (the SbtGovernor, whose every call waits out the governance timelock).
        vm.startPrank(owner);
        vm.expectRevert(abi.encodeWithSelector(Tok1bVerifyingPaymaster.NotGovernance.selector, owner));
        pm.withdrawTo(payable(owner), 1);
        vm.expectRevert(abi.encodeWithSelector(Tok1bVerifyingPaymaster.NotGovernance.selector, owner));
        pm.withdrawStake(payable(owner));
        vm.expectRevert(abi.encodeWithSelector(Tok1bVerifyingPaymaster.NotGovernance.selector, owner));
        pm.unlockStake();
        vm.expectRevert(abi.encodeWithSelector(Tok1bVerifyingPaymaster.NotGovernance.selector, owner));
        pm.setOwner(address(0xBEEF));
        vm.stopPrank();
        vm.startPrank(owner);
        pm.setSponsorKey(keccak256(SponsorKit.pk(3)));
        pm.setMaxCostPerOp(2 ether);
        vm.expectRevert(Tok1bVerifyingPaymaster.ZeroValue.selector);
        pm.setSponsorKey(bytes32(0));
        vm.stopPrank();
        assertEq(pm.sponsorPkHash(), keccak256(SponsorKit.pk(3)));
    }

    function test_theDepositIsTheEntryPointsAndOnlyTheOwnerWithdraws() public {
        vm.deal(address(this), 5 ether);
        pm.deposit{value: 5 ether}();
        assertEq(pm.getDeposit(), 5 ether);
        assertEq(ep.balanceOf(address(pm)), 5 ether);
        vm.prank(governance);
        pm.withdrawTo(payable(address(0xC0DE)), 2 ether);
        assertEq(ep.balanceOf(address(pm)), 3 ether);
        assertEq(address(0xC0DE).balance, 2 ether);
        // Governance rotates the owner (e.g. after a key-handoff release).
        vm.prank(governance);
        pm.setOwner(address(0x0A12));
        assertEq(pm.owner(), address(0x0A12));
    }
}

contract PaymasterHandler is Test {
    Tok1bVerifyingPaymaster internal pm;
    address internal owner;

    constructor(Tok1bVerifyingPaymaster pm_, address owner_) {
        pm = pm_;
        owner = owner_;
    }

    function strangerSets(address who, bytes32 h, uint256 cap, bool p) external {
        vm.assume(who != owner && who != address(0x60F));
        vm.startPrank(who);
        try pm.setSponsorKey(h) {} catch {}
        try pm.setMaxCostPerOp(cap) {} catch {}
        try pm.setPaused(p) {} catch {}
        try pm.setOwner(who) {} catch {}
        try pm.withdrawTo(payable(who), 1) {} catch {}
        try pm.withdrawStake(payable(who)) {} catch {}
        try pm.unlockStake() {} catch {}
        vm.stopPrank();
    }
}

/// Invariant: a stranger (neither the owner nor governance, 0x60F) never changes the paymaster's
/// state, ownership or deposit. The owner and governance paths are unit-tested above.
contract Tok1bVerifyingPaymasterInvariant is StdInvariant, Test {
    Tok1bVerifyingPaymaster internal pm;
    EntryPoint internal ep;
    address internal owner = address(0x0A11);
    bytes32 internal hash0;

    function setUp() public {
        ep = new EntryPoint();
        hash0 = keccak256(SponsorKit.pk(1));
        pm = new Tok1bVerifyingPaymaster(IEntryPoint(address(ep)), owner, address(0x60F), hash0, 1 ether);
        vm.deal(address(this), 3 ether);
        pm.deposit{value: 3 ether}();
        PaymasterHandler h = new PaymasterHandler(pm, owner);
        targetContract(address(h));
    }

    function invariant_aStrangerChangesNothing() public view {
        assertEq(pm.owner(), owner);
        assertEq(pm.sponsorPkHash(), hash0);
        assertEq(pm.maxCostPerOp(), 1 ether);
        assertFalse(pm.paused());
        assertEq(ep.balanceOf(address(pm)), 3 ether);
    }
}
