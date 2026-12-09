// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "@account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {PQAccount} from "../../src/aa/pq/PQAccount.sol";
import {PQAccountFactory} from "../../src/aa/pq/PQAccountFactory.sol";
import {Tok1bVerifyingPaymaster} from "../../src/aa/pq/Tok1bVerifyingPaymaster.sol";
import {MldsaOracle, SponsorKit} from "../aa/Tok1bVerifyingPaymaster.t.sol";

/// A code-bearing payee (stands for the bundler operator's PQAccount).
contract Payee {
    receive() external payable {}
}

contract Counter {
    uint256 public n;

    function bump() external {
        ++n;
    }
}

/// @notice GO/NO-GO rehearsal (lead 2026-12-09, soak genesis): a brand-new user with an EOA and
///         NO SALT gets a working PQAccount by both bootstrap paths of the TOK1B block 0:
///         (A) a direct factory call (chain#633's fee-free bootstrap class: gas price 0, nonce 0,
///         the EOA holds nothing before or after), and (B) a first UserOp that deploys the account
///         from initCode and is sponsored by the block-0 Tok1bVerifyingPaymaster through a bundler
///         EOA that also holds no SALT, the EntryPoint paying a beneficiary that has code
///         (CUTOVER G-6). Contract level, with a binding ML-DSA test oracle at 0x0123; the same
///         two flows run on the node devnet with real keys (GENESIS-NODE).
contract Tok1bGoNoGoTest is Test {
    using MessageHashUtils for bytes32;

    EntryPoint internal ep;
    PQAccount internal impl;
    PQAccountFactory internal factory;
    Tok1bVerifyingPaymaster internal pm;
    Counter internal counter;
    bytes internal sponsorKey;
    address internal beneficiary;

    uint256[5] internal cosignerKeys = [uint256(0xC051), 0xC052, 0xC053, 0xC054, 0xC055];
    bytes[5] internal signerPks;

    function setUp() public {
        vm.etch(address(0x0123), address(new MldsaOracle()).code);
        ep = new EntryPoint();
        impl = new PQAccount(address(ep));
        factory = new PQAccountFactory(impl);
        sponsorKey = SponsorKit.pk(9);
        pm = new Tok1bVerifyingPaymaster(IEntryPoint(address(ep)), address(0x0A11), address(0x60F), keccak256(sponsorKey), 1 ether);
        vm.deal(address(this), 10 ether);
        pm.deposit{value: 10 ether}(); // stands for the genesis deposit D
        counter = new Counter();
        for (uint256 i; i < 5; ++i) {
            signerPks[i] = SponsorKit.pk(uint8(100 + i));
        }
        // The bundler's beneficiary is a contract (a PQAccount in production; E-6).
        beneficiary = address(new Payee());
    }

    function _config() internal view returns (PQAccount.Config memory c) {
        // Signers sorted by key hash, each with its own classical co-signer (HYBRID 3-of-5).
        uint256[5] memory order = [uint256(0), 1, 2, 3, 4];
        for (uint256 i = 1; i < 5; ++i) {
            for (uint256 j = i; j > 0 && keccak256(signerPks[order[j - 1]]) > keccak256(signerPks[order[j]]); --j) {
                (order[j - 1], order[j]) = (order[j], order[j - 1]);
            }
        }
        c.signers = new bytes32[](5);
        c.signerCosigners = new address[](5);
        for (uint256 i; i < 5; ++i) {
            c.signers[i] = keccak256(signerPks[order[i]]);
            c.signerCosigners[i] = vm.addr(cosignerKeys[order[i]]);
        }
        c.threshold = 3;
        c.mode = PQAccount.Mode.HYBRID;
        c.guardians = new bytes32[](3);
        c.guardianCosigners = new address[](3);
        for (uint256 i; i < 3; ++i) {
            c.guardians[i] = keccak256(abi.encode("guardian", i));
            c.guardianCosigners[i] = address(uint160(0xBEEF00 + i));
        }
        if (c.guardians[0] > c.guardians[1]) (c.guardians[0], c.guardians[1]) = (c.guardians[1], c.guardians[0]);
        if (c.guardians[1] > c.guardians[2]) (c.guardians[1], c.guardians[2]) = (c.guardians[2], c.guardians[1]);
        if (c.guardians[0] > c.guardians[1]) (c.guardians[0], c.guardians[1]) = (c.guardians[1], c.guardians[0]);
        c.guardianThreshold = 2;
        c.recoveryDelay = 14 days;
    }

    /// Path A: an EOA with no SALT bootstraps its PQAccount with one direct factory call.
    function test_goNoGo_A_aNewEoaCreatesItsPqAccountFeeFree() public {
        address user = vm.addr(0x5EED);
        assertEq(user.balance, 0, "a brand-new user holds no SALT");
        PQAccount.Config memory c = _config();
        bytes32 salt = keccak256("user A");
        address predicted = factory.getAddress(c, salt);
        vm.txGasPrice(0); // the fee-free bootstrap class (chain#633 E-4): no fee from the EOA
        vm.prank(user, user);
        PQAccount acct = factory.createAccount(c, salt);
        assertEq(address(acct), predicted);
        assertEq(acct.currentConfigHash(), impl.configHash(c), "the committed config");
        assertEq(user.balance, 0, "the EOA still holds nothing (E-6)");
    }

    function _userOpSig(bytes32 userOpHash, PQAccount.Config memory c) internal view returns (bytes memory) {
        // Signers 0..2 of the sorted set, each ML-DSA (oracle) + its own ECDSA co-signer.
        PQAccount.PQSig[] memory pq = new PQAccount.PQSig[](3);
        bytes[] memory ec = new bytes[](3);
        for (uint256 i; i < 3; ++i) {
            uint256 who;
            for (uint256 k; k < 5; ++k) {
                if (keccak256(signerPks[k]) == c.signers[i]) who = k;
            }
            bytes memory sig = new bytes(3309);
            bytes32 h = keccak256(abi.encodePacked(signerPks[who], bytes("citrate-pq-account/v1/userop"), userOpHash));
            assembly {
                mstore(add(sig, 32), h)
            }
            pq[i] = PQAccount.PQSig(uint8(i), signerPks[who], sig);
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(cosignerKeys[who], userOpHash.toEthSignedMessageHash());
            ec[i] = abi.encodePacked(r, s, v);
        }
        return abi.encode(pq, ec);
    }

    /// Path B: a brand-new user's first UserOp deploys its account from initCode and runs a call,
    /// sponsored by the block-0 paymaster, submitted by a bundler EOA with no SALT.
    function test_goNoGo_B_aSponsoredFirstUserOpThroughTheBundler() public {
        PQAccount.Config memory c = _config();
        bytes32 salt = keccak256("user B");
        address sender = factory.getAddress(c, salt);
        assertEq(sender.code.length, 0, "counterfactual");

        PackedUserOperation memory op;
        op.sender = sender;
        op.nonce = 0;
        op.initCode = abi.encodePacked(address(factory), abi.encodeCall(PQAccountFactory.createAccount, (c, salt)));
        op.callData = abi.encodeCall(PQAccount.execute, (address(counter), 0, abi.encodeCall(Counter.bump, ())));
        op.accountGasLimits = bytes32(uint256(2_000_000) << 128 | 300_000);
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32(uint256(1) << 128 | 1); // 1 wei priority / max fee: the paymaster pays
        bytes memory head = abi.encodePacked(address(pm), uint128(600_000), uint128(50_000), uint48(0), uint48(0));
        op.paymasterAndData = bytes.concat(head, sponsorKey, new bytes(3309));
        op.paymasterAndData = bytes.concat(head, sponsorKey, SponsorKit.sign(sponsorKey, pm.sponsorDigest(op)));
        op.signature = _userOpSig(ep.getUserOpHash(op), c);

        address bundler = vm.addr(0xB0D1);
        assertEq(bundler.balance, 0, "the bundler EOA holds no SALT");
        uint256 depositBefore = ep.balanceOf(address(pm));
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.txGasPrice(0); // the bundler's outer tx is the fee-free class
        vm.prank(bundler, bundler);
        ep.handleOps(ops, payable(beneficiary));

        assertGt(sender.code.length, 0, "the PQAccount was deployed from initCode");
        assertEq(counter.n(), 1, "the user's call ran");
        assertEq(bundler.balance, 0, "the bundler EOA still holds nothing (E-6)");
        uint256 spent = depositBefore - ep.balanceOf(address(pm));
        assertGt(spent, 0, "the paymaster paid");
        assertEq(beneficiary.balance, spent, "the code-bearing beneficiary was paid exactly that");
        assertEq(sender.balance, 0, "the user paid nothing");
    }
}
