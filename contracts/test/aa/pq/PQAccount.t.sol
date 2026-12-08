// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "@account-abstraction/core/EntryPoint.sol";
import {IEntryPoint as IAaEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation as AaUserOp} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {PackedUserOperation} from "@kernel/interfaces/PackedUserOperation.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

import {PQAccount} from "../../../src/aa/pq/PQAccount.sol";
import {PQAccountFactory} from "../../../src/aa/pq/PQAccountFactory.sol";
import {MLDSA65} from "../../../src/aa/pq/MLDSA65.sol";
import {MLDSA65TestOracle, PQTestKeys} from "./PQTestKeys.sol";
import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {ERC1155} from "@openzeppelin/contracts/token/ERC1155/ERC1155.sol";

contract TestERC721 is ERC721("T", "T") {
    function safeMintTo(address to, uint256 id) external {
        _safeMint(to, id);
    }
}

contract TestERC1155 is ERC1155("") {
    function mintTo(address to, uint256 id, uint256 n) external {
        _mint(to, id, n, "");
    }

    function mintBatchTo(address to) external {
        uint256[] memory ids = new uint256[](1);
        uint256[] memory ns = new uint256[](1);
        (ids[0], ns[0]) = (8, 2);
        _mintBatch(to, ids, ns, "");
    }
}

/// ADR_PQ_ACCOUNTS_2026-12-07: PQAccount + PQAccountFactory.
contract PQAccountTest is Test {
    using MessageHashUtils for bytes32;

    bytes internal constant CTX_USEROP = "citrate-pq-account/v1/userop";
    bytes internal constant CTX_1271 = "citrate-pq-account/v1/1271";
    bytes internal constant CTX_RECOVERY = "citrate-pq-account/v1/recovery";

    EntryPoint internal ep;
    PQAccount internal impl;
    PQAccountFactory internal factory;
    address payable internal bundler = payable(address(0xB0B));
    address internal sink = address(0x5151);

    uint256 internal constant COSIGNER_PK = 0xC051;
    address internal cosigner;

    function setUp() public {
        vm.etch(MLDSA65.PRECOMPILE, address(new MLDSA65TestOracle()).code);
        ep = new EntryPoint();
        impl = new PQAccount(address(ep));
        factory = new PQAccountFactory(impl);
        cosigner = vm.addr(COSIGNER_PK);
    }

    // ------------------------------------------------------------ helpers

    function _sorted(uint256[] memory seeds) internal pure returns (bytes32[] memory h, uint256[] memory order) {
        uint256 n = seeds.length;
        h = new bytes32[](n);
        order = new uint256[](n);
        for (uint256 i = 0; i < n; ++i) {
            h[i] = PQTestKeys.pkHash(seeds[i]);
            order[i] = seeds[i];
        }
        for (uint256 i = 1; i < n; ++i) {
            for (uint256 j = i; j > 0 && h[j - 1] > h[j]; --j) {
                (h[j - 1], h[j]) = (h[j], h[j - 1]);
                (order[j - 1], order[j]) = (order[j], order[j - 1]);
            }
        }
    }

    function _seeds(uint256 a) internal pure returns (uint256[] memory s) {
        s = new uint256[](1);
        s[0] = a;
    }

    function _seeds(uint256 a, uint256 b, uint256 c) internal pure returns (uint256[] memory s) {
        s = new uint256[](3);
        (s[0], s[1], s[2]) = (a, b, c);
    }

    /// Config with signers `ss`, guardians `gs` (sorted by hash), and seed orders.
    function _cfg(uint256[] memory ss, uint8 t, PQAccount.Mode m, uint256[] memory gs, uint8 gt)
        internal
        view
        returns (PQAccount.Config memory c, uint256[] memory sOrder, uint256[] memory gOrder)
    {
        (c.signers, sOrder) = _sorted(ss);
        (c.guardians, gOrder) = _sorted(gs);
        c.threshold = t;
        c.mode = m;
        c.signerCosigners = new address[](m == PQAccount.Mode.HYBRID ? sOrder.length : 0);
        for (uint256 i = 0; i < c.signerCosigners.length; ++i) {
            c.signerCosigners[i] = vm.addr(_signerEcdsaKey(sOrder[i]));
        }
        c.guardianThreshold = gt;
        c.recoveryDelay = gs.length == 0 ? 0 : 14 days;
        c.guardianCosigners = new address[](gOrder.length);
        for (uint256 i = 0; i < gOrder.length; ++i) {
            c.guardianCosigners[i] = vm.addr(_guardianEcdsaKey(gOrder[i]));
        }
    }

    /// The classical half of guardian `seed` (D1: guardians are hybrid).
    function _guardianEcdsaKey(uint256 seed) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode("pq-guardian-ecdsa", seed))) % (SECP256K1_N - 1) + 1;
    }

    uint256 internal constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    function _none() internal pure returns (uint256[] memory) {
        return new uint256[](0);
    }

    /// PQ signatures by the signers at `idx` (positions in the sorted order).
    function _pq(uint256[] memory order, uint256[] memory idx, bytes memory ctx, bytes32 d)
        internal
        pure
        returns (PQAccount.PQSig[] memory s)
    {
        s = new PQAccount.PQSig[](idx.length);
        for (uint256 i = 0; i < idx.length; ++i) {
            uint256 seed = order[idx[i]];
            s[i] = PQAccount.PQSig(uint8(idx[i]), PQTestKeys.pk(seed), PQTestKeys.sign(seed, ctx, d));
        }
    }

    function _idx(uint256 a) internal pure returns (uint256[] memory r) {
        r = new uint256[](1);
        r[0] = a;
    }

    function _idx(uint256 a, uint256 b) internal pure returns (uint256[] memory r) {
        r = new uint256[](2);
        (r[0], r[1]) = (a, b);
    }

    /// The classical half of signer `seed` (lead 2026-12-08: a hybrid pair per signer).
    function _signerEcdsaKey(uint256 seed) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode("pq-signer-ecdsa", seed))) % (SECP256K1_N - 1) + 1;
    }

    /// Per-signer EIP-191 co-signatures for the signers at `idx` (same order as `_pq`).
    function _ecdsas(uint256[] memory order, uint256[] memory idx, bytes32 d)
        internal
        pure
        returns (bytes[] memory out)
    {
        out = new bytes[](idx.length);
        for (uint256 i = 0; i < idx.length; ++i) {
            (uint8 v, bytes32 r, bytes32 s_) = vm.sign(_signerEcdsaKey(order[idx[i]]), d.toEthSignedMessageHash());
            out[i] = abi.encodePacked(r, s_, v);
        }
    }

    function _one(bytes memory b) internal pure returns (bytes[] memory out) {
        out = new bytes[](1);
        out[0] = b;
    }

    function _ecdsa(bytes32 d) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(COSIGNER_PK, d.toEthSignedMessageHash());
        return abi.encodePacked(r, s, v);
    }

    function _deploy(PQAccount.Config memory c, bytes32 salt) internal returns (PQAccount a) {
        a = factory.createAccount(c, salt);
        vm.deal(address(a), 10 ether);
    }

    function _op(PQAccount a, bytes memory callData) internal view returns (PackedUserOperation memory op) {
        op.sender = address(a);
        op.nonce = ep.getNonce(address(a), 0);
        op.callData = callData;
        op.accountGasLimits = bytes32((uint256(2_000_000) << 128) | uint256(500_000));
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | uint256(1 gwei));
    }

    function _hash(PackedUserOperation memory op) internal view returns (bytes32) {
        AaUserOp memory o;
        assembly {
            o := op
        }
        return ep.getUserOpHash(o);
    }

    /// validateUserOp as the EntryPoint would call it.
    function _validate(PQAccount a, PackedUserOperation memory op) internal returns (uint256) {
        bytes32 h = _hash(op);
        vm.prank(address(ep));
        return a.validateUserOp(op, h, 0);
    }

    function _handle(PackedUserOperation memory op) internal {
        AaUserOp[] memory ops = new AaUserOp[](1);
        AaUserOp memory o;
        assembly {
            o := op
        }
        ops[0] = o;
        vm.prank(bundler, bundler);
        ep.handleOps(ops, bundler);
    }

    function _transfer(uint256 amount) internal view returns (bytes memory) {
        return abi.encodeCall(PQAccount.execute, (sink, amount, ""));
    }

    // ------------------------------------------------------------ factory

    function test_factory_address_is_predicted_and_deployer_independent() public {
        (PQAccount.Config memory c,,) = _cfg(_seeds(1), 1, PQAccount.Mode.PQ_ONLY, _none(), 0);
        address predicted = factory.getAddress(c, bytes32(uint256(7)));
        vm.prank(address(0xA11CE));
        PQAccount a = factory.createAccount(c, bytes32(uint256(7)));
        assertEq(address(a), predicted);
        vm.prank(address(0xB0B0));
        assertEq(address(factory.createAccount(c, bytes32(uint256(7)))), predicted, "idempotent");
        assertEq(a.currentConfigHash(), impl.configHash(c));
        assertEq(a.configNonce(), 1);
    }

    function test_factory_address_depends_on_keys_and_salt() public view {
        (PQAccount.Config memory c1,,) = _cfg(_seeds(1), 1, PQAccount.Mode.PQ_ONLY, _none(), 0);
        (PQAccount.Config memory c2,,) = _cfg(_seeds(2), 1, PQAccount.Mode.PQ_ONLY, _none(), 0);
        assertTrue(factory.getAddress(c1, 0) != factory.getAddress(c2, 0));
        assertTrue(factory.getAddress(c1, 0) != factory.getAddress(c1, bytes32(uint256(1))));
        // Salt is keccak256(configHash || userSalt); single key: a function of pkHash + salt.
        assertEq(
            factory.salt(c1, bytes32(uint256(9))), keccak256(abi.encodePacked(impl.configHash(c1), bytes32(uint256(9))))
        );
    }

    function test_implementation_and_clone_cannot_be_reinitialized() public {
        (PQAccount.Config memory c,,) = _cfg(_seeds(1), 1, PQAccount.Mode.PQ_ONLY, _none(), 0);
        vm.expectRevert(PQAccount.AlreadyInitialized.selector);
        impl.initialize(c);
        PQAccount a = factory.createAccount(c, 0);
        (PQAccount.Config memory evil,,) = _cfg(_seeds(66), 1, PQAccount.Mode.PQ_ONLY, _none(), 0);
        vm.expectRevert(PQAccount.AlreadyInitialized.selector);
        a.initialize(evil);
    }

    function test_invalid_configs_revert() public {
        (PQAccount.Config memory c,,) = _cfg(_seeds(1, 2, 3), 2, PQAccount.Mode.PQ_ONLY, _seeds(4, 5, 6), 2);
        PQAccount.Config memory b;

        b = _copy(c);
        b.signers = new bytes32[](0);
        _expectInvalid(b, 1);
        b = _copy(c);
        (b.signers[0], b.signers[1]) = (b.signers[1], b.signers[0]);
        _expectInvalid(b, 2);
        b = _copy(c);
        b.threshold = 4;
        _expectInvalid(b, 3);
        b = _copy(c);
        b.threshold = 0;
        _expectInvalid(b, 3);
        b = _copy(c);
        b.mode = PQAccount.Mode.HYBRID;
        _expectInvalid(b, 4); // HYBRID without per-signer classical keys
        b = _copy(c);
        b.signerCosigners = new address[](1);
        b.signerCosigners[0] = cosigner;
        _expectInvalid(b, 5); // PQ_ONLY must not name classical keys
        b = _copy(c);
        b.mode = PQAccount.Mode.HYBRID;
        b.signerCosigners = new address[](3);
        (b.signerCosigners[0], b.signerCosigners[1], b.signerCosigners[2]) = (cosigner, address(0), address(0xB2));
        _expectInvalid(b, 13); // zero signer co-signer
        b.signerCosigners[1] = cosigner;
        _expectInvalid(b, 15); // two signers sharing one classical key
        b = _copy(c);
        b.guardianThreshold = 1;
        _expectInvalid(b, 14); // a single guardian (e.g. the recovery service) is never enough
        b = _copy(c);
        b.recoveryDelay = 14 days - 1;
        _expectInvalid(b, 9); // 14-day minimum
        b = _copy(c);
        b.guardianThreshold = 0;
        _expectInvalid(b, 8);
        b = _copy(c);
        b.recoveryDelay = 1 days;
        _expectInvalid(b, 9);
        b = _copy(c);
        // A one-guardian set whose key is also a signer.
        b.guardians = new bytes32[](1);
        b.guardians[0] = c.signers[1];
        b.guardianCosigners = new address[](1);
        b.guardianCosigners[0] = c.guardianCosigners[0];
        b.guardianThreshold = 1;
        _expectInvalid(b, 10);
        // D1: every guardian has a classical co-signer (same length, non-zero).
        b = _copy(c);
        b.guardianCosigners = new address[](2);
        (b.guardianCosigners[0], b.guardianCosigners[1]) = (c.guardianCosigners[0], c.guardianCosigners[1]);
        _expectInvalid(b, 11);
        b = _copy(c);
        b.guardianCosigners[1] = address(0);
        _expectInvalid(b, 12);
        // Two guardians sharing one classical key: the classical half of a 2-guardian
        // approval would collapse to one key (REVIEWER-C, rule 16).
        b = _copy(c);
        b.guardianCosigners[2] = b.guardianCosigners[0];
        _expectInvalid(b, 16);
        b = _copy(c);
        b.guardianCosigners[1] = b.guardianCosigners[2];
        _expectInvalid(b, 16);
        // A classical key that is both a signer co-signer and a guardian co-signer (rule 17,
        // the classical analogue of rule 10).
        (b,,) = _cfg(_seeds(1, 2, 3), 2, PQAccount.Mode.HYBRID, _seeds(4, 5, 6), 2);
        b.guardianCosigners[1] = b.signerCosigners[2];
        _expectInvalid(b, 17);
    }

    /// Property: a guardian co-signer set validates iff every entry is non-zero, pairwise
    /// distinct and disjoint from the signer co-signers. Addresses come from a tiny range so
    /// collisions are frequent.
    function testFuzz_guardian_cosigners_distinct(uint8 a, uint8 b2, uint8 c2, uint8 s) public {
        (PQAccount.Config memory c,,) = _cfg(_seeds(1, 2, 3), 2, PQAccount.Mode.HYBRID, _seeds(4, 5, 6), 2);
        c.signerCosigners[0] = address(uint160(s % 8));
        if (c.signerCosigners[0] == address(0)) c.signerCosigners[0] = address(0xB0);
        (c.guardianCosigners[0], c.guardianCosigners[1], c.guardianCosigners[2]) =
            (address(uint160(a % 8)), address(uint160(b2 % 8)), address(uint160(c2 % 8)));
        address[3] memory g = [c.guardianCosigners[0], c.guardianCosigners[1], c.guardianCosigners[2]];
        uint256 expected = 0;
        if (g[0] == address(0) || g[1] == address(0) || g[2] == address(0)) {
            expected = 12;
        } else if (g[0] == g[1] || g[0] == g[2] || g[1] == g[2]) {
            expected = 16;
        } else {
            for (uint256 i = 0; i < 3; ++i) {
                for (uint256 j = 0; j < 3; ++j) {
                    if (g[i] == c.signerCosigners[j]) expected = 17;
                }
            }
        }
        if (expected == 0) {
            PQAccount acct = factory.createAccount(c, bytes32(uint256(keccak256(abi.encode(a, b2, c2, s)))));
            assertGt(address(acct).code.length, 0);
        } else {
            _expectInvalid(c, expected);
        }
    }

    function _copy(PQAccount.Config memory c) internal pure returns (PQAccount.Config memory b) {
        b.threshold = c.threshold;
        b.mode = c.mode;
        b.signerCosigners = new address[](c.signerCosigners.length);
        for (uint256 i = 0; i < c.signerCosigners.length; ++i) {
            b.signerCosigners[i] = c.signerCosigners[i];
        }
        b.guardianThreshold = c.guardianThreshold;
        b.recoveryDelay = c.recoveryDelay;
        b.signers = new bytes32[](c.signers.length);
        for (uint256 i = 0; i < c.signers.length; ++i) {
            b.signers[i] = c.signers[i];
        }
        b.guardians = new bytes32[](c.guardians.length);
        for (uint256 i = 0; i < c.guardians.length; ++i) {
            b.guardians[i] = c.guardians[i];
        }
        b.guardianCosigners = new address[](c.guardianCosigners.length);
        for (uint256 i = 0; i < c.guardianCosigners.length; ++i) {
            b.guardianCosigners[i] = c.guardianCosigners[i];
        }
    }

    function _expectInvalid(PQAccount.Config memory b, uint256 code) internal {
        vm.expectRevert(abi.encodeWithSelector(PQAccount.InvalidConfig.selector, code));
        factory.createAccount(b, bytes32(code));
    }

    // ------------------------------------------------------------ validation

    function test_pq_only_one_of_one_through_entrypoint() public {
        (PQAccount.Config memory c, uint256[] memory so,) = _cfg(_seeds(1), 1, PQAccount.Mode.PQ_ONLY, _none(), 0);
        PQAccount a = _deploy(c, 0);
        PackedUserOperation memory op = _op(a, _transfer(1 ether));
        op.signature = abi.encode(_pq(so, _idx(0), CTX_USEROP, _hash(op)), new bytes[](0));
        _handle(op);
        assertEq(sink.balance, 1 ether);
    }

    function test_wrong_key_wrong_context_wrong_hash_fail() public {
        (PQAccount.Config memory c, uint256[] memory so,) = _cfg(_seeds(1), 1, PQAccount.Mode.PQ_ONLY, _none(), 0);
        PQAccount a = _deploy(c, 0);
        PackedUserOperation memory op = _op(a, _transfer(1 ether));
        bytes32 h = _hash(op);

        // Signed by a key that is not a signer.
        PQAccount.PQSig[] memory s = new PQAccount.PQSig[](1);
        s[0] = PQAccount.PQSig(0, PQTestKeys.pk(99), PQTestKeys.sign(99, CTX_USEROP, h));
        op.signature = abi.encode(s, new bytes[](0));
        assertEq(_validate(a, op), 1, "foreign key");

        // Right key, 1271 context.
        op.signature = abi.encode(_pq(so, _idx(0), CTX_1271, h), new bytes[](0));
        assertEq(_validate(a, op), 1, "wrong context");

        // Right key and context, other hash.
        op.signature = abi.encode(_pq(so, _idx(0), CTX_USEROP, keccak256("other")), new bytes[](0));
        assertEq(_validate(a, op), 1, "wrong digest");

        // Right key, signature bytes from another signer (pk/sig mismatch).
        s[0] = PQAccount.PQSig(0, PQTestKeys.pk(1), PQTestKeys.sign(99, CTX_USEROP, h));
        op.signature = abi.encode(s, new bytes[](0));
        assertEq(_validate(a, op), 1, "pk/sig mismatch");

        // No signatures.
        op.signature = abi.encode(new PQAccount.PQSig[](0), new bytes[](0));
        assertEq(_validate(a, op), 1, "empty");

        op.signature = abi.encode(_pq(so, _idx(0), CTX_USEROP, h), new bytes[](0));
        assertEq(_validate(a, op), 0, "control");
    }

    function test_hybrid_requires_both_halves() public {
        (PQAccount.Config memory c, uint256[] memory so,) = _cfg(_seeds(1), 1, PQAccount.Mode.HYBRID, _none(), 0);
        PQAccount a = _deploy(c, 0);
        PackedUserOperation memory op = _op(a, _transfer(1 ether));
        bytes32 h = _hash(op);

        op.signature = abi.encode(_pq(so, _idx(0), CTX_USEROP, h), new bytes[](0));
        assertEq(_validate(a, op), 1, "PQ alone");

        // Forged-ECDSA-only: the co-signer's valid signature, no PQ signature.
        op.signature = abi.encode(new PQAccount.PQSig[](0), _ecdsas(so, _idx(0), h));
        assertEq(_validate(a, op), 1, "ECDSA alone");

        // ECDSA by someone else.
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(0xBAD, h.toEthSignedMessageHash());
        op.signature = abi.encode(_pq(so, _idx(0), CTX_USEROP, h), _one(abi.encodePacked(r, s, v)));
        assertEq(_validate(a, op), 1, "wrong co-signer");

        op.signature = abi.encode(_pq(so, _idx(0), CTX_USEROP, h), _ecdsas(so, _idx(0), h));
        assertEq(_validate(a, op), 0, "both");
        _handle(op);
        assertEq(sink.balance, 1 ether);
    }

    function test_threshold_two_of_three() public {
        (PQAccount.Config memory c, uint256[] memory so,) =
            _cfg(_seeds(11, 12, 13), 2, PQAccount.Mode.PQ_ONLY, _none(), 0);
        PQAccount a = _deploy(c, 0);
        PackedUserOperation memory op = _op(a, _transfer(1 ether));
        bytes32 h = _hash(op);

        op.signature = abi.encode(_pq(so, _idx(1), CTX_USEROP, h), new bytes[](0));
        assertEq(_validate(a, op), 1, "one of three");

        op.signature = abi.encode(_pq(so, _idx(1, 1), CTX_USEROP, h), new bytes[](0));
        assertEq(_validate(a, op), 1, "same signer twice");

        op.signature = abi.encode(_pq(so, _idx(2, 0), CTX_USEROP, h), new bytes[](0));
        assertEq(_validate(a, op), 1, "unsorted");

        PQAccount.PQSig[] memory three = _pq(so, _idx(0, 1), CTX_USEROP, h);
        PQAccount.PQSig[] memory withBad = new PQAccount.PQSig[](3);
        (withBad[0], withBad[1]) = (three[0], three[1]);
        withBad[2] = PQAccount.PQSig(2, PQTestKeys.pk(so[2]), PQTestKeys.sign(so[2], CTX_USEROP, bytes32(0)));
        op.signature = abi.encode(withBad, new bytes[](0));
        assertEq(_validate(a, op), 1, "a bad extra signature fails the whole check");

        PQAccount.PQSig[] memory outOfRange = _pq(so, _idx(0, 1), CTX_USEROP, h);
        outOfRange[1].index = 7;
        op.signature = abi.encode(outOfRange, new bytes[](0));
        assertEq(_validate(a, op), 1, "index out of range");

        op.signature = abi.encode(_pq(so, _idx(0, 2), CTX_USEROP, h), new bytes[](0));
        assertEq(_validate(a, op), 0, "two of three");
    }

    function test_fails_closed_without_the_precompile() public {
        (PQAccount.Config memory c, uint256[] memory so,) = _cfg(_seeds(1), 1, PQAccount.Mode.PQ_ONLY, _none(), 0);
        PQAccount a = _deploy(c, 0);
        PackedUserOperation memory op = _op(a, _transfer(1 ether));
        op.signature = abi.encode(_pq(so, _idx(0), CTX_USEROP, _hash(op)), new bytes[](0));
        vm.etch(MLDSA65.PRECOMPILE, "");
        assertEq(_validate(a, op), 1, "empty account at 0x0123");
        vm.etch(MLDSA65.PRECOMPILE, hex"5f5ffd"); // always reverts
        assertEq(_validate(a, op), 1, "failing frame at 0x0123");
    }

    function test_only_entrypoint_validates_and_executes() public {
        (PQAccount.Config memory c,,) = _cfg(_seeds(1), 1, PQAccount.Mode.PQ_ONLY, _none(), 0);
        PQAccount a = _deploy(c, 0);
        PackedUserOperation memory op = _op(a, "");
        vm.expectRevert(PQAccount.NotEntryPoint.selector);
        a.validateUserOp(op, bytes32(0), 0);
        vm.expectRevert(PQAccount.NotEntryPointOrSelf.selector);
        a.execute(sink, 1, "");
        vm.expectRevert(PQAccount.NotSelf.selector);
        a.rotate(c);
        vm.expectRevert(PQAccount.NotSelf.selector);
        a.cancelRecovery();
    }

    // ------------------------------------------------------------ ERC-1271

    function test_erc1271_bound_to_account() public {
        (PQAccount.Config memory c, uint256[] memory so,) = _cfg(_seeds(1), 1, PQAccount.Mode.PQ_ONLY, _none(), 0);
        PQAccount a = _deploy(c, 0);
        PQAccount b = _deploy(c, bytes32(uint256(1))); // same keys, other account
        bytes32 m = keccak256("login challenge");
        bytes memory sig = abi.encode(_pq(so, _idx(0), CTX_1271, a.erc1271Digest(m)), new bytes[](0));
        assertEq(a.isValidSignature(m, sig), bytes4(0x1626ba7e));
        assertEq(b.isValidSignature(m, sig), bytes4(0xffffffff), "cross-account replay");
        bytes memory raw = abi.encode(_pq(so, _idx(0), CTX_1271, m), new bytes[](0));
        assertEq(a.isValidSignature(m, raw), bytes4(0xffffffff), "unwrapped hash");
        bytes memory userop = abi.encode(_pq(so, _idx(0), CTX_USEROP, a.erc1271Digest(m)), new bytes[](0));
        assertEq(a.isValidSignature(m, userop), bytes4(0xffffffff), "UserOp context");
    }

    /// PQB-13: malformed signature bytes give the ERC-1271 "invalid" word and
    /// SIG_VALIDATION_FAILED, never a revert.
    function test_malformed_signature_is_invalid_not_a_revert() public {
        (PQAccount.Config memory c,,) = _cfg(_seeds(1), 1, PQAccount.Mode.HYBRID, _none(), 0);
        PQAccount a = _deploy(c, 0);
        bytes[3] memory junk = [bytes(""), bytes(hex"0102"), abi.encode(uint256(0x40), uint256(type(uint64).max))];
        for (uint256 i = 0; i < junk.length; ++i) {
            assertEq(a.isValidSignature(keccak256("m"), junk[i]), bytes4(0xffffffff));
            PackedUserOperation memory op = _op(a, "");
            op.signature = junk[i];
            assertEq(_validate(a, op), 1);
        }
    }

    /// PQB-10: a PQAccount can receive ERC-721 / ERC-1155 safe transfers (SBT mints)
    /// and reports the interfaces it implements.
    function test_token_receivers_and_erc165() public {
        (PQAccount.Config memory c,,) = _cfg(_seeds(1), 1, PQAccount.Mode.HYBRID, _none(), 0);
        PQAccount a = _deploy(c, 0);
        TestERC721 nft = new TestERC721();
        nft.safeMintTo(address(a), 1);
        assertEq(nft.ownerOf(1), address(a));
        TestERC1155 multi = new TestERC1155();
        multi.mintTo(address(a), 7, 3);
        assertEq(multi.balanceOf(address(a), 7), 3);
        multi.mintBatchTo(address(a));
        assertEq(multi.balanceOf(address(a), 8), 2);
        assertTrue(a.supportsInterface(0x01ffc9a7), "ERC-165");
        assertTrue(a.supportsInterface(0x150b7a02), "ERC-721 receiver");
        assertTrue(a.supportsInterface(0x4e2312e0), "ERC-1155 receiver");
        assertTrue(a.supportsInterface(0x1626ba7e), "ERC-1271");
        assertFalse(a.supportsInterface(0xffffffff));
    }

    /// Lead decision 2026-12-08 / owner round 3: genesis shape, 3-of-5 signers, each a hybrid
    /// PAIR (ML-DSA + its own classical key, both required per counted signer).
    function test_three_of_five_per_signer_pairs() public {
        uint256[] memory five = new uint256[](5);
        for (uint256 i = 0; i < 5; ++i) {
            five[i] = 101 + i;
        }
        uint256[] memory three = new uint256[](3);
        (three[0], three[1], three[2]) = (201, 202, 203);
        (PQAccount.Config memory c, uint256[] memory so,) = _cfg(five, 3, PQAccount.Mode.HYBRID, three, 2);
        PQAccount a = _deploy(c, 0);
        PackedUserOperation memory op = _op(a, _transfer(1 ether));
        bytes32 h = _hash(op);
        uint256[] memory idx = new uint256[](3);
        (idx[0], idx[1], idx[2]) = (0, 2, 4);

        op.signature = abi.encode(_pq(so, idx, CTX_USEROP, h), _ecdsas(so, idx, h));
        assertEq(_validate(a, op), 0, "3 complete pairs");

        bytes[] memory ec = _ecdsas(so, idx, h);
        ec[1] = ec[0]; // signer 2's classical half replaced by signer 0's
        op.signature = abi.encode(_pq(so, idx, CTX_USEROP, h), ec);
        assertEq(_validate(a, op), 1, "classical half from another signer");

        uint256[] memory two = _idx(0, 2);
        op.signature = abi.encode(_pq(so, idx, CTX_USEROP, h), _ecdsas(so, two, h));
        assertEq(_validate(a, op), 1, "missing classical half");

        op.signature = abi.encode(_pq(so, two, CTX_USEROP, h), _ecdsas(so, two, h));
        assertEq(_validate(a, op), 1, "only 2 of 5");
        _handle(_withSig(op, abi.encode(_pq(so, idx, CTX_USEROP, h), _ecdsas(so, idx, h))));
        assertEq(sink.balance, 1 ether);
    }

    function _withSig(PackedUserOperation memory op, bytes memory sig)
        internal
        pure
        returns (PackedUserOperation memory)
    {
        op.signature = sig;
        return op;
    }

    // ------------------------------------------------------------ rotation

    function test_rotation_through_userop() public {
        (PQAccount.Config memory c, uint256[] memory so,) = _cfg(_seeds(1), 1, PQAccount.Mode.PQ_ONLY, _none(), 0);
        PQAccount a = _deploy(c, 0);
        (PQAccount.Config memory n, uint256[] memory no,) = _cfg(_seeds(2), 1, PQAccount.Mode.HYBRID, _none(), 0);

        PackedUserOperation memory op =
            _op(a, abi.encodeCall(PQAccount.execute, (address(a), 0, abi.encodeCall(PQAccount.rotate, (n)))));
        op.signature = abi.encode(_pq(so, _idx(0), CTX_USEROP, _hash(op)), new bytes[](0));
        _handle(op);
        assertEq(a.currentConfigHash(), impl.configHash(n));
        assertEq(uint8(a.mode()), uint8(PQAccount.Mode.HYBRID));

        op = _op(a, _transfer(1 ether));
        bytes32 h = _hash(op);
        op.signature = abi.encode(_pq(so, _idx(0), CTX_USEROP, h), _ecdsas(so, _idx(0), h));
        assertEq(_validate(a, op), 1, "old key no longer signs");
        op.signature = abi.encode(_pq(no, _idx(0), CTX_USEROP, h), _ecdsas(no, _idx(0), h));
        assertEq(_validate(a, op), 0, "new key + co-signer");
    }

    // ------------------------------------------------------------ recovery

    /// Guardian ML-DSA signatures and their classical co-signatures (D1) over the recovery digest.
    function _recoverySigs(PQAccount a, uint256[] memory go, uint256[] memory idx, PQAccount.Config memory n)
        internal
        view
        returns (PQAccount.PQSig[] memory pqs, bytes[] memory ecs)
    {
        bytes32 d = a.recoveryDigest(impl.configHash(n));
        pqs = _pq(go, idx, CTX_RECOVERY, d);
        ecs = new bytes[](idx.length);
        for (uint256 i = 0; i < idx.length; ++i) {
            (uint8 v, bytes32 r, bytes32 s_) = vm.sign(_guardianEcdsaKey(go[idx[i]]), d.toEthSignedMessageHash());
            ecs[i] = abi.encodePacked(r, s_, v);
        }
    }

    function test_guardian_recovery_timelock_and_finalize() public {
        (PQAccount.Config memory c,, uint256[] memory go) =
            _cfg(_seeds(1), 1, PQAccount.Mode.HYBRID, _seeds(21, 22, 23), 2);
        PQAccount a = _deploy(c, 0);
        (PQAccount.Config memory n, uint256[] memory no,) =
            _cfg(_seeds(2), 1, PQAccount.Mode.HYBRID, _seeds(24, 25, 26), 2);

        (PQAccount.PQSig[] memory tooFew, bytes[] memory tooFewEc) = _recoverySigs(a, go, _idx(0), n);
        vm.expectRevert(PQAccount.GuardianCheckFailed.selector);
        a.initiateRecovery(n, tooFew, tooFewEc);

        (, bytes[] memory ec01) = _recoverySigs(a, go, _idx(0, 1), n);
        PQAccount.PQSig[] memory wrongCtx = _pq(go, _idx(0, 1), CTX_USEROP, a.recoveryDigest(impl.configHash(n)));
        vm.expectRevert(PQAccount.GuardianCheckFailed.selector);
        a.initiateRecovery(n, wrongCtx, ec01);

        (PQAccount.PQSig[] memory enough, bytes[] memory enoughEc) = _recoverySigs(a, go, _idx(0, 2), n);
        a.initiateRecovery(n, enough, enoughEc);
        assertEq(a.pendingRecoveryHash(), impl.configHash(n));

        vm.expectRevert(PQAccount.RecoveryPending.selector);
        a.initiateRecovery(n, enough, enoughEc);

        vm.warp(block.timestamp + 14 days - 1);
        vm.expectRevert();
        a.finalizeRecovery(n);

        vm.warp(block.timestamp + 1);
        vm.expectRevert(PQAccount.RecoveryMismatch.selector);
        a.finalizeRecovery(c);
        a.finalizeRecovery(n);
        assertEq(a.currentConfigHash(), impl.configHash(n));

        PackedUserOperation memory op = _op(a, _transfer(1 ether));
        bytes32 h = _hash(op);
        op.signature = abi.encode(_pq(no, _idx(0), CTX_USEROP, h), _ecdsas(no, _idx(0), h));
        _handle(op);
        assertEq(sink.balance, 1 ether);
    }

    /// D1: a guardian signs HYBRID. ML-DSA alone, ECDSA alone, the wrong classical key or a
    /// swapped pair never counts.
    function test_guardians_must_sign_both_halves() public {
        (PQAccount.Config memory c,, uint256[] memory go) =
            _cfg(_seeds(1), 1, PQAccount.Mode.HYBRID, _seeds(21, 22, 23), 2);
        PQAccount a = _deploy(c, 0);
        (PQAccount.Config memory n,,) = _cfg(_seeds(2), 1, PQAccount.Mode.HYBRID, _none(), 0);
        (PQAccount.PQSig[] memory pqs, bytes[] memory ecs) = _recoverySigs(a, go, _idx(0, 1), n);

        bytes[] memory none = new bytes[](2);
        vm.expectRevert(PQAccount.GuardianCheckFailed.selector);
        a.initiateRecovery(n, pqs, none);

        bytes[] memory swapped = new bytes[](2);
        (swapped[0], swapped[1]) = (ecs[1], ecs[0]);
        vm.expectRevert(PQAccount.GuardianCheckFailed.selector);
        a.initiateRecovery(n, pqs, swapped);

        bytes[] memory foreign = new bytes[](2);
        bytes32 d = a.recoveryDigest(impl.configHash(n));
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(0xBEEF, d.toEthSignedMessageHash());
        (foreign[0], foreign[1]) = (ecs[0], abi.encodePacked(r, s_, v));
        vm.expectRevert(PQAccount.GuardianCheckFailed.selector);
        a.initiateRecovery(n, pqs, foreign);

        bytes[] memory one = new bytes[](1);
        one[0] = ecs[0];
        vm.expectRevert(PQAccount.LengthMismatch.selector);
        a.initiateRecovery(n, pqs, one);

        a.initiateRecovery(n, pqs, ecs);
        assertEq(a.pendingRecoveryHash(), impl.configHash(n));
    }

    /// D1: recovery can never move an account away from HYBRID.
    function test_recovery_cannot_leave_hybrid() public {
        (PQAccount.Config memory c,, uint256[] memory go) =
            _cfg(_seeds(1), 1, PQAccount.Mode.HYBRID, _seeds(21, 22, 23), 2);
        PQAccount a = _deploy(c, 0);
        (PQAccount.Config memory n,,) = _cfg(_seeds(2), 1, PQAccount.Mode.PQ_ONLY, _none(), 0);
        (PQAccount.PQSig[] memory pqs, bytes[] memory ecs) = _recoverySigs(a, go, _idx(0, 1), n);
        vm.expectRevert(PQAccount.RecoveryMustBeHybrid.selector);
        a.initiateRecovery(n, pqs, ecs);
    }

    function test_cancel_blocks_replay_and_rotation_cancels() public {
        (PQAccount.Config memory c, uint256[] memory so, uint256[] memory go) =
            _cfg(_seeds(1), 1, PQAccount.Mode.HYBRID, _seeds(21, 22, 23), 2);
        PQAccount a = _deploy(c, 0);
        (PQAccount.Config memory n,,) = _cfg(_seeds(2), 1, PQAccount.Mode.HYBRID, _none(), 0);
        (PQAccount.PQSig[] memory g, bytes[] memory gEc) = _recoverySigs(a, go, _idx(0, 1), n);
        a.initiateRecovery(n, g, gEc);

        PackedUserOperation memory op =
            _op(a, abi.encodeCall(PQAccount.execute, (address(a), 0, abi.encodeCall(PQAccount.cancelRecovery, ()))));
        bytes32 h = _hash(op);
        op.signature = abi.encode(_pq(so, _idx(0), CTX_USEROP, h), _ecdsas(so, _idx(0), h));
        _handle(op);
        assertEq(a.pendingRecoveryHash(), bytes32(0));

        vm.expectRevert(PQAccount.GuardianCheckFailed.selector);
        a.initiateRecovery(n, g, gEc); // nonce bumped: replay refused

        (PQAccount.PQSig[] memory g2, bytes[] memory g2Ec) = _recoverySigs(a, go, _idx(1, 2), n);
        a.initiateRecovery(n, g2, g2Ec);
        op = _op(a, abi.encodeCall(PQAccount.execute, (address(a), 0, abi.encodeCall(PQAccount.rotate, (c)))));
        h = _hash(op);
        op.signature = abi.encode(_pq(so, _idx(0), CTX_USEROP, h), _ecdsas(so, _idx(0), h));
        _handle(op);
        assertEq(a.pendingRecoveryHash(), bytes32(0), "rotation cancels a pending recovery");
        vm.warp(block.timestamp + 30 days);
        vm.expectRevert(PQAccount.NoRecoveryPending.selector);
        a.finalizeRecovery(n);
    }

    function test_no_guardians_no_recovery() public {
        (PQAccount.Config memory c,,) = _cfg(_seeds(1), 1, PQAccount.Mode.PQ_ONLY, _none(), 0);
        PQAccount a = _deploy(c, 0);
        vm.expectRevert(PQAccount.NoGuardians.selector);
        a.initiateRecovery(c, new PQAccount.PQSig[](0), new bytes[](0));
    }

    // ------------------------------------------------------------ fuzz

    /// Any signature blob other than a valid one never validates (or reverts in decode).
    function testFuzz_random_signature_never_validates(bytes calldata junk) public {
        (PQAccount.Config memory c,,) = _cfg(_seeds(1), 1, PQAccount.Mode.HYBRID, _none(), 0);
        PQAccount a = _deploy(c, 0);
        PackedUserOperation memory op = _op(a, _transfer(1 ether));
        op.signature = junk;
        bytes32 h = _hash(op);
        vm.prank(address(ep));
        // PQB-13: no bytes can make validation revert, so a revert is a failure here.
        uint256 v = a.validateUserOp(op, h, 0);
        assertEq(v, 1);
    }
}
