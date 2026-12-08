// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {ValidatorRegistryV2} from "../../src/consensus/ValidatorRegistryV2.sol";
import {EquivocationEvidence} from "../../src/consensus/EquivocationEvidence.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";
import {FixtureSBT, FixturePool, FixtureAttestors, FixtureGovernor} from "./ValidatorRegistryV2.t.sol";
import {SigOracles, OracleBase} from "./helpers/SigOracles.sol";
import {Vr2Signer, Vr2Votes} from "./helpers/Vr2Signer.sol";

/// @title ValidatorRegistryV2PqTest: the ML-DSA-65 key slot and dual-signature evidence (B22 PR-V)
/// @notice Owner round 3 (R3-2, R3-4) and SD-8/C-5/C-13: each validator key set carries a full
///         1952-byte ML-DSA-65 key with a proof of possession, bound in the same call as the
///         Ed25519 / VRF / BLS keys, and equivocation evidence needs BOTH the Ed25519 and the
///         ML-DSA-65 signature on each vote. NO verifier is mocked here: the signature oracles
///         (helpers/SigOracles.sol) sit at 0x0120, 0x0123 and the P-256 verifier with the real
///         input framing, and only the holder of a key can sign with it, so every forgery,
///         key substitution and cross-domain replay below really fails.
contract ValidatorRegistryV2PqTest is Test {
    bytes32 internal constant GENESIS = keccak256("tok1b-genesis");
    bytes internal constant POP_CTX = "citrate-validator-pq-pop/v1";
    bytes internal constant VOTE_CTX = "citrate-consensus/v1/vote";

    ValidatorRegistryV2 internal reg;
    FixtureSBT internal sbt;
    FixturePool internal stk;
    FixtureGovernor internal gov;
    FixtureAttestors internal att;

    Vr2Signer internal aliceKeys; // the honest validator's key store
    Vr2Signer internal mallory; // the attacker's own key store
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);
    address internal kyb = address(0xA77E);
    address internal instAdmin = address(0xAD);
    uint256 internal ka;
    uint256 internal kb;
    bytes32 internal nodeA;
    bytes32 internal nodeB;

    function setUp() public {
        vm.warp(1_900_000_000);
        SigOracles.install(vm);
        att = new FixtureAttestors();
        att.set(kyb, 2);
        reg = new ValidatorRegistryV2(address(this), att);
        sbt = new FixtureSBT(address(reg));
        stk = new FixturePool(address(reg));
        reg.bindMemberSbt(address(sbt));
        reg.bindGrantPool(address(stk));
        gov = new FixtureGovernor(14 days, 2000);
        reg.bindGovernor(address(gov));
        reg.seal();
        aliceKeys = new Vr2Signer();
        mallory = new Vr2Signer();
        ka = sbt.mint(alice);
        kb = sbt.mint(bob);
        for (uint256 t = ka; t <= kb; ++t) {
            sbt.set(t, uint64(vm.getBlockTimestamp() + 30 days));
            stk.set(t, 10_000 ether);
        }
        nodeA = _node(aliceKeys, alice, ka);
        nodeB = _node(mallory, bob, kb);
    }

    // ─────────────────────────────── helpers ───────────────────────────────

    function _node(Vr2Signer s, address holder, uint256 t) internal returns (bytes32) {
        bytes32 nk = s.nodeKey();
        bytes memory sig = s.signNode(reg, nk, t, bytes32(0), 0);
        vm.prank(holder);
        return reg.registerNode(nk, sig, t, bytes32(0), 0);
    }

    function _bindCall(address holder, uint256 t, bytes32 node, Vr2Signer.Keys memory k, Vr2Signer.BindSigs memory s)
        internal
    {
        vm.prank(holder);
        reg.bindKeys(t, node, k.ed, s.edSig, s.vrf, k.bls, k.blsPop, k.pk, s.pop);
    }

    /// An honest, fully signed bind; returns the keys.
    function _bind(Vr2Signer s, address holder, uint256 t, bytes32 node) internal returns (Vr2Signer.Keys memory k) {
        k = s.newKeys();
        _bindCall(holder, t, node, k, s.signDigest(k, s.tokenDigest(reg, t, node, k)));
    }

    function _vote(uint64 height, bytes32 blockHash) internal view returns (bytes memory) {
        return Vr2Votes.vote(uint64(block.chainid), GENESIS, Vr2Votes.epochAt(vm.getBlockTimestamp()), height, blockHash);
    }

    function _recordGenesis() internal {
        vm.roll(10);
        vm.setBlockhash(0, GENESIS);
        reg.recordGenesisHash();
    }

    struct Ev {
        bytes va;
        bytes sa;
        bytes pa;
        bytes vb;
        bytes sb;
        bytes pb;
    }

    /// Two honestly dual-signed conflicting votes by `k` (a real equivocation).
    function _equivocation(Vr2Signer s, Vr2Signer.Keys memory k, uint64 h) internal view returns (Ev memory e) {
        e.va = _vote(h, "block-x");
        e.vb = _vote(h, "block-y");
        (e.sa, e.pa) = s.signVote(k, e.va);
        (e.sb, e.pb) = s.signVote(k, e.vb);
    }

    function _submit(bytes32 ed, Ev memory e) internal {
        reg.submitEquivocation(ed, e.va, e.sa, e.pa, e.vb, e.sb, e.pb);
    }

    function _keyUsed(bytes memory pk) internal pure returns (bytes32) {
        return keccak256(abi.encode("mldsa65", keccak256(pk)));
    }

    // ───────────────────────── the fixture itself ─────────────────────────

    /// The oracles are not "always valid": a signature verifies only from the key's holder.
    function test_oracle_forgeriesFailAndOnlyTheHolderSigns() public {
        Vr2Signer.Keys memory k = aliceKeys.newKeys();
        bytes memory m = "message";
        (bytes memory es, bytes memory ps) = aliceKeys.signVote(k, m);
        // a real signature verifies
        (bool ok, bytes memory out) = address(0x0120).staticcall(abi.encodePacked(k.ed, es, m));
        assertTrue(ok && abi.decode(out, (uint256)) == 1, "ed valid");
        (ok, out) = address(0x0123).staticcall(abi.encodePacked(k.pk, ps, uint8(VOTE_CTX.length), VOTE_CTX, m));
        assertTrue(ok && abi.decode(out, (uint256)) == 1, "pq valid");
        // other message, other ctx, zero signature: invalid, never a revert
        (ok, out) = address(0x0120).staticcall(abi.encodePacked(k.ed, es, bytes("other")));
        assertEq(abi.decode(out, (uint256)), 0);
        (ok, out) = address(0x0123).staticcall(abi.encodePacked(k.pk, ps, uint8(POP_CTX.length), POP_CTX, m));
        assertEq(abi.decode(out, (uint256)), 0, "ctx is bound");
        (ok, out) = address(0x0123).staticcall(abi.encodePacked(k.pk, new bytes(3309), uint8(0), m));
        assertEq(abi.decode(out, (uint256)), 0);
        (ok, out) = address(0x0123).staticcall(hex"00");
        assertTrue(ok);
        assertEq(abi.decode(out, (uint256)), 0, "malformed input is invalid, not an error");
        // nobody but the holder can sign
        vm.expectRevert(OracleBase.NotKeyOwner.selector);
        mallory.signEd(k.ed, m);
        vm.expectRevert(OracleBase.NotKeyOwner.selector);
        mallory.signPq(k.pk, VOTE_CTX, m);
    }

    // ───────────────────────────── the key slot ─────────────────────────────

    function test_bindStoresTheFullMldsaKeyPerEd25519Key() public {
        Vr2Signer.Keys memory k = _bind(aliceKeys, alice, ka, nodeA);
        ValidatorRegistryV2.KeySet memory ks = reg.keySetOf(ka);
        assertTrue(ks.live);
        assertEq(ks.mldsaPkHash, keccak256(k.pk), "hash in the key set");
        assertEq(reg.mldsaPubKeyOf(k.ed), k.pk, "full 1952-byte key per Ed25519 key");
        assertEq(reg.mldsaPubKeyOf(k.ed).length, 1952);
        assertTrue(reg.consensusKeyUsed(_keyUsed(k.pk)), "the ML-DSA key is burned");
        assertEq(reg.mldsaPubKeyOf(keccak256("unbound")).length, 0);
    }

    function test_bindEmitsTheMldsaKeyHash() public {
        Vr2Signer.Keys memory k = aliceKeys.newKeys();
        Vr2Signer.BindSigs memory s = aliceKeys.signDigest(k, aliceKeys.tokenDigest(reg, ka, nodeA, k));
        vm.expectEmit(true, true, false, true, address(reg));
        emit ValidatorRegistryV2.KeysBound(
            ka, nodeA, k.ed, keccak256(abi.encode(k.vx, k.vy)), keccak256(k.bls), keccak256(k.pk)
        );
        _bindCall(alice, ka, nodeA, k, s);
    }

    /// PoP by a different ML-DSA key (the attacker's own) over the right digest: refused.
    function test_popByAnotherKeyRefused() public {
        Vr2Signer.Keys memory k = aliceKeys.newKeys();
        Vr2Signer.BindSigs memory s = aliceKeys.signDigest(k, aliceKeys.tokenDigest(reg, ka, nodeA, k));
        Vr2Signer.Keys memory m = mallory.newKeys();
        s.pop = mallory.signPq(m.pk, POP_CTX, abi.encodePacked(aliceKeys.tokenDigest(reg, ka, nodeA, k)));
        vm.expectRevert(ValidatorRegistryV2.BadKeySignature.selector);
        _bindCall(alice, ka, nodeA, k, s);
    }

    /// Key substitution: the attacker names the victim's PUBLIC ML-DSA key with its own classical
    /// keys. It cannot sign the PoP, so nothing binds and nothing is burned: the victim binds later.
    function test_victimsPublicMldsaKeyCannotBeSquattedByAPopOverIt() public {
        Vr2Signer.Keys memory victim = aliceKeys.newKeys();
        Vr2Signer.Keys memory m = mallory.newKeys();
        m.pk = victim.pk;
        Vr2Signer.BindSigs memory s = _malloryClassicalSigs(m);
        s.pop = new bytes(3309); // cannot sign with the victim's key
        vm.expectRevert(ValidatorRegistryV2.BadKeySignature.selector);
        _bindCall(bob, kb, nodeB, m, s);
        assertFalse(reg.consensusKeyUsed(_keyUsed(victim.pk)), "a failed bind burns nothing");
        _bindCall(alice, ka, nodeA, victim, aliceKeys.signDigest(victim, aliceKeys.tokenDigest(reg, ka, nodeA, victim)));
        assertEq(reg.mldsaPubKeyOf(victim.ed), victim.pk, "the victim binds its own key");
    }

    /// Mallory's own Ed25519 and VRF signatures over the digest that names `m.pk`.
    function _malloryClassicalSigs(Vr2Signer.Keys memory m) internal view returns (Vr2Signer.BindSigs memory s) {
        bytes32 d = mallory.tokenDigest(reg, kb, nodeB, m);
        s.edSig = mallory.signEd(m.ed, abi.encodePacked(d));
        (uint256 r, uint256 ss) = mallory.signVrf(m.vx, m.vy, d);
        s.vrf = [m.vx, m.vy, r, ss];
    }

    function test_popWithTheVoteContextRefused() public {
        Vr2Signer.Keys memory k = aliceKeys.newKeys();
        bytes32 d = aliceKeys.tokenDigest(reg, ka, nodeA, k);
        Vr2Signer.BindSigs memory s = aliceKeys.signDigest(k, d);
        s.pop = aliceKeys.signPq(k.pk, VOTE_CTX, abi.encodePacked(d)); // domain confusion
        vm.expectRevert(ValidatorRegistryV2.BadKeySignature.selector);
        _bindCall(alice, ka, nodeA, k, s);
    }

    /// The PoP is over the one digest: another token, nonce, registry or chain id does not bind.
    function test_popOverAnotherTokenNonceRegistryOrChainRefused() public {
        Vr2Signer.Keys memory k = aliceKeys.newKeys();
        bytes32 good = aliceKeys.tokenDigest(reg, ka, nodeA, k);
        Vr2Signer.BindSigs memory s = aliceKeys.signDigest(k, good);
        bytes32[4] memory wrong;
        wrong[0] = reg.bindKeysDigest(kb, nodeA, k.ed, keccak256(abi.encode(k.vx, k.vy)), keccak256(k.bls), keccak256(k.pk), 0);
        wrong[1] = reg.bindKeysDigest(ka, nodeA, k.ed, keccak256(abi.encode(k.vx, k.vy)), keccak256(k.bls), keccak256(k.pk), 1);
        ValidatorRegistryV2 other = new ValidatorRegistryV2(address(this), att);
        wrong[2] = other.bindKeysDigest(ka, nodeA, k.ed, keccak256(abi.encode(k.vx, k.vy)), keccak256(k.bls), keccak256(k.pk), 0);
        uint256 cid = vm.getChainId();
        vm.chainId(cid + 1);
        wrong[3] = reg.bindKeysDigest(ka, nodeA, k.ed, keccak256(abi.encode(k.vx, k.vy)), keccak256(k.bls), keccak256(k.pk), 0);
        vm.chainId(cid);
        for (uint256 i; i < 4; ++i) {
            assertTrue(wrong[i] != good);
            Vr2Signer.BindSigs memory w = aliceKeys.signDigest(k, good);
            w.pop = aliceKeys.signPq(k.pk, POP_CTX, abi.encodePacked(wrong[i]));
            vm.expectRevert(ValidatorRegistryV2.BadKeySignature.selector);
            _bindCall(alice, ka, nodeA, k, w);
        }
        _bindCall(alice, ka, nodeA, k, s);
    }

    /// The classical keys still have to sign: a valid PoP with a forged Ed25519 or VRF signature fails.
    function test_eachOfTheThreeSignaturesIsRequired() public {
        Vr2Signer.Keys memory k = aliceKeys.newKeys();
        Vr2Signer.BindSigs memory s = aliceKeys.signDigest(k, aliceKeys.tokenDigest(reg, ka, nodeA, k));
        Vr2Signer.BindSigs memory w = aliceKeys.signDigest(k, aliceKeys.tokenDigest(reg, ka, nodeA, k));
        w.edSig = new bytes(64);
        vm.expectRevert(ValidatorRegistryV2.BadKeySignature.selector);
        _bindCall(alice, ka, nodeA, k, w);
        w = aliceKeys.signDigest(k, aliceKeys.tokenDigest(reg, ka, nodeA, k));
        w.vrf[2] ^= 1;
        vm.expectRevert(ValidatorRegistryV2.BadKeySignature.selector);
        _bindCall(alice, ka, nodeA, k, w);
        w = aliceKeys.signDigest(k, aliceKeys.tokenDigest(reg, ka, nodeA, k));
        w.pop[100] ^= 0x01;
        vm.expectRevert(ValidatorRegistryV2.BadKeySignature.selector);
        _bindCall(alice, ka, nodeA, k, w);
        _bindCall(alice, ka, nodeA, k, s);
    }

    function test_mldsaLengthsAreExact() public {
        Vr2Signer.Keys memory k = aliceKeys.newKeys();
        Vr2Signer.BindSigs memory s = aliceKeys.signDigest(k, aliceKeys.tokenDigest(reg, ka, nodeA, k));
        uint256[4] memory pkLens = [uint256(0), 1951, 1953, 3309];
        for (uint256 i; i < 4; ++i) {
            vm.prank(alice);
            vm.expectRevert(ValidatorRegistryV2.BadKeyLength.selector);
            reg.bindKeys(ka, nodeA, k.ed, s.edSig, s.vrf, k.bls, k.blsPop, new bytes(pkLens[i]), s.pop);
        }
        uint256[4] memory sigLens = [uint256(0), 3308, 3310, 1952];
        for (uint256 i; i < 4; ++i) {
            vm.prank(alice);
            vm.expectRevert(ValidatorRegistryV2.BadKeyLength.selector);
            reg.bindKeys(ka, nodeA, k.ed, s.edSig, s.vrf, k.bls, k.blsPop, k.pk, new bytes(sigLens[i]));
        }
    }

    /// INV-C5 for the PQ key: an ML-DSA key binds once, ever (no reuse across tokens or rotation).
    function test_mldsaKeyBindsOnceEver() public {
        Vr2Signer.Keys memory k = _bind(aliceKeys, alice, ka, nodeA);
        vm.prank(alice);
        reg.unbindKeys(ka);
        Vr2Signer.Keys memory k2 = aliceKeys.newKeys();
        k2.pk = k.pk; // fresh classical keys, the old PQ key
        Vr2Signer.BindSigs memory s = aliceKeys.signDigest(k2, aliceKeys.tokenDigest(reg, ka, nodeA, k2));
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.KeyUsed.selector, _keyUsed(k.pk)));
        _bindCall(alice, ka, nodeA, k2, s);
    }

    function test_institutionKeySetCarriesTheMldsaKeyToo() public {
        bytes32 inst = keccak256("inst");
        bytes32 grp = keccak256("grp");
        vm.prank(kyb);
        reg.registerInstitution(inst, grp, instAdmin);
        vm.prank(instAdmin);
        reg.offerStaff(inst, kb);
        vm.prank(bob);
        reg.acceptStaff(inst, kb);
        Vr2Signer adminKeys = new Vr2Signer();
        bytes32 nk = adminKeys.nodeKey();
        bytes memory nsig = adminKeys.signNode(reg, nk, kb, inst, 2);
        vm.prank(instAdmin);
        bytes32 nodeI = reg.registerNode(nk, nsig, kb, inst, 2);
        Vr2Signer.Keys memory k = adminKeys.newKeys();
        bytes32 d = adminKeys.instDigest(reg, grp, nodeI, k);
        Vr2Signer.BindSigs memory s = adminKeys.signDigest(k, d);
        Vr2Signer.BindSigs memory w = adminKeys.signDigest(k, d);
        w.pop = new bytes(3309);
        vm.prank(instAdmin);
        vm.expectRevert(ValidatorRegistryV2.BadKeySignature.selector);
        reg.bindInstitutionKeys(grp, nodeI, k.ed, w.edSig, w.vrf, k.bls, k.blsPop, k.pk, w.pop);
        vm.prank(instAdmin);
        reg.bindInstitutionKeys(grp, nodeI, k.ed, s.edSig, s.vrf, k.bls, k.blsPop, k.pk, s.pop);
        assertEq(reg.institutionKeySetOf(grp).mldsaPkHash, keccak256(k.pk));
        assertEq(reg.mldsaPubKeyOf(k.ed), k.pk);
        // dual evidence works for institution keys as well
        _recordGenesis();
        _submit(k.ed, _equivocation(adminKeys, k, 9));
        assertTrue(reg.institutionSlashed(grp));
    }

    // ────────────────────────── dual-signature evidence ──────────────────────────

    function test_dualEvidenceSlashes() public {
        Vr2Signer.Keys memory k = _bind(aliceKeys, alice, ka, nodeA);
        _recordGenesis();
        vm.prank(bob); // anyone may submit
        _submit(k.ed, _equivocation(aliceKeys, k, 5));
        assertTrue(reg.tokenSlashed(ka));
        assertEq(stk.slashedWith(ka) != bytes32(0), true);
    }

    /// An Ed25519 forger alone cannot frame: Ed25519-only evidence (no or wrong ML-DSA) fails.
    function test_ed25519OnlyEvidenceRefused() public {
        Vr2Signer.Keys memory k = _bind(aliceKeys, alice, ka, nodeA);
        _recordGenesis();
        Ev memory e = _equivocation(aliceKeys, k, 5);
        bytes[4] memory badPq = [new bytes(0), new bytes(3309), new bytes(3308), e.pb];
        for (uint256 i; i < 4; ++i) {
            vm.expectRevert(EquivocationEvidence.BadSignature.selector);
            reg.submitEquivocation(k.ed, e.va, e.sa, badPq[i], e.vb, e.sb, e.pb);
        }
        vm.expectRevert(EquivocationEvidence.BadSignature.selector);
        reg.submitEquivocation(k.ed, e.va, e.sa, e.pa, e.vb, e.sb, e.pa); // B's PQ sig is A's
        assertFalse(reg.tokenSlashed(ka));
    }

    /// An ML-DSA forger alone cannot frame either: valid ML-DSA with a forged Ed25519 fails.
    function test_mldsaOnlyEvidenceRefused() public {
        Vr2Signer.Keys memory k = _bind(aliceKeys, alice, ka, nodeA);
        _recordGenesis();
        Ev memory e = _equivocation(aliceKeys, k, 5);
        vm.expectRevert(EquivocationEvidence.BadSignature.selector);
        reg.submitEquivocation(k.ed, e.va, new bytes(64), e.pa, e.vb, e.sb, e.pb);
        vm.expectRevert(EquivocationEvidence.BadSignature.selector);
        reg.submitEquivocation(k.ed, e.va, e.sa, e.pa, e.vb, e.sa, e.pb);
        assertFalse(reg.tokenSlashed(ka));
    }

    /// The attacker signs two votes with ITS OWN ML-DSA key and the victim's Ed25519 key
    /// (pretend the attacker broke Ed25519): the registry checks the victim's stored ML-DSA key.
    function test_pqSignaturesFromAnotherKeyRefused() public {
        Vr2Signer.Keys memory k = _bind(aliceKeys, alice, ka, nodeA);
        _recordGenesis();
        Ev memory e = _equivocation(aliceKeys, k, 5); // Ed25519 halves "forged" (taken from the victim)
        Vr2Signer.Keys memory m = mallory.newKeys();
        e.pa = mallory.signPq(m.pk, VOTE_CTX, e.va);
        e.pb = mallory.signPq(m.pk, VOTE_CTX, e.vb);
        vm.expectRevert(EquivocationEvidence.BadSignature.selector);
        _submit(k.ed, e);
        assertFalse(reg.tokenSlashed(ka));
    }

    function test_pqVoteSignatureWithThePopContextRefused() public {
        Vr2Signer.Keys memory k = _bind(aliceKeys, alice, ka, nodeA);
        _recordGenesis();
        Ev memory e = _equivocation(aliceKeys, k, 5);
        e.pa = aliceKeys.signPq(k.pk, POP_CTX, e.va);
        vm.expectRevert(EquivocationEvidence.BadSignature.selector);
        _submit(k.ed, e);
    }

    /// One conflict, one evidence id: resubmitting with other (also valid) orderings is EvidenceUsed.
    function test_replayIsTheSameEvidence() public {
        Vr2Signer.Keys memory k = _bind(aliceKeys, alice, ka, nodeA);
        _recordGenesis();
        Ev memory e = _equivocation(aliceKeys, k, 5);
        _submit(k.ed, e);
        bytes32 id = keccak256(
            abi.encode(k.ed, uint64(5), bytes32("block-x") < bytes32("block-y") ? bytes32("block-x") : bytes32("block-y"),
            bytes32("block-x") < bytes32("block-y") ? bytes32("block-y") : bytes32("block-x"))
        );
        vm.expectRevert(abi.encodeWithSelector(ValidatorRegistryV2.EvidenceUsed.selector, id));
        reg.submitEquivocation(k.ed, e.vb, e.sb, e.pb, e.va, e.sa, e.pa);
    }

    /// After rotation the OLD key set is still slashable with the OLD ML-DSA key; the new key
    /// cannot stand in for it.
    function test_rotatedOutKeyStillSlashableWithItsOwnMldsaKey() public {
        Vr2Signer.Keys memory old = _bind(aliceKeys, alice, ka, nodeA);
        Ev memory e = _equivocation(aliceKeys, old, 5);
        vm.prank(alice);
        reg.unbindKeys(ka);
        Vr2Signer.Keys memory nk = _bind(aliceKeys, alice, ka, nodeA);
        assertEq(reg.mldsaPubKeyOf(old.ed), old.pk, "the old key stays on record");
        _recordGenesis();
        Ev memory w = Ev(e.va, e.sa, aliceKeys.signPq(nk.pk, VOTE_CTX, e.va), e.vb, e.sb, aliceKeys.signPq(nk.pk, VOTE_CTX, e.vb));
        vm.expectRevert(EquivocationEvidence.BadSignature.selector);
        _submit(old.ed, w);
        _submit(old.ed, e);
        assertTrue(reg.tokenSlashed(ka));
        assertFalse(reg.keySetOf(ka).live, "the token's live set is retired");
    }

    /// Cross-chain / cross-genesis replay of honest dual-signed votes: refused before any signature.
    function test_votesFromAnotherChainOrGenesisRefused() public {
        Vr2Signer.Keys memory k = _bind(aliceKeys, alice, ka, nodeA);
        _recordGenesis();
        uint64 ep = Vr2Votes.epochAt(vm.getBlockTimestamp());
        Ev memory e;
        e.va = Vr2Votes.vote(uint64(block.chainid + 1), GENESIS, ep, 5, "x");
        e.vb = Vr2Votes.vote(uint64(block.chainid + 1), GENESIS, ep, 5, "y");
        (e.sa, e.pa) = aliceKeys.signVote(k, e.va);
        (e.sb, e.pb) = aliceKeys.signVote(k, e.vb);
        vm.expectRevert(abi.encodeWithSelector(EquivocationEvidence.WrongChain.selector, uint64(block.chainid + 1)));
        _submit(k.ed, e);
        e.va = Vr2Votes.vote(uint64(block.chainid), keccak256("r1007"), ep, 5, "x");
        e.vb = Vr2Votes.vote(uint64(block.chainid), keccak256("r1007"), ep, 5, "y");
        (e.sa, e.pa) = aliceKeys.signVote(k, e.va);
        (e.sb, e.pb) = aliceKeys.signVote(k, e.vb);
        vm.expectRevert(abi.encodeWithSelector(EquivocationEvidence.WrongGenesis.selector, keccak256("r1007")));
        _submit(k.ed, e);
    }

    // ───────────────────── recordGenesisHash ordering (REVIEWER-2/3/4) ─────────────────────

    /// REGRESSION: NotSealed is the FIRST check, ahead of the hash-availability and once-only checks,
    /// so a ceremony-time call can never record the devnet's blockhash(0) or reveal anything else.
    function test_recordGenesisHashRevertsNotSealedFirst() public {
        ValidatorRegistryV2 r2 = new ValidatorRegistryV2(address(this), att);
        vm.roll(300); // blockhash(0) unavailable: GenesisHashUnavailable would fire if checked first
        vm.expectRevert(ValidatorRegistryV2.NotSealed.selector);
        r2.recordGenesisHash();
        vm.roll(5);
        vm.setBlockhash(0, keccak256("devnet"));
        vm.expectRevert(ValidatorRegistryV2.NotSealed.selector);
        r2.recordGenesisHash();
        assertEq(r2.genesisHash(), bytes32(0));
        assertEq(r2.genesisHashSetAt(), 0);
    }

    // ─────────────────────────────── fuzz ───────────────────────────────

    /// Any PoP that is not the key holder's signature over this exact digest never binds.
    function testFuzz_randomPopNeverBinds(bytes32 salt) public {
        Vr2Signer.Keys memory k = aliceKeys.newKeys();
        Vr2Signer.BindSigs memory s = aliceKeys.signDigest(k, aliceKeys.tokenDigest(reg, ka, nodeA, k));
        bytes memory pop = new bytes(3309);
        for (uint256 i; i < 104; ++i) {
            bytes32 w = keccak256(abi.encode(salt, i));
            for (uint256 j; j < 32 && i * 32 + j < 3309; ++j) pop[i * 32 + j] = w[j];
        }
        vm.assume(keccak256(pop) != keccak256(s.pop));
        s.pop = pop;
        vm.expectRevert(ValidatorRegistryV2.BadKeySignature.selector);
        _bindCall(alice, ka, nodeA, k, s);
    }

    /// Flipping any one byte of a valid PoP or of the key makes the bind fail.
    function testFuzz_mutatedPopOrKeyByteRefused(uint256 idx, uint8 x, bool inKey) public {
        x = uint8(bound(x, 1, 255));
        Vr2Signer.Keys memory k = aliceKeys.newKeys();
        Vr2Signer.BindSigs memory s = aliceKeys.signDigest(k, aliceKeys.tokenDigest(reg, ka, nodeA, k));
        if (inKey) {
            idx = bound(idx, 0, 1951);
            k.pk[idx] = bytes1(uint8(k.pk[idx]) ^ x); // the digest names the new key: PoP is over the old
        } else {
            idx = bound(idx, 0, 3308);
            s.pop[idx] = bytes1(uint8(s.pop[idx]) ^ x);
        }
        vm.expectRevert(ValidatorRegistryV2.BadKeySignature.selector);
        _bindCall(alice, ka, nodeA, k, s);
    }

    /// Any one-byte change to either ML-DSA vote signature leaves the validator unslashed.
    function testFuzz_mutatedPqVoteSignatureNeverSlashes(uint256 idx, uint8 x, bool second) public {
        x = uint8(bound(x, 1, 255));
        idx = bound(idx, 0, 3308);
        Vr2Signer.Keys memory k = _bind(aliceKeys, alice, ka, nodeA);
        _recordGenesis();
        Ev memory e = _equivocation(aliceKeys, k, 5);
        if (second) e.pb[idx] = bytes1(uint8(e.pb[idx]) ^ x);
        else e.pa[idx] = bytes1(uint8(e.pa[idx]) ^ x);
        vm.expectRevert(EquivocationEvidence.BadSignature.selector);
        _submit(k.ed, e);
        assertFalse(reg.tokenSlashed(ka));
    }

    /// Random signature bytes against an honest validator's key never slash it.
    function testFuzz_randomEvidenceNeverSlashesAnHonestKey(bytes32 a, bytes32 b, uint64 h) public {
        Vr2Signer.Keys memory k = _bind(aliceKeys, alice, ka, nodeA);
        _recordGenesis();
        bytes memory va = _vote(h, a);
        bytes memory vb = _vote(h, b);
        bytes memory edA = abi.encodePacked(keccak256(abi.encode(a, 1)), keccak256(abi.encode(a, 2)));
        bytes memory edB = abi.encodePacked(keccak256(abi.encode(b, 1)), keccak256(abi.encode(b, 2)));
        bytes memory pq = abi.encodePacked(keccak256(abi.encode(a, b)), new bytes(3277));
        try reg.submitEquivocation(k.ed, va, edA, pq, vb, edB, pq) {
            fail();
        } catch {}
        assertFalse(reg.tokenSlashed(ka));
    }
}
