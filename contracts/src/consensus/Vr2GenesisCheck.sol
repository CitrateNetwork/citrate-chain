// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {
    ValidatorRegistryV2,
    IMemberSBTv2,
    INodeGrantPool,
    ISbtGovernorView
} from "./ValidatorRegistryV2.sol";
import {SaltEconomics as E} from "../lib/SaltEconomics.sol";
import {InitialAdmin} from "../lib/InitialAdmin.sol";

/// @title Vr2GenesisCheck: block-0 assertions over ValidatorRegistryV2 (TOK1B genesis cut)
/// @notice The checks the ceremony integration test (Tok1bBlock0Integration) and the dry run run
///         against the block-0 registry, and the storage positions the Rust genesis builder
///         (chain#561 GenesisCheck, no EVM) reads from the alloc. Owner 2026-12-08: every block-0
///         state write is validated against the ceremony book; REVIEWER-4: VR2 is SEALED in
///         block 0 and its genesis hash is still unset (blockhash(0) commits to the block-0 state,
///         so it can only be recorded on the live chain, by recordGenesisHash in blocks 1..256).
/// @dev The layout constants are pinned by the tripwire test
///      contracts/test/consensus/Vr2GenesisCheck.t.sol (vm.load against a live instance), so a
///      storage move fails CI before the builder reads the wrong slot.
library Vr2GenesisCheck {
    /// `isSealed`: a bool packed after `governor` (address, 20 bytes) in slot 3.
    uint256 internal constant SEALED_SLOT = 3;
    uint256 internal constant SEALED_OFFSET = 20;
    /// `genesisHash` (bytes32) and `genesisHashSetAt` (uint64, low-order bytes of its slot).
    uint256 internal constant GENESIS_HASH_SLOT = 11;
    uint256 internal constant GENESIS_HASH_SET_AT_SLOT = 12;
    /// `_keys` (mapping(uint256 tokenId => KeySet)); a KeySet (no BLS fields, owner round 6 item 7)
    /// is nodeId +0, edKey +1, vrfX +2, vrfY +3, bindSeq (uint64) | live (bool, offset 8) +4,
    /// mldsaPkHash +5.
    uint256 internal constant KEYS_SLOT = 13;
    /// `_mldsaPkOf` (mapping(bytes32 edKey => bytes)): the full ML-DSA-65 key of a bound key set.
    uint256 internal constant MLDSA_PK_SLOT = 37;

    /// The ceremony book's block-0 addresses for the registry and its peers.
    struct Book {
        address registry;
        address sbt;
        address grantPool;
        address governor;
        address attestors;
        address ceremonyDeployer;
    }

    /// `what` names the failed check (a short ASCII tag), so the builder and the dry-run log
    /// can say which block-0 write disagrees with the book.
    error GenesisCheckFailed(bytes32 what);

    /// @notice Every block-0 invariant of the registry that does not depend on validator keys.
    function assertBlock0(ValidatorRegistryV2 vr, Book memory b) internal view {
        _req(address(vr) == b.registry && address(vr).code.length != 0, "registry");
        _req(vr.isSealed(), "sealed");
        _req(vr.genesisHash() == bytes32(0), "genesisHash");
        _req(vr.genesisHashSetAt() == 0, "genesisHashSetAt");
        _req(address(vr.sbt()) == b.sbt && address(vr.freshness()) == b.sbt && b.sbt.code.length != 0, "sbt");
        _req(address(vr.grantPool()) == b.grantPool && b.grantPool.code.length != 0, "grantPool");
        _req(address(vr.governor()) == b.governor && b.governor.code.length != 0, "governor");
        _req(address(vr.attestors()) == b.attestors && b.attestors.code.length != 0, "attestors");
        _req(
            vr.ceremonyDeployer() == b.ceremonyDeployer && b.ceremonyDeployer != InitialAdmin.CREATE2_FACTORY,
            "ceremonyDeployer"
        );
        // Pairing: both peers name this registry (slasher / registry), so neither can be swapped.
        _req(IMemberSBTv2(b.sbt).slasher() == address(vr), "sbt.slasher");
        INodeGrantPool pool = INodeGrantPool(b.grantPool);
        _req(pool.registry() == address(vr), "pool.registry");
        // Slashing window: U > W + EPOCH and the pool's window is the registry's W (seal() rule).
        _req(
            uint256(pool.unbondingSeconds()) > E.COMMITTEE_EVIDENCE_WINDOW_SECONDS + E.COMMITTEE_EPOCH_SECONDS,
            "pool.unbonding"
        );
        _req(uint256(pool.evidenceWindowSeconds()) == E.COMMITTEE_EVIDENCE_WINDOW_SECONDS, "pool.window");
        ISbtGovernorView g = ISbtGovernorView(b.governor);
        _req(
            g.timelockDelay() >= E.GOVERNANCE_TIMELOCK_SECONDS && g.quorumBps() >= E.GOVERNANCE_QUORUM_BPS,
            "governor.terms"
        );
        // The Ed25519 and ML-DSA-65 verifiers are precompiles on TOK1B: a block-0 account with code
        // there (for example an always-valid stub left from a ceremony devnet) would shadow them.
        _req(address(0x0120).code.length == 0, "ed25519.code");
        _req(address(0x0123).code.length == 0, "mldsa65.code");
    }

    /// @notice A genesis validator token: a live key set whose full ML-DSA-65 key is stored, is
    ///         1952 bytes and hashes to the set's mldsaPkHash, and whose Ed25519 key maps back to
    ///         the token (the K2 set at the cut; owner round 6: the protocol's own validators).
    function assertKeySetPq(ValidatorRegistryV2 vr, uint256 tokenId) internal view {
        ValidatorRegistryV2.KeySet memory ks = vr.keySetOf(tokenId);
        _req(ks.live, "keys.live");
        // The block-0 set is the token's first and only bind: no retired ceremony key can exist
        // that the book does not list (every bound Ed25519 key carries its ML-DSA key).
        _req(vr.bindNonce(tokenId) == 1, "keys.nonce");
        _pq(vr, ks);
        ValidatorRegistryV2.KeyHolder memory h = vr.keyHolderOf(ks.edKey);
        _req(h.kind == vr.KEY_TOKEN() && h.tokenId == tokenId, "keys.holder");
    }

    /// @notice The institution twin of assertKeySetPq for an owner group's key set.
    function assertInstKeySetPq(ValidatorRegistryV2 vr, bytes32 ownerGroup) internal view {
        ValidatorRegistryV2.KeySet memory ks = vr.institutionKeySetOf(ownerGroup);
        _req(ks.live, "instKeys.live");
        _req(vr.institutionBindNonce(ownerGroup) == 1, "instKeys.nonce");
        _pq(vr, ks);
        ValidatorRegistryV2.KeyHolder memory h = vr.keyHolderOf(ks.edKey);
        _req(h.kind == vr.KEY_INSTITUTION() && h.ownerGroup == ownerGroup, "instKeys.holder");
    }

    function _pq(ValidatorRegistryV2 vr, ValidatorRegistryV2.KeySet memory ks) private view {
        bytes memory pk = vr.mldsaPubKeyOf(ks.edKey);
        _req(pk.length == 1952, "mldsa.length");
        _req(ks.mldsaPkHash != bytes32(0) && keccak256(pk) == ks.mldsaPkHash, "mldsa.hash");
    }

    function _req(bool ok, bytes32 what) private pure {
        if (!ok) revert GenesisCheckFailed(what);
    }
}
