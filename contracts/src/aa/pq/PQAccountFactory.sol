// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {LibClone} from "../../../lib/kernel/lib/solady/src/utils/LibClone.sol";
import {PQAccount} from "./PQAccount.sol";

/// @title PQAccountFactory - CREATE2 factory for post-quantum smart accounts
/// @notice ADR_PQ_ACCOUNTS_2026-12-07, section 3.3. Deploys ERC-1167 clones of
///         one immutable `PQAccount` implementation at
///
///           salt    = keccak256(abi.encodePacked(configHash(cfg), userSalt))
///           address = CREATE2(this, salt, clone(implementation))
///
///         so the address is a pure function of the ML-DSA-65 key hashes (and
///         the rest of the config) plus a salt. Clone and initialize happen in
///         one call, and the salt commits to the exact config that is
///         initialized, so anyone may deploy an account for anyone: the result
///         is always controlled by the committed keys. No permit, no owner.
///
///         Usable as an ERC-4337 `initCode` factory
///         (`factory ++ createAccount(cfg, userSalt)`).
contract PQAccountFactory {
    /// The immutable implementation every clone delegates to.
    PQAccount public immutable implementation;

    event AccountCreated(address indexed account, bytes32 indexed configHash, bytes32 userSalt);

    error ZeroAddress();

    constructor(PQAccount implementation_) {
        if (address(implementation_) == address(0) || address(implementation_).code.length == 0) {
            revert ZeroAddress();
        }
        implementation = implementation_;
    }

    /// @notice The CREATE2 salt for (`cfg`, `userSalt`).
    function salt(PQAccount.Config calldata cfg, bytes32 userSalt) public view returns (bytes32) {
        return keccak256(abi.encodePacked(implementation.configHash(cfg), userSalt));
    }

    /// @notice The address `createAccount(cfg, userSalt)` deploys to (offline-
    ///         computable; wallet-core reproduces it byte for byte).
    function getAddress(PQAccount.Config calldata cfg, bytes32 userSalt) public view returns (address) {
        return LibClone.predictDeterministicAddress(address(implementation), salt(cfg, userSalt), address(this));
    }

    /// @notice Deploy and initialize the account, or return it if it exists.
    function createAccount(PQAccount.Config calldata cfg, bytes32 userSalt) external returns (PQAccount account) {
        bytes32 s = salt(cfg, userSalt);
        address predicted = LibClone.predictDeterministicAddress(address(implementation), s, address(this));
        if (predicted.code.length != 0) {
            return PQAccount(payable(predicted));
        }
        account = PQAccount(payable(LibClone.cloneDeterministic(address(implementation), s)));
        account.initialize(cfg);
        emit AccountCreated(address(account), implementation.configHash(cfg), userSalt);
    }
}
