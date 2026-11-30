// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Governable} from "../lib/Governable.sol";
import {IAttestorRegistry} from "./IAttestorRegistry.sol";

/// RED STUB (TOK1B I2-2): signatures only, no checks. Replaced by the implementation.
contract AttestorRegistry is Governable, IAttestorRegistry {
    uint8 public constant SCOPE_KYC_INDIVIDUAL = 1;
    uint8 public constant SCOPE_KYB_ORG = 2;
    uint8 public constant SCOPE_DEVICE = 4;

    error ZeroAddress();
    error InvalidScope();
    error InvalidMintCap();
    error InvalidGovCap();
    error InvalidEpoch();
    error InvalidFieldElement();
    error EmptyBatch();
    error AttestorActive(address attestor);
    error UnknownAttestor(address attestor);
    error NotActiveAttestor(address attestor);
    error OutOfScope(address attestor, uint8 scope);
    error AlreadyCommitted(uint256 commitment);
    error NotCommitter(uint256 commitment);
    error ScopeMismatch(uint256 commitment);
    error AlreadyRevoked(uint256 commitment);
    error NotMinter(address caller);
    error UnknownRoot(uint256 root);
    error StaleRevocationRoot(uint256 root);
    error NullifierUsed(uint256 nullifier);
    error MintCapReached(address attestor);

    mapping(uint8 => address) public minterOf;

    constructor(address governance_, uint64, uint256) Governable(governance_) {}

    function addAttestor(address, uint8, uint32, uint16) external {}
    function removeAttestor(address) external {}
    function setScopes(address, uint8) external {}
    function setMintCap(address, uint32) external {}
    function setGovCapBps(address, uint16) external {}
    function setMinter(uint8 scope, address m) external { minterOf[scope] = m; }
    function commit(uint8, uint256[] calldata, uint256) external {}
    function revoke(uint8, uint256[] calldata, uint256) external {}
    function consumeMint(uint8, address, uint256, uint256, uint256) external {}

    function isActive(address) external pure returns (bool) { return false; }
    function hasScope(address, uint8) external pure returns (bool) { return false; }
    function mintCap(address) external pure returns (uint32) { return 0; }
    function govCapBps(address) external pure returns (uint16) { return 0; }
    function commitmentRoot(address, uint8) external pure returns (uint256) { return 0; }
    function commitmentCount(address, uint8) external pure returns (uint256) { return 0; }
    function commitmentLog(address, uint8) external pure returns (bytes32) { return 0; }
    function commitmentInfo(uint256) external pure returns (address, uint8, bool) { return (address(0), 0, false); }
    function isKnownRoot(address, uint8, uint256) external pure returns (bool) { return false; }
    function revocationRoot(address, uint8) external pure returns (uint256) { return 0; }
    function revocationRootUpdatedAt(address, uint8) external pure returns (uint64) { return 0; }
    function isNullifierUsed(uint8, uint256) external pure returns (bool) { return false; }
    function mintsThisEpoch(address) external pure returns (uint32) { return 0; }
}
