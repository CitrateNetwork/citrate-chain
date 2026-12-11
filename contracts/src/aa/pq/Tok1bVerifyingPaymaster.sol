// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {IPaymaster} from "@account-abstraction/interfaces/IPaymaster.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {_packValidationData} from "@account-abstraction/core/Helpers.sol";
import {InitialAdmin} from "../../lib/InitialAdmin.sol";
import {MLDSA65} from "./MLDSA65.sol";

/// @title Tok1bVerifyingPaymaster: the TOK1B block-0 verifying paymaster (owner round 7 item 8b)
/// @notice Sponsors ERC-4337 v0.7 UserOps (the bundler's handleOps, whose outer EOA tx is the
///         fee-exempt bootstrap class of chain#633) from its EntryPoint deposit, funded at genesis.
///         A sponsorship is authorized by an ML-DSA-65 signature (precompile 0x0123, FIPS 204
///         context SPONSOR_CONTEXT, PQ-only, which the owner policy allows) from the sponsor key
///         whose keccak256 is `sponsorPkHash`. No classical signature anywhere (the older
///         CitratePaymaster's ECDSA sponsor signer is not acceptable under the PQ policy).
///
///         paymasterAndData (v0.7): [0:20] paymaster, [20:36] verification gas, [36:52] postOp
///         gas, [52:58] validUntil, [58:64] validAfter, [64:2016] the sponsor's 1952-byte ML-DSA
///         public key, [2016:5325] its 3309-byte signature over `sponsorDigest`.
///
///         Validation reads only this contract's own storage and calls a precompile (ERC-7562;
///         public bundlers additionally need it staked). Fail-closed: a paused paymaster, a wrong
///         length, a cost over `maxCostPerOp` revert; a key that is not the sponsor's or a bad
///         signature returns SIG_VALIDATION_FAILED.
///
///         Powers (REVIEWER-GEN, 2026-12-09): the OWNER (role:PaymasterOwner, a protocol PQAccount)
///         runs it: rotates the sponsor key, changes the per-op cap, pauses, adds stake. Only
///         GOVERNANCE (the SbtGovernor, every call of which waits out the governance timelock)
///         moves value out (withdraw the deposit, unlock and withdraw the stake) or replaces the
///         owner. Neither role can be the other. No Ownable: BasePaymaster's withdraw is
///         owner-only and cannot be gated, so this implements IPaymaster directly.
contract Tok1bVerifyingPaymaster is IPaymaster {
    bytes public constant SPONSOR_CONTEXT = "citrate-paymaster/v1";
    uint256 internal constant VALID_UNTIL_OFFSET = 52;
    uint256 internal constant VALID_AFTER_OFFSET = 58;
    uint256 internal constant PK_OFFSET = 64;
    uint256 internal constant PK_LEN = 1952;
    uint256 internal constant SIG_OFFSET = PK_OFFSET + PK_LEN; // 2016
    uint256 internal constant SIG_LEN = 3309;
    uint256 public constant PAYMASTER_DATA_LENGTH = SIG_OFFSET + SIG_LEN; // 5325

    IEntryPoint public immutable entryPoint;
    /// @notice The SbtGovernor: the only path for value out of the paymaster.
    address public immutable governance;
    /// @notice role:PaymasterOwner, the protocol PQAccount that runs the paymaster.
    address public owner;

    /// @notice keccak256 of the sponsor's ML-DSA-65 public key (the sponsorship service's key).
    bytes32 public sponsorPkHash;
    /// @notice Most a single sponsored op may cost (maxCost from the EntryPoint, in grains).
    uint256 public maxCostPerOp;
    bool public paused;

    event SponsorKeySet(bytes32 indexed pkHash);
    event MaxCostPerOpSet(uint256 maxCost);
    event PausedSet(bool paused);
    event OwnerSet(address indexed owner);

    error ZeroValue();
    error NotOwner(address caller);
    error NotGovernance(address caller);
    error NotEntryPoint();
    error RoleOverlap(address account);
    error Paused();
    error BadPaymasterDataLength(uint256 length);
    error CostAboveCap(uint256 maxCost, uint256 cap);

    /// @param owner_ the protocol PQAccount that runs the paymaster (role:PaymasterOwner)
    /// @param governance_ the SbtGovernor (value out and owner changes, under its timelock)
    constructor(
        IEntryPoint entryPoint_,
        address owner_,
        address governance_,
        bytes32 sponsorPkHash_,
        uint256 maxCostPerOp_
    ) {
        if (address(entryPoint_) == address(0)) revert ZeroValue();
        entryPoint = entryPoint_;
        owner = InitialAdmin.check(owner_);
        governance = InitialAdmin.check(governance_);
        if (owner_ == governance_) revert RoleOverlap(owner_);
        if (sponsorPkHash_ == bytes32(0) || maxCostPerOp_ == 0) revert ZeroValue();
        emit OwnerSet(owner_);
        sponsorPkHash = sponsorPkHash_;
        maxCostPerOp = maxCostPerOp_;
        emit SponsorKeySet(sponsorPkHash_);
        emit MaxCostPerOpSet(maxCostPerOp_);
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner(msg.sender);
        _;
    }

    modifier onlyGovernance() {
        if (msg.sender != governance) revert NotGovernance(msg.sender);
        _;
    }

    // ── governance: value out, owner changes (under the governance timelock) ──

    function setOwner(address owner_) external onlyGovernance {
        if (owner_ == governance) revert RoleOverlap(owner_);
        owner = InitialAdmin.check(owner_);
        emit OwnerSet(owner_);
    }

    function withdrawTo(address payable to, uint256 amount) external onlyGovernance {
        entryPoint.withdrawTo(to, amount);
    }

    function unlockStake() external onlyGovernance {
        entryPoint.unlockStake();
    }

    function withdrawStake(address payable to) external onlyGovernance {
        entryPoint.withdrawStake(to);
    }

    // ── anyone: fund it ──

    function deposit() external payable {
        entryPoint.depositTo{value: msg.value}(address(this));
    }

    function getDeposit() external view returns (uint256) {
        return entryPoint.balanceOf(address(this));
    }

    // ── owner: run it ──

    function addStake(uint32 unstakeDelaySec) external payable onlyOwner {
        entryPoint.addStake{value: msg.value}(unstakeDelaySec);
    }

    function setSponsorKey(bytes32 pkHash) external onlyOwner {
        if (pkHash == bytes32(0)) revert ZeroValue();
        sponsorPkHash = pkHash;
        emit SponsorKeySet(pkHash);
    }

    function setMaxCostPerOp(uint256 cap) external onlyOwner {
        if (cap == 0) revert ZeroValue();
        maxCostPerOp = cap;
        emit MaxCostPerOpSet(cap);
    }

    function setPaused(bool p) external onlyOwner {
        paused = p;
        emit PausedSet(p);
    }

    /// @notice The digest the sponsor signs: every UserOp field the EntryPoint commits to (the
    ///         paymasterAndData up to the key, i.e. the gas limits and the validity window), the
    ///         chain and this paymaster.
    function sponsorDigest(PackedUserOperation calldata op) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                op.sender,
                op.nonce,
                keccak256(op.initCode),
                keccak256(op.callData),
                op.accountGasLimits,
                op.preVerificationGas,
                op.gasFees,
                keccak256(op.paymasterAndData[0:PK_OFFSET]),
                block.chainid,
                address(this)
            )
        );
    }

    function validatePaymasterUserOp(PackedUserOperation calldata op, bytes32, uint256 maxCost)
        external
        view
        returns (bytes memory context, uint256 validationData)
    {
        if (msg.sender != address(entryPoint)) revert NotEntryPoint();
        if (paused) revert Paused();
        bytes calldata pmd = op.paymasterAndData;
        if (pmd.length != PAYMASTER_DATA_LENGTH) revert BadPaymasterDataLength(pmd.length);
        if (maxCost > maxCostPerOp) revert CostAboveCap(maxCost, maxCostPerOp);
        uint48 validUntil = uint48(bytes6(pmd[VALID_UNTIL_OFFSET:VALID_AFTER_OFFSET]));
        uint48 validAfter = uint48(bytes6(pmd[VALID_AFTER_OFFSET:PK_OFFSET]));
        bytes calldata pk = pmd[PK_OFFSET:SIG_OFFSET];
        bool ok = keccak256(pk) == sponsorPkHash
            && MLDSA65.verify(pk, pmd[SIG_OFFSET:PAYMASTER_DATA_LENGTH], SPONSOR_CONTEXT, sponsorDigest(op));
        return ("", _packValidationData(!ok, validUntil, validAfter));
    }

    /// @dev Never called: validation returns an empty context.
    function postOp(PostOpMode, bytes calldata, uint256, uint256) external view {
        if (msg.sender != address(entryPoint)) revert NotEntryPoint();
    }
}
