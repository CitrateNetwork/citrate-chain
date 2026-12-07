// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {PackedUserOperation} from "@kernel/interfaces/PackedUserOperation.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {MLDSA65} from "./MLDSA65.sol";

/// @title PQAccount - ERC-4337 v0.7 smart account guarded by ML-DSA-65 keys
/// @notice Design record: ADR_PQ_ACCOUNTS_2026-12-07, section 3.2.
///
///         - Validation: an M-of-N set of ML-DSA-65 keys signs the UserOp hash
///           (checked by precompile 0x0123). In HYBRID mode a secp256k1
///           co-signer must ALSO sign, so the account stays safe if either the
///           lattice or the curve assumption fails.
///         - Keys are stored as keccak256(publicKey); the 1952-byte public keys
///           travel in the signature.
///         - Rotation: `rotate` is callable only by the account itself, so only
///           through a UserOp the current keys signed.
///         - Recovery: guardians are ML-DSA-65 key hashes (never EOAs or
///           passkeys). A guardian threshold starts a timelocked recovery; the
///           current keys can cancel it; anyone finalizes after the delay.
///         - No upgrade, no delegatecall, no modules. Clones of one immutable
///           implementation, created by `PQAccountFactory`.
///
///         Signature encoding (UserOp and ERC-1271):
///           abi.encode(PQSig[] pq, bytes ecdsaSig)
///         with `pq` sorted by strictly increasing signer index. Every listed
///         PQ signature must verify (a bad one fails the whole check), at least
///         `threshold` must be present, and in HYBRID `ecdsaSig` must be the
///         co-signer's EIP-191 signature over the same digest.
contract PQAccount {
    using MessageHashUtils for bytes32;

    // ---------------------------------------------------------------- types

    enum Mode {
        PQ_ONLY,
        HYBRID
    }

    /// One account configuration. `signers` and `guardians` are keccak256 of
    /// ML-DSA-65 public keys, each list strictly increasing (sorted, unique).
    struct Config {
        bytes32[] signers;
        uint8 threshold;
        Mode mode;
        address ecdsaCosigner;
        bytes32[] guardians;
        uint8 guardianThreshold;
        uint32 recoveryDelay;
    }

    /// One ML-DSA-65 signature: the signer's index in the signer (or guardian)
    /// list, its public key and the 3309-byte signature.
    struct PQSig {
        uint8 index;
        bytes pk;
        bytes sig;
    }

    // ---------------------------------------------------------------- constants

    /// FIPS 204 context strings: a signature for one purpose is never valid for
    /// another, and never valid for the release dual-signature context.
    bytes internal constant CTX_USEROP = "citrate-pq-account/v1/userop";
    bytes internal constant CTX_1271 = "citrate-pq-account/v1/1271";
    bytes internal constant CTX_RECOVERY = "citrate-pq-account/v1/recovery";

    bytes32 public constant CONFIG_TAG = keccak256("citrate.pq-account.config.v1");
    bytes32 public constant ERC1271_TYPEHASH = keccak256("citrate.pq-account.erc1271.v1");
    bytes32 public constant RECOVERY_TYPEHASH = keccak256("citrate.pq-account.recovery.v1");

    uint256 public constant MAX_SIGNERS = 16;
    uint256 public constant MAX_GUARDIANS = 16;
    uint32 public constant MIN_RECOVERY_DELAY = 2 days;
    uint32 public constant MAX_RECOVERY_DELAY = 90 days;

    uint256 internal constant SIG_VALIDATION_SUCCESS = 0;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;
    bytes4 internal constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    // ---------------------------------------------------------------- immutable

    /// The ERC-4337 v0.7 EntryPoint (immutable in the implementation's code, so
    /// every clone reads the same value).
    address public immutable entryPoint;

    // ---------------------------------------------------------------- storage

    bytes32[] private _signers;
    uint8 public threshold;
    Mode public mode;
    address public ecdsaCosigner;
    bytes32[] private _guardians;
    uint8 public guardianThreshold;
    uint32 public recoveryDelay;
    /// Bumped on every config change; binds guardian signatures to one config.
    uint64 public configNonce;
    bool private _initialized;

    /// Pending recovery: hash of the proposed config and the earliest finalize time.
    bytes32 public pendingRecoveryHash;
    uint64 public recoveryExecuteAfter;

    // ---------------------------------------------------------------- events

    event ConfigSet(bytes32 indexed configHash, uint64 configNonce);
    event RecoveryInitiated(bytes32 indexed newConfigHash, uint64 executeAfter);
    event RecoveryCancelled(bytes32 indexed newConfigHash);
    event RecoveryFinalized(bytes32 indexed newConfigHash);

    // ---------------------------------------------------------------- errors

    error AlreadyInitialized();
    error NotEntryPoint();
    error NotSelf();
    error NotEntryPointOrSelf();
    error InvalidConfig(uint256 code);
    error NoGuardians();
    error RecoveryPending();
    error NoRecoveryPending();
    error RecoveryNotReady(uint64 executeAfter);
    error RecoveryMismatch();
    error GuardianCheckFailed();
    error LengthMismatch();
    error CallFailed(uint256 index, bytes reason);
    error ZeroAddress();

    // ---------------------------------------------------------------- setup

    constructor(address entryPoint_) {
        if (entryPoint_ == address(0)) revert ZeroAddress();
        entryPoint = entryPoint_;
        // Lock the implementation: only clones are ever initialized.
        _initialized = true;
    }

    /// @notice One-shot initializer; the factory calls it in the clone's
    ///         creation transaction.
    function initialize(Config calldata cfg) external {
        if (_initialized) revert AlreadyInitialized();
        _initialized = true;
        _setConfig(cfg);
    }

    receive() external payable {}

    // ---------------------------------------------------------------- views

    function signers() external view returns (bytes32[] memory) {
        return _signers;
    }

    function guardians() external view returns (bytes32[] memory) {
        return _guardians;
    }

    /// @notice keccak256 commitment to a configuration (the factory salts the
    ///         clone address with it; recovery proposals are identified by it).
    function configHash(Config calldata cfg) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                CONFIG_TAG,
                cfg.signers,
                cfg.threshold,
                uint8(cfg.mode),
                cfg.ecdsaCosigner,
                cfg.guardians,
                cfg.guardianThreshold,
                cfg.recoveryDelay
            )
        );
    }

    /// @notice Hash of the configuration currently in force.
    function currentConfigHash() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                CONFIG_TAG,
                _signers,
                threshold,
                uint8(mode),
                ecdsaCosigner,
                _guardians,
                guardianThreshold,
                recoveryDelay
            )
        );
    }

    /// @notice The digest guardians sign to propose `newConfigHash`.
    function recoveryDigest(bytes32 newConfigHash) public view returns (bytes32) {
        return keccak256(abi.encode(RECOVERY_TYPEHASH, address(this), block.chainid, configNonce, newConfigHash));
    }

    /// @notice The digest signers sign for an ERC-1271 check of `hash`.
    function erc1271Digest(bytes32 hash) public view returns (bytes32) {
        return keccak256(abi.encode(ERC1271_TYPEHASH, address(this), block.chainid, hash));
    }

    // ---------------------------------------------------------------- ERC-4337

    /// @notice ERC-4337 v0.7 `IAccount.validateUserOp`. Returns 0 when the
    ///         configured keys signed `userOpHash`, 1 otherwise (never reverts on
    ///         a wrong signature; a malformed encoding reverts in abi.decode).
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256 validationData)
    {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        validationData =
            _checkSignature(userOp.signature, userOpHash, CTX_USEROP) ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
        if (missingAccountFunds != 0) {
            // The EntryPoint verifies the deposit; a failed transfer shows up there.
            (bool sent,) = payable(msg.sender).call{value: missingAccountFunds}("");
            sent;
        }
    }

    /// @notice ERC-1271. The signers sign `erc1271Digest(hash)` with the 1271
    ///         context, so the signature is bound to this account and chain.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return _checkSignature(signature, erc1271Digest(hash), CTX_1271) ? ERC1271_MAGIC : ERC1271_INVALID;
    }

    // ---------------------------------------------------------------- execution

    function execute(address dest, uint256 value, bytes calldata data) external {
        _requireEntryPointOrSelf();
        _call(0, dest, value, data);
    }

    function executeBatch(address[] calldata dest, uint256[] calldata value, bytes[] calldata data) external {
        _requireEntryPointOrSelf();
        if (dest.length != value.length || dest.length != data.length) revert LengthMismatch();
        for (uint256 i = 0; i < dest.length; ++i) {
            _call(i, dest[i], value[i], data[i]);
        }
    }

    // ---------------------------------------------------------------- rotation

    /// @notice Replace the whole configuration. Only the account itself (a
    ///         UserOp signed by the current keys) can call it. Cancels any
    ///         pending recovery.
    function rotate(Config calldata cfg) external {
        if (msg.sender != address(this)) revert NotSelf();
        _clearRecovery();
        _setConfig(cfg);
    }

    // ---------------------------------------------------------------- recovery

    /// @notice Start a recovery to `newCfg` with `guardianThreshold` ML-DSA-65
    ///         guardian signatures over `recoveryDigest(configHash(newCfg))`.
    ///         Anyone may submit; the signatures are the authority.
    function initiateRecovery(Config calldata newCfg, PQSig[] calldata guardianSigs) external {
        if (_guardians.length == 0) revert NoGuardians();
        if (pendingRecoveryHash != bytes32(0)) revert RecoveryPending();
        _validateConfig(newCfg);
        bytes32 h = configHash(newCfg);
        PQSig[] memory g = guardianSigs;
        if (!_checkPQ(g, _guardians, guardianThreshold, recoveryDigest(h), CTX_RECOVERY)) {
            revert GuardianCheckFailed();
        }
        uint64 executeAfter = uint64(block.timestamp) + recoveryDelay;
        pendingRecoveryHash = h;
        recoveryExecuteAfter = executeAfter;
        emit RecoveryInitiated(h, executeAfter);
    }

    /// @notice Cancel a pending recovery. Only the account itself. Bumps
    ///         `configNonce`, so the cancelled guardian signatures cannot be
    ///         replayed to start the same recovery again.
    function cancelRecovery() external {
        if (msg.sender != address(this)) revert NotSelf();
        if (pendingRecoveryHash == bytes32(0)) revert NoRecoveryPending();
        _clearRecovery();
        configNonce += 1;
    }

    /// @notice Apply a pending recovery after its delay. Anyone may call.
    function finalizeRecovery(Config calldata newCfg) external {
        bytes32 h = pendingRecoveryHash;
        if (h == bytes32(0)) revert NoRecoveryPending();
        if (configHash(newCfg) != h) revert RecoveryMismatch();
        if (block.timestamp < recoveryExecuteAfter) revert RecoveryNotReady(recoveryExecuteAfter);
        pendingRecoveryHash = bytes32(0);
        recoveryExecuteAfter = 0;
        _setConfig(newCfg);
        emit RecoveryFinalized(h);
    }

    // ---------------------------------------------------------------- internals

    function _requireEntryPointOrSelf() internal view {
        if (msg.sender != entryPoint && msg.sender != address(this)) revert NotEntryPointOrSelf();
    }

    /// The only value-moving call. Re-checks the caller itself (EntryPoint or
    /// the account) so the guard sits next to the transfer, not only in the
    /// external entry points.
    function _call(uint256 index, address dest, uint256 value, bytes calldata data) internal {
        if (msg.sender != entryPoint && msg.sender != address(this)) revert NotEntryPointOrSelf();
        (bool ok, bytes memory ret) = dest.call{value: value}(data);
        if (!ok) revert CallFailed(index, ret);
    }

    function _clearRecovery() internal {
        bytes32 h = pendingRecoveryHash;
        if (h != bytes32(0)) {
            pendingRecoveryHash = bytes32(0);
            recoveryExecuteAfter = 0;
            emit RecoveryCancelled(h);
        }
    }

    /// Full signature check against the current signer set and mode.
    function _checkSignature(bytes calldata signature, bytes32 digest, bytes memory ctx) internal view returns (bool) {
        (PQSig[] memory pq, bytes memory ecdsaSig) = abi.decode(signature, (PQSig[], bytes));
        if (!_checkPQ(pq, _signers, threshold, digest, ctx)) return false;
        if (mode == Mode.HYBRID) {
            (address rec, ECDSA.RecoverError err, bytes32 errArg) =
                ECDSA.tryRecover(digest.toEthSignedMessageHash(), ecdsaSig);
            if (err != ECDSA.RecoverError.NoError || errArg != bytes32(0) || rec == address(0) || rec != ecdsaCosigner)
            {
                return false;
            }
        }
        return true;
    }

    /// Threshold check: at least `need` signatures, strictly increasing indices
    /// into `set`, each key hashing to its slot, each signature verifying.
    function _checkPQ(PQSig[] memory sigs, bytes32[] storage set, uint8 need, bytes32 digest, bytes memory ctx)
        internal
        view
        returns (bool)
    {
        uint256 n = set.length;
        if (need == 0 || sigs.length < need || sigs.length > n) return false;
        uint256 last = 0;
        for (uint256 i = 0; i < sigs.length; ++i) {
            uint256 idx = sigs[i].index;
            if (idx >= n || (i > 0 && idx <= last)) return false;
            last = idx;
            if (keccak256(sigs[i].pk) != set[idx]) return false;
            if (!MLDSA65.verify(sigs[i].pk, sigs[i].sig, ctx, digest)) return false;
        }
        return true;
    }

    function _setConfig(Config calldata cfg) internal {
        _validateConfig(cfg);
        _signers = cfg.signers;
        threshold = cfg.threshold;
        mode = cfg.mode;
        ecdsaCosigner = cfg.ecdsaCosigner;
        _guardians = cfg.guardians;
        guardianThreshold = cfg.guardianThreshold;
        recoveryDelay = cfg.recoveryDelay;
        uint64 nonce = configNonce + 1;
        configNonce = nonce;
        emit ConfigSet(configHash(cfg), nonce);
    }

    /// Config rules (codes in `InvalidConfig`):
    ///  1 signer count, 2 signer order/zero, 3 threshold,
    ///  4 HYBRID needs a co-signer, 5 PQ_ONLY must not name one,
    ///  6 guardian count, 7 guardian order/zero, 8 guardian threshold,
    ///  9 recovery delay, 10 a key is both signer and guardian.
    function _validateConfig(Config calldata cfg) internal pure {
        uint256 ns = cfg.signers.length;
        if (ns == 0 || ns > MAX_SIGNERS) revert InvalidConfig(1);
        for (uint256 i = 0; i < ns; ++i) {
            if (cfg.signers[i] == bytes32(0) || (i > 0 && cfg.signers[i] <= cfg.signers[i - 1])) {
                revert InvalidConfig(2);
            }
        }
        if (cfg.threshold == 0 || cfg.threshold > ns) revert InvalidConfig(3);
        if (cfg.mode == Mode.HYBRID) {
            if (cfg.ecdsaCosigner == address(0)) revert InvalidConfig(4);
        } else if (cfg.ecdsaCosigner != address(0)) {
            revert InvalidConfig(5);
        }
        uint256 ng = cfg.guardians.length;
        if (ng > MAX_GUARDIANS) revert InvalidConfig(6);
        for (uint256 i = 0; i < ng; ++i) {
            if (cfg.guardians[i] == bytes32(0) || (i > 0 && cfg.guardians[i] <= cfg.guardians[i - 1])) {
                revert InvalidConfig(7);
            }
            for (uint256 j = 0; j < ns; ++j) {
                if (cfg.guardians[i] == cfg.signers[j]) revert InvalidConfig(10);
            }
        }
        if (ng == 0) {
            if (cfg.guardianThreshold != 0) revert InvalidConfig(8);
            if (cfg.recoveryDelay != 0) revert InvalidConfig(9);
        } else {
            if (cfg.guardianThreshold == 0 || cfg.guardianThreshold > ng) revert InvalidConfig(8);
            if (cfg.recoveryDelay < MIN_RECOVERY_DELAY || cfg.recoveryDelay > MAX_RECOVERY_DELAY) {
                revert InvalidConfig(9);
            }
        }
    }
}
