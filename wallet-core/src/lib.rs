//! Citrate Universal Wallet Core
//!
//! Shared library for desktop wallet, browser extension, and SDK.
//! Handles key management, transaction signing, credential handling, and DID resolution.
//!
//! This crate imports chain types (PublicKey, Hash, Transaction) from citrate-consensus
//! and citrate-execution as READ-ONLY dependencies. It does NOT modify chain crates.

// PANIC-S1 G2: production code in this crate may not panic (tests excepted).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::string_slice
    )
)]

pub mod address;
pub mod error;
pub mod format;
pub mod keys;
/// Post-quantum smart accounts (ML-DSA-65 keys, PQAccount config, factory
/// addresses, ERC-4337 v0.7 UserOp hashing): ADR_PQ_ACCOUNTS_2026-12-07.
pub mod pq_account;
// secp256k1 secret-key operations on libsecp256k1 (derivation, signing,
// ECDH). Available in BOTH the lean `crypto` and the full `native` build.
pub mod secp;
pub mod session;
pub mod types;

// Lean EIP-155 secp256k1 transaction signing (B1.4.0). `sha3` +
// libsecp256k1 (`secp`) + `rlp` — no RPC, no consensus, no U256. Available in BOTH the
// lean `crypto` build and the full `native` build. citrate-core's lean
// `crypto` consumer signs real 40204 transactions through this without
// pulling the native/zk/execution stack into the key path.
pub mod tx;

#[cfg(feature = "native")]
pub mod chain;

pub use error::WalletError;
// `KeyManager` is the on-disk keystore (Argon2 + AES-GCM). It is
// native-only: it depends on `citrate_security::Aead`, `argon2`, and
// `default_keystore_path` (via `WalletConfig`) which needs `dirs`. The
// lean `crypto` build exposes the stateless primitives below instead.
#[cfg(feature = "native")]
pub use keys::KeyManager;
// BIP44 secp256k1 HD derivation (B1.1.0). Stateless primitives — no
// KeyManager/keystore/disk — for consumers that hold the seed elsewhere
// (e.g. citrate-core's A2 vault, Option A). Available in BOTH the lean
// `crypto` build and the full `native` build.
pub use keys::{secp256k1_from_mnemonic, secp256k1_from_seed, UnifiedKey};
pub use secp::Secp256k1Key;
// Lean EIP-155 signing primitives (B1.4.0). Exported in BOTH `crypto`
// and `native` so citrate-core's lean build and desktop/CLI both consume
// the same signer.
pub use session::{PersistedFailure, SessionManager, SessionStatus};
pub use tx::{sign_eip155_legacy_tx, sign_recoverable, LegacyTxFields, SignedTx};
pub use types::WalletAccount;
// `WalletConfig::default()` calls `default_keystore_path()` (needs
// `dirs`), so the config type is native-only. `NetworkConfig` and the
// other pure types stay available in the lean build via `types::`.
#[cfg(feature = "native")]
pub use types::WalletConfig;

#[cfg(feature = "native")]
pub use chain::{RpcClient, SignedTransaction, TransactionBuilder};
