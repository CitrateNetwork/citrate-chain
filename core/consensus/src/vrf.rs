// citrate/core/consensus/src/vrf.rs

use crate::types::{Hash, PublicKey, VrfProof};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::RwLock;
use tracing::info;

#[derive(Error, Debug)]
pub enum VrfError {
    #[error("Invalid VRF proof")]
    InvalidProof,

    #[error("Validator not found")]
    ValidatorNotFound,

    #[error("Threshold not met")]
    ThresholdNotMet,

    #[error("Cryptographic error: {0}")]
    CryptoError(String),

    /// PSET-EPOCH: the block's epoch is governed by snapshot S(E) at
    /// `snapshot_height`, which this node has not materialised yet (it is
    /// behind). Not a verdict on the block: the node cannot judge it yet.
    #[error(
        "proposer set for height {height} (snapshot S(E) = {snapshot_height}) not materialised \
         yet; this node has applied snapshots only up to {latest_materialised}"
    )]
    SnapshotNotMaterialized {
        height: u64,
        snapshot_height: u64,
        latest_materialised: u64,
    },
}

/// Validator information for VRF
#[derive(Debug, Clone)]
pub struct Validator {
    pub pubkey: PublicKey,
    pub stake: u128,
    pub is_active: bool,
}

/// Above this block height, the legacy 32-byte SHA3 VRF proof
/// format is rejected outright. Below it, both ECVRF (114 bytes)
/// and legacy SHA3 (32 bytes) are accepted — necessary for
/// replaying the genesis-era chain history that pre-dates ECVRF.
///
/// Audit finding **H-06** (HIGH, downgrade): the legacy SHA3 path
/// is unauthenticated — anyone can compute `proof.proof = anything`
/// and `output = SHA3(proof || alpha)` and the verifier accepts it.
/// Accepting it on new blocks lets attackers forge VRF proofs for
/// any validator. The cutoff bounds the damage to historical
/// blocks the chain has already finalized.
///
/// Cutoff = 100_000 — comfortably past testnet-beta's current
/// height (April 2026: ~12k) and well before mainnet launch
/// (target height < 100k at activation). Configurable via
/// [`VrfProposerSelector::with_legacy_cutoff_height`] for tests
/// and devnets.
pub const DEFAULT_LEGACY_VRF_CUTOFF_HEIGHT: u64 = 100_000;

/// VRF-based proposer selection
pub struct VrfProposerSelector {
    validators: Arc<RwLock<HashMap<PublicKey, Validator>>>,
    total_stake: Arc<RwLock<u128>>,
    /// VALIDATOR-S1 (v5): minimum bonded stake for proposer-set MEMBERSHIP.
    /// Populated from `ValidatorRegistry.minStake` at the epoch snapshot S(E).
    /// A validator is eligible iff it is active AND `stake >= min_stake` — an
    /// INTEGER, platform-deterministic gate (no f64), see `is_eligible_proposer`.
    /// Behind a lock so the epoch snapshot-sync can update it live through the
    /// shared `Arc<VrfProposerSelector>` the DagStore holds.
    min_stake: Arc<RwLock<u128>>,
    /// Audit H-06: legacy 32-byte SHA3 proofs rejected at or above
    /// this height. See [`DEFAULT_LEGACY_VRF_CUTOFF_HEIGHT`].
    legacy_vrf_cutoff_height: u64,
    /// PSET-EPOCH: `(EPOCH, SNAPSHOT_LAG)` of the registry snapshot schedule,
    /// S(E) = E*EPOCH - SNAPSHOT_LAG. When set, eligibility is judged against
    /// the set materialised at the snapshot that governs the BLOCK's height
    /// (see [`Self::governing_snapshot`]), not the node's latest set.
    snapshot_schedule: Option<(u64, u64)>,
    /// PSET-EPOCH: recent per-snapshot sets, keyed by snapshot height S(E).
    /// Bounded to [`PROPOSER_SET_HISTORY_SNAPSHOTS`] entries.
    history: Arc<RwLock<BTreeMap<u64, EpochSet>>>,
    /// Height from which an ECVRF proof's curve points must be in canonical
    /// compressed form ([`crate::vrf_encoding`]). Captured from the process
    /// store at construction; `None` = not activated.
    canonical_encoding_height: Option<u64>,
    /// TOK1B consensus hardening ([`crate::tok1b_hardening`]): the block VRF is RFC 9381
    /// checked against the proposer's registry-bound VRF key, and the block signature uses
    /// the strict ed25519 rule. Captured from the process store at construction.
    tok1b_hardening: bool,
    /// TOK1B: per-snapshot map from proposer (ed25519) key to the SEC1 compressed P-256
    /// VRF key bound to its tokenId in ValidatorRegistryV2, keyed by snapshot height S(E).
    /// Data source: registry_sync's V2 view (`keySetOf(tokenId)` at state S(E)), through
    /// [`Self::record_bound_vrf_keys`]. Bounded like the proposer-set history.
    bound_vrf_keys: Arc<std::sync::RwLock<BoundVrfKeyHistory>>,
}

/// TOK1B: snapshot height S(E) -> (proposer ed25519 key -> SEC1 compressed P-256 VRF key).
type BoundVrfKeyHistory = BTreeMap<u64, HashMap<PublicKey, [u8; 33]>>;

/// PSET-EPOCH: one epoch's materialised proposer set.
#[derive(Debug, Clone, Default)]
struct EpochSet {
    stakes: HashMap<PublicKey, u128>,
    min_stake: u128,
}

impl EpochSet {
    /// Members at or above this snapshot's `min_stake`, sorted by pubkey bytes.
    fn eligible_members(&self) -> Vec<(PublicKey, u128)> {
        let mut members: Vec<(PublicKey, u128)> = self
            .stakes
            .iter()
            .filter(|(_, stake)| **stake >= self.min_stake)
            .map(|(pk, stake)| (*pk, *stake))
            .collect();
        members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        members
    }
}

/// PSET-EPOCH: how many per-snapshot sets the selector keeps. Matches the
/// node's per-epoch snapshot retention (`REWARD_SNAPSHOT_RETENTION_EPOCHS`).
/// A block whose epoch is older than this is far below any tip that could
/// still reorg onto it; it falls back to the current-set rule.
pub const PROPOSER_SET_HISTORY_SNAPSHOTS: usize = 8;

impl VrfProposerSelector {
    pub fn new() -> Self {
        Self {
            validators: Arc::new(RwLock::new(HashMap::new())),
            total_stake: Arc::new(RwLock::new(0)),
            min_stake: Arc::new(RwLock::new(0)),
            legacy_vrf_cutoff_height: DEFAULT_LEGACY_VRF_CUTOFF_HEIGHT,
            snapshot_schedule: None,
            history: Arc::new(RwLock::new(BTreeMap::new())),
            canonical_encoding_height: crate::vrf_encoding::vrf_canonical_encoding_height(),
            tok1b_hardening: crate::tok1b_hardening::active(),
            bound_vrf_keys: Arc::new(std::sync::RwLock::new(BTreeMap::new())),
        }
    }

    /// TOK1B: set the hardening rule explicitly (tests; the node uses the process store).
    pub fn with_tok1b_hardening(mut self, on: bool) -> Self {
        self.tok1b_hardening = on;
        self
    }

    /// Whether the TOK1B hardening rules apply to this selector.
    pub fn tok1b_hardening(&self) -> bool {
        self.tok1b_hardening
    }

    /// TOK1B: record the registry-bound VRF keys of the snapshot at `snapshot_height`
    /// (proposer ed25519 key -> 33-byte SEC1 compressed P-256 key). Replaces any earlier
    /// map for that snapshot. Keeps the newest [`PROPOSER_SET_HISTORY_SNAPSHOTS`] maps.
    pub fn record_bound_vrf_keys(&self, snapshot_height: u64, keys: HashMap<PublicKey, [u8; 33]>) {
        let mut maps = self
            .bound_vrf_keys
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        maps.insert(snapshot_height, keys);
        while maps.len() > PROPOSER_SET_HISTORY_SNAPSHOTS {
            maps.pop_first();
        }
    }

    /// TOK1B: the snapshot whose bound VRF keys are in force for a block at `height`.
    ///
    /// One epoch of lag: a block governed by snapshot S(E) is judged under the keys of the
    /// snapshot before it, S(E-1) (the snapshot governing block S(E)), and epochs 0 and 1
    /// under the genesis keys (snapshot 0, recorded from block 0's registry state). A key
    /// bound at or before S(E-1) is therefore in force only from S(E) + 1, at least one
    /// epoch later, so a binding cannot be chosen after the alpha it will be used for is
    /// known. Without a snapshot schedule, the genesis keys (snapshot 0) apply.
    pub fn bound_key_snapshot(&self, height: u64) -> u64 {
        self.governing_snapshot(height)
            .and_then(|s| self.governing_snapshot(s))
            .unwrap_or(0)
    }

    /// TOK1B: the VRF key bound to `pubkey` for a block at `height`, from exactly the
    /// snapshot [`Self::bound_key_snapshot`] names (never another one, so every node judges
    /// a block under the same keys).
    ///
    /// `Ok(None)`: that snapshot's keys are held and the proposer has none, or the snapshot
    /// is older than the keys this node holds: the block has no valid VRF.
    /// `Err(SnapshotNotMaterialized)`: the snapshot is newer than anything this node has
    /// recorded (it is behind): not a verdict on the block.
    pub fn bound_vrf_key(
        &self,
        pubkey: &PublicKey,
        height: u64,
    ) -> Result<Option<[u8; 33]>, VrfError> {
        let snapshot = self.bound_key_snapshot(height);
        let maps = self
            .bound_vrf_keys
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(map) = maps.get(&snapshot) {
            return Ok(map.get(pubkey).copied());
        }
        let latest = maps.last_key_value().map(|(h, _)| *h);
        if latest.is_none_or(|l| snapshot > l) {
            return Err(VrfError::SnapshotNotMaterialized {
                height,
                snapshot_height: snapshot,
                latest_materialised: latest.unwrap_or(0),
            });
        }
        Ok(None)
    }

    /// PSET-EPOCH: attach the registry snapshot schedule (S(E) = E*`epoch` -
    /// `lag`) so admission judges each block against its own epoch's set.
    /// Without it the selector keeps the legacy current-set rule.
    pub fn with_snapshot_schedule(mut self, epoch: u64, lag: u64) -> Self {
        if epoch > 0 && lag < epoch {
            self.snapshot_schedule = Some((epoch, lag));
        }
        self
    }

    /// PSET-EPOCH: the snapshot height S(E) whose set governs a block at
    /// `height`: the greatest S(E) (E >= 1) strictly below `height`, because
    /// the node installs epoch E's set right after applying block S(E) and the
    /// executor settles blocks S(E)+1.. against it. `None` below S(1)+1, or
    /// with no schedule attached.
    pub fn governing_snapshot(&self, height: u64) -> Option<u64> {
        let (epoch, lag) = self.snapshot_schedule?;
        let h = height.checked_sub(1)?;
        let e = h.checked_add(lag)?.checked_div(epoch)?;
        if e == 0 {
            return None;
        }
        e.checked_mul(epoch)?.checked_sub(lag)
    }

    /// PSET-EPOCH: [`Self::sync_active_set`] for the snapshot at
    /// `snapshot_height`, also recorded in the per-epoch history so blocks of
    /// that epoch are judged against it even after the node moves on.
    pub async fn sync_active_set_at(
        &self,
        snapshot_height: u64,
        entries: Vec<(PublicKey, u128)>,
        min_stake: u128,
    ) {
        self.record_snapshot(snapshot_height, &entries, min_stake)
            .await;
        self.sync_active_set(entries, min_stake).await;
    }

    /// PSET-EPOCH: record a snapshot's set in the history only (the current
    /// set is left alone). Used at boot to seed older epochs from the durable
    /// per-epoch store.
    pub async fn record_snapshot(
        &self,
        snapshot_height: u64,
        entries: &[(PublicKey, u128)],
        min_stake: u128,
    ) {
        let mut history = self.history.write().await;
        history.insert(
            snapshot_height,
            EpochSet {
                stakes: entries.iter().copied().collect(),
                min_stake,
            },
        );
        while history.len() > PROPOSER_SET_HISTORY_SNAPSHOTS {
            history.pop_first();
        }
    }

    /// WP-S.3 §4.1 / §11.6: the validator set that GOVERNS `height` — the
    /// snapshot materialised at [`Self::governing_snapshot`]`(height)` — as
    /// `(snapshot_height, [(pubkey, stake)])`, restricted to members at or above
    /// that snapshot's `min_stake` (the same rule as `is_eligible_proposer`) and
    /// sorted by pubkey bytes. This is the checkpoint committee's input set.
    ///
    /// Deliberately NEVER falls back to the live (latest) set: two nodes that
    /// have crossed an epoch boundary at different moments must still derive the
    /// identical committee for `height`. `None` when no schedule is attached, no
    /// snapshot governs `height`, or that snapshot is not (or no longer) in the
    /// history. Data source: the per-epoch history filled by `registry_sync`
    /// from `ValidatorRegistry.activeSet()` + `minStake()` read at state S(E).
    pub async fn epoch_committee_set(&self, height: u64) -> Option<(u64, Vec<(PublicKey, u128)>)> {
        let snapshot_height = self.governing_snapshot(height)?;
        let history = self.history.read().await;
        let set = history.get(&snapshot_height)?;
        Some((snapshot_height, set.eligible_members()))
    }

    /// WP-S.3 §11.5: the MOST RECENT snapshot set this node holds, as
    /// `(snapshot_height, [(pubkey, stake)])` with the same filtering and order
    /// as [`Self::epoch_committee_set`]. NOT a committee input: it is only a
    /// provisional admission hint for early votes whose governing snapshot has
    /// not materialized on this node yet (a node behind an epoch boundary still
    /// knows who the validators were one epoch ago). `None` when the history is
    /// empty. Data source: the same per-epoch history.
    pub async fn latest_epoch_committee_set(&self) -> Option<(u64, Vec<(PublicKey, u128)>)> {
        let history = self.history.read().await;
        let (&snapshot_height, set) = history.last_key_value()?;
        Some((snapshot_height, set.eligible_members()))
    }

    /// VALIDATOR-S1: set the initial membership stake floor. Builder form used at
    /// construction; the live value is updated each epoch via [`Self::sync_active_set`].
    pub fn with_min_stake(mut self, min_stake: u128) -> Self {
        self.min_stake = Arc::new(RwLock::new(min_stake));
        self
    }

    /// The current membership stake floor (as-of the last snapshot sync).
    pub async fn min_stake(&self) -> u128 {
        *self.min_stake.read().await
    }

    /// VALIDATOR-S1: atomically replace the active validator set + minStake from a
    /// registry snapshot read at S(E). `entries` are (proposer pubkey, effective stake)
    /// as returned by `ValidatorRegistry.activeSet()` — every entry is active. This is
    /// how the node rebuilds membership each epoch through the shared selector Arc.
    pub async fn sync_active_set(&self, entries: Vec<(PublicKey, u128)>, min_stake: u128) {
        let mut validators = self.validators.write().await;
        let mut total = self.total_stake.write().await;
        let mut ms = self.min_stake.write().await;
        validators.clear();
        let mut sum: u128 = 0;
        for (pubkey, stake) in entries {
            validators.insert(
                pubkey,
                Validator {
                    pubkey,
                    stake,
                    is_active: true,
                },
            );
            sum = sum.saturating_add(stake);
        }
        *total = sum;
        *ms = min_stake;
    }

    /// Override the legacy-VRF cutoff height. Used by devnet and
    /// integration tests that exercise the legacy path explicitly.
    /// Production node startup keeps the default.
    pub fn with_legacy_cutoff_height(mut self, cutoff: u64) -> Self {
        self.legacy_vrf_cutoff_height = cutoff;
        self
    }

    /// Override the canonical-encoding activation height captured from the
    /// process store ([`crate::vrf_encoding`]). `None` = not activated.
    pub fn with_canonical_encoding_height(mut self, height: Option<u64>) -> Self {
        self.canonical_encoding_height = height;
        self
    }

    /// The canonical-encoding activation height this selector applies.
    pub fn canonical_encoding_height(&self) -> Option<u64> {
        self.canonical_encoding_height
    }

    /// FWA-C1-01: a selector with the legacy (forgeable SHA3) VRF path
    /// **fully disabled** (`legacy_vrf_cutoff_height = 0`), so EVERY block
    /// — at any height — must carry a real ECVRF proof. `verify_legacy_proof`
    /// reconstructs `output == SHA3(proof || alpha)` with NO secret key, so
    /// it is attacker-forgeable and grindable; mainnet must never accept it.
    /// Production node startup should construct the proposer selector via
    /// this builder (or call `with_legacy_cutoff_height(0)`).
    pub fn production() -> Self {
        Self::new().with_legacy_cutoff_height(0)
    }

    /// Register a validator
    pub async fn register_validator(&self, validator: Validator) {
        let mut validators = self.validators.write().await;
        let mut total_stake = self.total_stake.write().await;

        if validator.is_active {
            // u128 sum of stakes is bounded by total supply (~1e30 wei) << u128::MAX.
            *total_stake = total_stake.saturating_add(validator.stake);
        }

        validators.insert(validator.pubkey, validator.clone());
        info!("Registered validator with stake {}", validator.stake);
    }

    /// Remove a validator
    pub async fn remove_validator(&self, pubkey: &PublicKey) -> Result<(), VrfError> {
        let mut validators = self.validators.write().await;
        let mut total_stake = self.total_stake.write().await;

        if let Some(validator) = validators.remove(pubkey) {
            if validator.is_active {
                *total_stake = total_stake.saturating_sub(validator.stake);
            }
            Ok(())
        } else {
            Err(VrfError::ValidatorNotFound)
        }
    }

    /// Generate VRF proof for proposer eligibility.
    ///
    /// WP-S.2: Uses ECVRF-P256-SHA256 (RFC 9381) for real verifiable randomness.
    /// The alpha string binds (proposer pubkey || previous VRF || slot) to prevent
    /// key substitution and replay attacks (WP-H.6).
    pub fn generate_vrf_proof(
        &self,
        secret_key: &[u8; 32],
        proposer_pubkey: &PublicKey,
        previous_vrf: &Hash,
        slot: u64,
    ) -> Result<VrfProof, VrfError> {
        // Build alpha string binding (proposer, previous_vrf, slot)
        let alpha = Self::build_alpha(proposer_pubkey, previous_vrf, slot);

        // TOK1B: RFC 9381 proof (81 bytes, no key inside), checked against the bound key.
        if self.tok1b_hardening {
            let (proof, beta) = crate::ecvrf::prove_rfc9381_from_seed(secret_key, &alpha)
                .map_err(|e| VrfError::CryptoError(format!("ECVRF prove: {}", e)))?;
            // VRF-PROOF-SOURCE: ecvrf::prove_rfc9381_from_seed output (RFC 9381).
            return Ok(VrfProof {
                proof: proof.to_bytes(),
                output: Hash::from_bytes(&beta),
            });
        }

        // WP-S.2: Use ECVRF-P256-SHA256
        let (ecvrf_proof, beta) = crate::ecvrf::prove(secret_key, &alpha)
            .map_err(|e| VrfError::CryptoError(format!("ECVRF prove: {}", e)))?;

        // VRF-PROOF-SOURCE: ecvrf::prove output (RFC 9381).
        Ok(VrfProof {
            proof: ecvrf_proof.to_bytes(), // 81 bytes
            output: Hash::from_bytes(&beta),
        })
    }

    /// Verify VRF proof is bound to the claimed proposer.
    ///
    /// WP-S.2: Supports both ECVRF (114 bytes) and legacy SHA3
    /// (32 bytes) proofs. The `slot` parameter doubles as block
    /// height for the legacy-cutoff check.
    ///
    /// RM-B1 / WP-B2.3 (audit H-06): legacy 32-byte SHA3 proofs
    /// are accepted ONLY below `legacy_vrf_cutoff_height` (default
    /// `DEFAULT_LEGACY_VRF_CUTOFF_HEIGHT = 100_000`). Above the
    /// cutoff, only the cryptographic ECVRF path is accepted —
    /// closing the downgrade vector where an attacker forges
    /// `proof.proof = anything; output = SHA3(proof || alpha)` and
    /// the verifier blindly accepts.
    ///
    /// **Math-only verifier — do not call from production admission paths.**
    ///
    /// The ECVRF math here attests "the holder of `proof.pk_p256`'s
    /// secret key produced a VRF over alpha" — it does NOT attest
    /// "the holder of the claimed proposer's ed25519 secret key
    /// produced it" (audit finding REM-N-01). The structural
    /// identity binding lives in [`Self::verify_vrf_with_block_signature`],
    /// which combines this math with an ed25519 signature check
    /// under the proposer's pubkey.
    ///
    /// Call sites that legitimately need just the math:
    /// - This module (called by `verify_vrf_with_block_signature`).
    /// - Tests and benches that exercise the math directly.
    ///
    /// Production admission MUST use `verify_vrf_with_block_signature`.
    /// See `core/consensus/src/dag_store.rs::verify_block_vrf_crypto`.
    pub fn verify_vrf_math_only(
        &self,
        pubkey: &PublicKey,
        proof: &VrfProof,
        previous_vrf: &Hash,
        slot: u64,
    ) -> Result<bool, VrfError> {
        self.verify_vrf_math_at(pubkey, proof, previous_vrf, slot, slot)
    }

    /// [`Self::verify_vrf_math_only`] with the block's `height` and the
    /// `slot` its alpha binds given separately (r1007 G9: the alpha binds the
    /// time slot, `slots::slot_of(timestamp, genesis_timestamp)`, not the
    /// height). `height` gates the legacy-proof cutoff and the canonical
    /// point encoding, which are height-scheduled; `slot` goes into the alpha.
    pub fn verify_vrf_math_at(
        &self,
        pubkey: &PublicKey,
        proof: &VrfProof,
        previous_vrf: &Hash,
        height: u64,
        slot: u64,
    ) -> Result<bool, VrfError> {
        if self.tok1b_hardening {
            return self.verify_tok1b_vrf(pubkey, proof, previous_vrf, height, slot);
        }
        if proof.proof.len() == 114 {
            // WP-S.2: ECVRF-P256-SHA256 proof (pk_p256=33 + Gamma=33 + c=16 + s=32)
            self.verify_ecvrf_proof(pubkey, proof, previous_vrf, height, slot)
        } else if proof.proof.len() == 32 {
            // Legacy SHA3 proof — accepted only below the cutoff
            // height. See `legacy_vrf_cutoff_height` doc + audit
            // finding H-06.
            if height >= self.legacy_vrf_cutoff_height {
                tracing::warn!(
                    "H-06: rejecting legacy 32-byte VRF proof at height {} (cutoff {})",
                    height,
                    self.legacy_vrf_cutoff_height
                );
                return Ok(false);
            }
            self.verify_legacy_proof(pubkey, proof, previous_vrf, slot)
        } else {
            Ok(false)
        }
    }

    /// RM-I-3 / WP-I1.5 (re-audit Stream 1 finding REM-N-01): the
    /// structurally-bound verifier. Combines the ECVRF math with an
    /// ed25519 signature check that binds `proof.pk_p256` to the
    /// claimed `pubkey` (ed25519 proposer identity) via the block's
    /// own signature.
    ///
    /// Cryptographic argument:
    /// - `proof` math is bound to `alpha = pubkey || previous_vrf || slot`.
    ///   The ECVRF math is consistent only under whatever P-256 secret
    ///   key signed the proof. An attacker can substitute a key they
    ///   own, but the math then attests "the holder of attacker_sk
    ///   produced a VRF output for alpha", NOT "the holder of pubkey's
    ///   ed25519 secret key produced it".
    /// - `block_signature` is an ed25519 signature over `signed_payload`
    ///   verified against `pubkey`. Only the holder of pubkey's ed25519
    ///   secret key can produce this signature.
    /// - The combination of the two checks attests: the holder of
    ///   pubkey's ed25519 secret key chose to associate this ECVRF
    ///   proof with this slot. The attacker who substitutes pk_p256
    ///   cannot also forge the ed25519 signature, so the combined
    ///   check rejects them.
    ///
    /// This method is the **production-callable** entry point. The
    /// raw `verify_vrf_math_only` is retained for internal benches and
    /// tests; production code paths SHOULD use this method.
    ///
    /// Returns `Ok(true)` only when BOTH checks pass.
    pub fn verify_vrf_with_block_signature(
        &self,
        pubkey: &PublicKey,
        proof: &VrfProof,
        previous_vrf: &Hash,
        slot: u64,
        signed_payload: &[u8],
        block_signature: &crate::types::Signature,
    ) -> Result<bool, VrfError> {
        self.verify_vrf_with_block_signature_at(
            pubkey,
            proof,
            previous_vrf,
            slot,
            slot,
            signed_payload,
            block_signature,
        )
    }

    /// [`Self::verify_vrf_with_block_signature`] with the block's `height`
    /// (activation gates) and the time `slot` its alpha binds (r1007 G9)
    /// given separately. This is the admission entry point
    /// (`DagStore::verify_block_vrf_crypto`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_vrf_with_block_signature_at(
        &self,
        pubkey: &PublicKey,
        proof: &VrfProof,
        previous_vrf: &Hash,
        height: u64,
        slot: u64,
        signed_payload: &[u8],
        block_signature: &crate::types::Signature,
    ) -> Result<bool, VrfError> {
        // Step 1: ECVRF math (or legacy below cutoff).
        if !self.verify_vrf_math_at(pubkey, proof, previous_vrf, height, slot)? {
            return Ok(false);
        }

        // Step 2: ed25519 signature binding the ECVRF proof to pubkey
        // via the block's signed payload. The caller's responsibility
        // is to ensure `signed_payload` covers the proof bytes (e.g.,
        // it is or includes the block hash that commits to the proof).
        // Without this check the math attests only that *some* P-256
        // key signed alpha; with this check it attests that the
        // ed25519 proposer identity claimed the proof.
        // TOK1B genesis: the strict rule, the same predicate as `verify_block_signature`.
        if self.tok1b_hardening {
            return Ok(crate::crypto::verify_ed25519_strict(
                pubkey.as_bytes(),
                signed_payload,
                block_signature.as_bytes(),
            ));
        }
        use ed25519_dalek::Verifier;
        let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(pubkey.as_bytes())
            .map_err(|_| VrfError::CryptoError("REM-N-01: invalid ed25519 pubkey".to_string()))?;
        let dalek_sig = ed25519_dalek::Signature::from_bytes(block_signature.as_bytes());
        match verifying_key.verify(signed_payload, &dalek_sig) {
            Ok(_) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    /// Build the alpha string that binds (proposer, previous_vrf, slot).
    fn build_alpha(proposer_pubkey: &PublicKey, previous_vrf: &Hash, slot: u64) -> Vec<u8> {
        let mut alpha = Vec::with_capacity(32 + 32 + 8);
        alpha.extend_from_slice(proposer_pubkey.as_bytes());
        alpha.extend_from_slice(previous_vrf.as_bytes());
        alpha.extend_from_slice(&slot.to_le_bytes());
        alpha
    }

    /// WP-S.2: Verify an ECVRF-P256-SHA256 proof.
    /// The P-256 public key is embedded in the proof bytes (self-contained verification).
    /// The alpha string binds the proof to the proposer's ed25519 identity, preventing
    /// an attacker from reusing another validator's ECVRF proof.
    fn verify_ecvrf_proof(
        &self,
        pubkey: &PublicKey,
        proof: &VrfProof,
        previous_vrf: &Hash,
        height: u64,
        slot: u64,
    ) -> Result<bool, VrfError> {
        // From the activation height the proof's curve points must be in
        // canonical compressed form; below it the previous decoder applies,
        // so historical blocks are judged exactly as they were.
        let decoded = if crate::vrf_encoding::active_at(self.canonical_encoding_height, height) {
            crate::ecvrf::EcvrfProof::from_bytes_canonical(&proof.proof)
        } else {
            crate::ecvrf::EcvrfProof::from_bytes(&proof.proof)
        };
        let ecvrf_proof =
            decoded.map_err(|e| VrfError::CryptoError(format!("ECVRF decode: {}", e)))?;

        let alpha = Self::build_alpha(pubkey, previous_vrf, slot);

        match crate::ecvrf::verify(&alpha, &ecvrf_proof) {
            Ok(beta) => Ok(proof.output == Hash::from_bytes(&beta)),
            Err(_) => Ok(false),
        }
    }

    /// TOK1B block VRF: an 81-byte RFC 9381 proof (no key inside) that verifies under the
    /// VRF key bound to the proposer in the registry, with output equal to the committed
    /// output. No bound key, any other proof length, or any decode or math failure: invalid.
    fn verify_tok1b_vrf(
        &self,
        pubkey: &PublicKey,
        proof: &VrfProof,
        previous_vrf: &Hash,
        height: u64,
        slot: u64,
    ) -> Result<bool, VrfError> {
        if proof.proof.len() != crate::ecvrf::RFC9381_PROOF_LEN {
            return Ok(false);
        }
        let Some(vrf_key) = self.bound_vrf_key(pubkey, height)? else {
            tracing::warn!("TOK1B: no registry-bound VRF key for the proposer at height {height}");
            return Ok(false);
        };
        let alpha = Self::build_alpha(pubkey, previous_vrf, slot);
        Ok(crate::ecvrf::verify_rfc9381(&vrf_key, &alpha, &proof.proof)
            .is_ok_and(|beta| proof.output == Hash::from_bytes(&beta)))
    }

    /// Legacy SHA3-based proof verification (backward compatibility).
    fn verify_legacy_proof(
        &self,
        pubkey: &PublicKey,
        proof: &VrfProof,
        previous_vrf: &Hash,
        slot: u64,
    ) -> Result<bool, VrfError> {
        // Reconstruct expected input with proposer identity bound
        let mut hasher = Sha3_256::new();
        hasher.update(pubkey.as_bytes());
        hasher.update(previous_vrf.as_bytes());
        hasher.update(slot.to_le_bytes());
        let input = hasher.finalize();

        // Verify output matches SHA3(proof || input)
        let mut output_hasher = Sha3_256::new();
        output_hasher.update(&proof.proof);
        output_hasher.update(input);
        let expected_output = Hash::from_bytes(&output_hasher.finalize());

        Ok(proof.output == expected_output)
    }

    /// VALIDATOR-S1 (v5) — proposer eligibility is **set MEMBERSHIP**, evaluated
    /// with INTEGER arithmetic so every node reaches the identical verdict on every
    /// platform (the previous f64 stake-weighted lottery was nondeterministic across
    /// architectures AND halted a small fleet in ~24% of slots).
    ///
    /// A validator is eligible to propose iff:
    ///   - it is in the active set for the block's epoch (populated from
    ///     `ValidatorRegistry.activeSet()` at the finalized snapshot S(E)), AND
    ///   - its bonded stake is at least `min_stake` (governance `minStake` as-of S(E)).
    ///
    /// There is NO per-slot threshold: on a BlockDAG any member may propose at any
    /// height and GHOSTDAG orders the results; equivocation (two blocks, one height,
    /// one proposer) is caught by `detect_equivocation` + on-chain slashing. Leadership
    /// smoothing (reducing orphans) is a SOFT, producer-side round-robin — never a
    /// consensus admission rule — so it can use non-deterministic hints without
    /// affecting safety.
    ///
    /// `_vrf_output` / `_slot` are retained for call-site compatibility and the VRF
    /// identity binding (checked separately in `verify_vrf_with_block_signature`); they
    /// do not influence the membership verdict.
    ///
    /// PSET-EPOCH: `slot` is the block height. With a snapshot schedule
    /// attached, the block is judged against the set of the snapshot that
    /// governs that height ([`Self::governing_snapshot`]), so a node that is
    /// behind does not reject blocks from validators that registered later, and
    /// a node that is ahead does not reject blocks from validators that have
    /// since left. If the governing snapshot is newer than anything this node
    /// has materialised, a proposer in the latest set is accepted (as before)
    /// and any other returns [`VrfError::SnapshotNotMaterialized`]: the node
    /// cannot judge the block yet. With no schedule, no history, a
    /// block below the first snapshot, or an epoch older than the history, the
    /// current set decides (the previous rule).
    pub async fn is_eligible_proposer(
        &self,
        pubkey: &PublicKey,
        _vrf_output: &Hash,
        slot: u64,
    ) -> Result<bool, VrfError> {
        if let Some(snapshot_height) = self.governing_snapshot(slot) {
            let history = self.history.read().await;
            if let Some(set) = history.get(&snapshot_height) {
                let stake = set
                    .stakes
                    .get(pubkey)
                    .copied()
                    .ok_or(VrfError::ValidatorNotFound)?;
                return Ok(stake >= set.min_stake);
            }
            if let Some((&latest, _)) = history.last_key_value() {
                if snapshot_height > latest {
                    drop(history);
                    // Behind. Admission normally runs ahead of apply (a block
                    // is admitted before its predecessors are applied), so this
                    // is routine right after every snapshot boundary. A proposer
                    // in the latest set is accepted as before, so nothing that
                    // passed admission before is refused now; anyone else is
                    // deferred rather than judged against the wrong epoch.
                    if self.current_set_admits(pubkey).await {
                        return Ok(true);
                    }
                    return Err(VrfError::SnapshotNotMaterialized {
                        height: slot,
                        snapshot_height,
                        latest_materialised: latest,
                    });
                }
            }
        }
        let validators = self.validators.read().await;
        let validator = validators.get(pubkey).ok_or(VrfError::ValidatorNotFound)?;
        let min_stake = *self.min_stake.read().await;
        Ok(validator.is_active && validator.stake >= min_stake)
    }

    /// The current-set rule on its own: active, and at or above minStake.
    async fn current_set_admits(&self, pubkey: &PublicKey) -> bool {
        let validators = self.validators.read().await;
        let min_stake = *self.min_stake.read().await;
        validators
            .get(pubkey)
            .is_some_and(|v| v.is_active && v.stake >= min_stake)
    }

    /// Convert VRF output to a float between 0 and 1.
    ///
    /// Producer-side ADVISORY only (soft leadership smoothing in `select_proposer`).
    /// NOT used in consensus admission — `is_eligible_proposer` is integer-only — so
    /// the f64 here cannot cause cross-node divergence.
    fn vrf_output_to_float(&self, output: &Hash) -> f64 {
        let bytes = output.as_bytes();
        let mut value = 0u64;

        // Use first 8 bytes for the value
        for &b in bytes.iter().take(8) {
            value = (value << 8) | b as u64;
        }

        value as f64 / u64::MAX as f64
    }

    /// Select proposer for a slot
    pub async fn select_proposer(
        &self,
        slot: u64,
        previous_vrf: &Hash,
    ) -> Result<Option<PublicKey>, VrfError> {
        let validators = self.validators.read().await;

        let mut best_vrf_value = f64::MAX;
        let mut selected_proposer = None;

        // Each validator computes their VRF and the lowest wins
        for (pubkey, validator) in validators.iter() {
            if !validator.is_active {
                continue;
            }

            // Simulate VRF output for this validator
            let mut hasher = Sha3_256::new();
            hasher.update(pubkey.0);
            hasher.update(previous_vrf.as_bytes());
            hasher.update(slot.to_le_bytes());
            let vrf_output = Hash::from_bytes(&hasher.finalize());

            let vrf_value = self.vrf_output_to_float(&vrf_output);

            // Weight by stake
            let weighted_value = vrf_value / (validator.stake as f64).sqrt();

            if weighted_value < best_vrf_value {
                best_vrf_value = weighted_value;
                selected_proposer = Some(*pubkey);
            }
        }

        Ok(selected_proposer)
    }

    /// Update validator stake
    pub async fn update_stake(&self, pubkey: &PublicKey, new_stake: u128) -> Result<(), VrfError> {
        let mut validators = self.validators.write().await;
        let mut total_stake = self.total_stake.write().await;

        if let Some(validator) = validators.get_mut(pubkey) {
            if validator.is_active {
                *total_stake = total_stake.saturating_sub(validator.stake);
                *total_stake = total_stake.saturating_add(new_stake);
            }
            validator.stake = new_stake;
            Ok(())
        } else {
            Err(VrfError::ValidatorNotFound)
        }
    }

    /// Get active validator count
    pub async fn active_validator_count(&self) -> usize {
        self.validators
            .read()
            .await
            .values()
            .filter(|v| v.is_active)
            .count()
    }

    /// Get total stake
    pub async fn total_stake(&self) -> u128 {
        *self.total_stake.read().await
    }
}

impl Default for VrfProposerSelector {
    fn default() -> Self {
        Self::new()
    }
}

/// Leader election using VRF
pub struct LeaderElection {
    vrf_selector: Arc<VrfProposerSelector>,
    _epoch_length: u64,
    slots_per_epoch: u64,
}

impl LeaderElection {
    pub fn new(vrf_selector: Arc<VrfProposerSelector>, epoch_length: u64) -> Self {
        Self {
            vrf_selector,
            _epoch_length: epoch_length,
            slots_per_epoch: epoch_length,
        }
    }

    /// Get current epoch from slot
    pub fn get_epoch(&self, slot: u64) -> u64 {
        slot.checked_div(self.slots_per_epoch).unwrap_or(0)
    }

    /// Get slot within epoch
    pub fn get_slot_in_epoch(&self, slot: u64) -> u64 {
        slot.checked_rem(self.slots_per_epoch).unwrap_or(0)
    }

    /// Elect leader for a slot
    pub async fn elect_leader(
        &self,
        slot: u64,
        previous_vrf: &Hash,
    ) -> Result<Option<PublicKey>, VrfError> {
        self.vrf_selector.select_proposer(slot, previous_vrf).await
    }

    /// Verify leader eligibility
    pub async fn verify_leader(
        &self,
        pubkey: &PublicKey,
        proof: &VrfProof,
        slot: u64,
        previous_vrf: &Hash,
    ) -> Result<bool, VrfError> {
        // Verify VRF proof
        if !self
            .vrf_selector
            .verify_vrf_math_only(pubkey, proof, previous_vrf, slot)?
        {
            return Ok(false);
        }

        // Check eligibility
        self.vrf_selector
            .is_eligible_proposer(pubkey, &proof.output, slot)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tripwire: the ECVRF verify path picks the canonical decoder by the
    /// activation height, and nowhere else in this module decodes a proof.
    #[test]
    fn ecvrf_verify_path_is_gated_on_the_canonical_decoder() {
        let src = include_str!("vrf.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let start = prod
            .find("fn verify_ecvrf_proof(")
            .expect("verify_ecvrf_proof");
        let body = prod.get(start..).unwrap_or("");
        let end = body
            .get(1..)
            .and_then(|b| b.find("\n    fn "))
            .unwrap_or(body.len());
        let body = body.get(..end).unwrap_or(body);
        // r1007 G9: the decoder is chosen by the block HEIGHT (the activation
        // schedule is in heights); the alpha's time slot is a separate argument.
        assert!(body.contains("vrf_encoding::active_at(self.canonical_encoding_height, height)"));
        assert!(body.contains("EcvrfProof::from_bytes_canonical(&proof.proof)"));
        assert_eq!(
            prod.matches("EcvrfProof::from_bytes").count(),
            2,
            "one gated pair of decode sites"
        );
    }

    #[tokio::test]
    async fn panic_s1_update_stake_moves_the_total_exactly() {
        let sel = VrfProposerSelector::new();
        let active = PublicKey::new([1; 32]);
        let idle = PublicKey::new([2; 32]);
        sel.register_validator(Validator {
            pubkey: active,
            stake: 100,
            is_active: true,
        })
        .await;
        sel.register_validator(Validator {
            pubkey: idle,
            stake: 40,
            is_active: false,
        })
        .await;
        assert_eq!(sel.total_stake().await, 100);

        sel.update_stake(&active, 250)
            .await
            .expect("known validator");
        assert_eq!(
            sel.total_stake().await,
            250,
            "active stake change moves the total"
        );

        sel.update_stake(&idle, 999).await.expect("known validator");
        assert_eq!(
            sel.total_stake().await,
            250,
            "inactive stake is not in the total"
        );

        assert!(matches!(
            sel.update_stake(&PublicKey::new([3; 32]), 1).await,
            Err(VrfError::ValidatorNotFound)
        ));
    }

    #[test]
    fn panic_s1_epoch_math_never_divides_by_zero() {
        let sel = Arc::new(VrfProposerSelector::new());
        let le = LeaderElection::new(sel.clone(), 10);
        assert_eq!(le.get_epoch(25), 2);
        assert_eq!(le.get_slot_in_epoch(25), 5);
        let zero = LeaderElection::new(sel, 0);
        assert_eq!(zero.get_epoch(25), 0);
        assert_eq!(zero.get_slot_in_epoch(25), 0);
    }

    #[tokio::test]
    async fn test_validator_registration() {
        let selector = VrfProposerSelector::new();

        let validator = Validator {
            pubkey: PublicKey::new([1; 32]),
            stake: 1000,
            is_active: true,
        };

        selector.register_validator(validator).await;

        assert_eq!(selector.active_validator_count().await, 1);
        assert_eq!(selector.total_stake().await, 1000);
    }

    // ────────────────────────────────────────────────────────────────
    // VALIDATOR-S1 (v5) — integer MEMBERSHIP eligibility. Replaces the
    // nondeterministic f64 stake-weighted lottery. Eligible iff active AND
    // stake >= min_stake, evaluated with integer arithmetic only.
    // ────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_membership_eligible_at_or_above_min_stake() {
        let selector = VrfProposerSelector::new().with_min_stake(32_000);
        let pk = PublicKey::new([7; 32]);
        selector
            .register_validator(Validator {
                pubkey: pk,
                stake: 32_000,
                is_active: true,
            })
            .await;
        // exactly at the floor → eligible; verdict is independent of vrf_output/slot
        assert!(selector
            .is_eligible_proposer(&pk, &Hash::new([0xFF; 32]), 1)
            .await
            .unwrap());
        assert!(selector
            .is_eligible_proposer(&pk, &Hash::new([0x00; 32]), 999_999)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn test_membership_below_min_stake_not_eligible() {
        let selector = VrfProposerSelector::new().with_min_stake(32_000);
        let pk = PublicKey::new([8; 32]);
        selector
            .register_validator(Validator {
                pubkey: pk,
                stake: 31_999,
                is_active: true,
            })
            .await;
        assert!(!selector
            .is_eligible_proposer(&pk, &Hash::new([1; 32]), 1)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn test_membership_inactive_not_eligible() {
        let selector = VrfProposerSelector::new().with_min_stake(0);
        let pk = PublicKey::new([9; 32]);
        selector
            .register_validator(Validator {
                pubkey: pk,
                stake: 1_000_000,
                is_active: false,
            })
            .await;
        assert!(!selector
            .is_eligible_proposer(&pk, &Hash::new([1; 32]), 1)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn test_sync_active_set_replaces_membership_and_min_stake() {
        let selector = VrfProposerSelector::new().with_min_stake(1_000);
        let stale = PublicKey::new([0xEE; 32]);
        selector
            .register_validator(Validator {
                pubkey: stale,
                stake: 5_000,
                is_active: true,
            })
            .await;

        // Snapshot from S(E): a fresh set + new minStake, replacing everything.
        let a = PublicKey::new([0xA0; 32]);
        let b = PublicKey::new([0xB0; 32]);
        selector
            .sync_active_set(vec![(a, 40_000), (b, 32_000)], 32_000)
            .await;

        assert_eq!(selector.min_stake().await, 32_000);
        assert_eq!(selector.total_stake().await, 72_000);
        assert_eq!(selector.active_validator_count().await, 2);
        // stale validator is gone (not in the snapshot)
        assert!(matches!(
            selector
                .is_eligible_proposer(&stale, &Hash::new([0; 32]), 1)
                .await,
            Err(VrfError::ValidatorNotFound)
        ));
        // new members eligible at/above the new minStake
        assert!(selector
            .is_eligible_proposer(&a, &Hash::new([0; 32]), 1)
            .await
            .unwrap());
        assert!(selector
            .is_eligible_proposer(&b, &Hash::new([0; 32]), 1)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn test_membership_unregistered_errors() {
        let selector = VrfProposerSelector::new();
        let pk = PublicKey::new([10; 32]);
        assert!(matches!(
            selector
                .is_eligible_proposer(&pk, &Hash::new([1; 32]), 1)
                .await,
            Err(VrfError::ValidatorNotFound)
        ));
    }

    #[tokio::test]
    async fn test_membership_single_validator_fleet_never_halts() {
        // Regression: the old f64 lottery rejected the sole validator's block in
        // ~24% of slots. Membership admits it at every slot.
        let selector = VrfProposerSelector::new().with_min_stake(32_000);
        let pk = PublicKey::new([11; 32]);
        selector
            .register_validator(Validator {
                pubkey: pk,
                stake: 32_000,
                is_active: true,
            })
            .await;
        for slot in 0..200u64 {
            assert!(
                selector
                    .is_eligible_proposer(&pk, &Hash::new([(slot % 256) as u8; 32]), slot)
                    .await
                    .unwrap(),
                "sole validator must be eligible at slot {slot}"
            );
        }
    }

    #[tokio::test]
    async fn test_vrf_proof_generation() {
        let selector = VrfProposerSelector::new();
        let secret_key = [42; 32];
        let proposer = PublicKey::new([1; 32]);
        let previous_vrf = Hash::new([1; 32]);
        let slot = 100;

        let proof = selector
            .generate_vrf_proof(&secret_key, &proposer, &previous_vrf, slot)
            .unwrap();

        // WP-S.2: ECVRF proofs are 114 bytes (pk_p256=33 + Gamma=33 + c=16 + s=32)
        assert_eq!(proof.proof.len(), 114);
        assert_ne!(proof.output, Hash::default());

        // Verify the proof roundtrips
        let verified = selector
            .verify_vrf_math_only(&proposer, &proof, &previous_vrf, slot)
            .unwrap();
        assert!(verified, "ECVRF proof should verify against the proposer");
    }

    #[tokio::test]
    async fn test_proposer_selection() {
        let selector = Arc::new(VrfProposerSelector::new());

        // Register multiple validators
        for i in 0..5 {
            let validator = Validator {
                pubkey: PublicKey::new([i as u8; 32]),
                stake: 1000 * (i as u128 + 1),
                is_active: true,
            };
            selector.register_validator(validator).await;
        }

        let previous_vrf = Hash::new([0; 32]);
        let proposer = selector.select_proposer(1, &previous_vrf).await.unwrap();

        assert!(proposer.is_some());
    }

    #[tokio::test]
    async fn test_leader_election() {
        let vrf_selector = Arc::new(VrfProposerSelector::new());
        let leader_election = LeaderElection::new(vrf_selector.clone(), 100);

        // Register validators
        for i in 0..3 {
            let validator = Validator {
                pubkey: PublicKey::new([i as u8; 32]),
                stake: 1000,
                is_active: true,
            };
            vrf_selector.register_validator(validator).await;
        }

        let previous_vrf = Hash::new([0; 32]);
        let leader = leader_election
            .elect_leader(50, &previous_vrf)
            .await
            .unwrap();

        assert!(leader.is_some());
        assert_eq!(leader_election.get_epoch(50), 0);
        assert_eq!(leader_election.get_slot_in_epoch(50), 50);
    }

    // ────────────────────────────────────────────────────────────────
    // RM-I-3 / WP-I1.5 — REM-N-01 ECVRF identity binding tests.
    //
    // The structurally-bound verifier
    // `verify_vrf_with_block_signature` combines the ECVRF math
    // with an ed25519 signature check. The ECVRF math alone accepts
    // a forged proof under an attacker's pk_p256; combined with
    // the ed25519 check it does not, because only the holder of the
    // claimed proposer's ed25519 secret key can produce the
    // signature.
    // ────────────────────────────────────────────────────────────────

    fn ed25519_sign_payload(
        signing_key: &ed25519_dalek::SigningKey,
        payload: &[u8],
    ) -> crate::types::Signature {
        use ed25519_dalek::Signer;
        let sig = signing_key.sign(payload);
        crate::types::Signature::new(sig.to_bytes())
    }

    #[tokio::test]
    async fn test_rem_n_01_combined_check_accepts_legitimate_proposer() {
        // Honest validator: derives ed25519 pubkey from a known
        // signing key, signs the block payload with it, and produces
        // an ECVRF proof from the same secret_key (treated as the
        // ECVRF seed).
        let secret = [0xAB; 32];
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&secret);
        let pubkey_bytes = signing_key.verifying_key().to_bytes();
        let proposer = PublicKey::new(pubkey_bytes);
        let prev = Hash::new([0; 32]);
        let slot = 100;

        let selector = VrfProposerSelector::new();
        let proof = selector
            .generate_vrf_proof(&secret, &proposer, &prev, slot)
            .expect("vrf");
        let block_payload = b"block-payload-bytes";
        let block_sig = ed25519_sign_payload(&signing_key, block_payload);

        let r = selector
            .verify_vrf_with_block_signature(
                &proposer,
                &proof,
                &prev,
                slot,
                block_payload,
                &block_sig,
            )
            .expect("verify");
        assert!(r, "REM-N-01: legitimate proposer + signature must verify");
    }

    #[tokio::test]
    async fn test_rem_n_01_combined_check_rejects_substituted_pk_p256() {
        // Attacker scenario: the attacker has their own (sk, pk).
        // They produce an ECVRF proof signed under their sk over
        // alpha = (victim_ed25519 || prev || slot). The ECVRF math
        // accepts because proof.pk_p256 = attacker's pk and the
        // math is consistent. But the attacker cannot produce a
        // valid ed25519 signature under the victim's identity, so
        // the combined check rejects.
        let victim_secret = [0xAB; 32];
        let victim_signing_key = ed25519_dalek::SigningKey::from_bytes(&victim_secret);
        let victim_pubkey = PublicKey::new(victim_signing_key.verifying_key().to_bytes());

        let attacker_secret = [0xCD; 32];
        let attacker_signing_key = ed25519_dalek::SigningKey::from_bytes(&attacker_secret);

        let prev = Hash::new([0; 32]);
        let slot = 100;

        let selector = VrfProposerSelector::new();
        // Attacker produces an ECVRF proof under attacker's secret
        // but claims the victim's ed25519 pubkey is the proposer.
        // Note: generate_vrf_proof uses `pubkey.as_bytes()` to build
        // alpha, so the alpha will reference the victim's identity.
        let attacker_proof = selector
            .generate_vrf_proof(&attacker_secret, &victim_pubkey, &prev, slot)
            .expect("vrf");

        // Sanity: the raw verify accepts (the math is consistent).
        let raw = selector
            .verify_vrf_math_only(&victim_pubkey, &attacker_proof, &prev, slot)
            .expect("raw verify");
        assert!(
            raw,
            "REM-N-01: raw verify_vrf_math_only accepts the attacker's proof — \
             this is the bug shape"
        );

        // The structurally-bound verifier MUST reject because
        // the attacker cannot sign a block payload under the
        // victim's ed25519 identity.
        let block_payload = b"block-payload-bytes";
        let attacker_sig = ed25519_sign_payload(&attacker_signing_key, block_payload);
        let r = selector
            .verify_vrf_with_block_signature(
                &victim_pubkey,
                &attacker_proof,
                &prev,
                slot,
                block_payload,
                &attacker_sig,
            )
            .expect("verify");
        assert!(
            !r,
            "REM-N-01: attacker's pk_p256 substitution + attacker's ed25519 \
             signature MUST be rejected — the bound check requires the signature \
             to verify under the claimed proposer's pubkey"
        );
    }

    #[tokio::test]
    async fn test_rem_n_01_combined_check_rejects_missing_block_signature() {
        // A block whose signature is bytes of zeros (or any wrong
        // signature) cannot pass the ed25519 check, regardless of
        // ECVRF math validity.
        let secret = [0xAB; 32];
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&secret);
        let proposer = PublicKey::new(signing_key.verifying_key().to_bytes());
        let prev = Hash::new([0; 32]);
        let slot = 100;

        let selector = VrfProposerSelector::new();
        let proof = selector
            .generate_vrf_proof(&secret, &proposer, &prev, slot)
            .expect("vrf");
        let block_payload = b"block-payload-bytes";
        let bogus_sig = crate::types::Signature::new([0u8; 64]);

        let r = selector
            .verify_vrf_with_block_signature(
                &proposer,
                &proof,
                &prev,
                slot,
                block_payload,
                &bogus_sig,
            )
            .expect("verify");
        assert!(
            !r,
            "REM-N-01: a block payload not actually signed by the proposer \
             must fail the bound check"
        );
    }

    // ===================================================================
    // FWA-C1-01 — legacy SHA3 VRF path is attacker-forgeable; production
    // selector (cutoff=0) must reject it at every height.
    // ===================================================================

    /// Forge a "legacy" 32-byte proof exactly as verify_legacy_proof
    /// reconstructs it: output = SHA3(proof || SHA3(pubkey||prev||slot)).
    /// No secret key participates — this is the forgery the legacy path
    /// blindly accepts below the cutoff.
    fn forge_legacy_proof(pubkey: &PublicKey, prev: &Hash, slot: u64) -> VrfProof {
        let mut hasher = Sha3_256::new();
        hasher.update(pubkey.as_bytes());
        hasher.update(prev.as_bytes());
        hasher.update(slot.to_le_bytes());
        let input = hasher.finalize();

        let attacker_proof = vec![0x42u8; 32]; // arbitrary, attacker-chosen
        let mut oh = Sha3_256::new();
        oh.update(&attacker_proof);
        oh.update(input);
        VrfProof {
            proof: attacker_proof,
            output: Hash::from_bytes(&oh.finalize()),
        }
    }

    #[tokio::test]
    #[allow(non_snake_case)]
    async fn test_C1_01_forged_legacy_proof_accepted_below_cutoff_but_rejected_in_production() {
        let proposer = PublicKey::new([5; 32]);
        let prev = Hash::new([0; 32]);
        let slot = 10; // below the default 100k cutoff

        let forged = forge_legacy_proof(&proposer, &prev, slot);

        // Demonstrate the forgery: a default selector (cutoff 100k) accepts
        // the no-secret-key legacy proof below the cutoff — the vulnerability.
        let permissive = VrfProposerSelector::new();
        assert!(
            permissive
                .verify_vrf_math_only(&proposer, &forged, &prev, slot)
                .unwrap(),
            "documents the forgery: legacy proof verifies with no secret key below cutoff"
        );

        // FWA-C1-01 fix: the PRODUCTION selector (legacy cutoff = 0) rejects
        // the same forged legacy proof — every block must carry real ECVRF.
        let production = VrfProposerSelector::production();
        assert!(
            !production
                .verify_vrf_math_only(&proposer, &forged, &prev, slot)
                .unwrap(),
            "FWA-C1-01: production selector must reject the forgeable legacy SHA3 proof"
        );
    }

    /// PSET-EPOCH: admission judges a block against the proposer set of the
    /// block's OWN epoch, not whatever set the node last synced.
    ///
    /// Schedule: EPOCH 1000, SNAPSHOT_LAG 200, so S(1) = 800, S(2) = 1800,
    /// S(3) = 2800, and a block at height H is governed by the greatest S(E) < H.
    #[tokio::test]
    async fn pset_epoch_eligibility_follows_the_block_epoch() {
        let a = PublicKey::new([0xA1; 32]);
        let b = PublicKey::new([0xB2; 32]);
        let vrf = Hash::default();
        const MIN: u128 = 32;

        // A node that is BEHIND: it has only applied up to epoch 1's snapshot.
        let behind = VrfProposerSelector::production().with_snapshot_schedule(1000, 200);
        behind.sync_active_set_at(800, vec![(a, MIN)], MIN).await;
        // A block at 900 is governed by S(1): `a` is eligible, `b` is not.
        assert!(behind.is_eligible_proposer(&a, &vrf, 900).await.unwrap());
        assert!(matches!(
            behind.is_eligible_proposer(&b, &vrf, 900).await,
            Ok(false) | Err(VrfError::ValidatorNotFound)
        ));
        // A block at 2500 is governed by S(2) = 1800, which this node has not
        // materialised. `b` registered in epoch 2: judging it against S(1)
        // (the old behaviour) falsely rejects a valid block. It must be
        // deferred, not rejected.
        // `a` is in the latest set this node holds, so it is accepted as before
        // (no change at a snapshot boundary, where admission runs ahead of apply).
        assert!(behind.is_eligible_proposer(&a, &vrf, 2500).await.unwrap());
        match behind.is_eligible_proposer(&b, &vrf, 2500).await {
            Err(VrfError::SnapshotNotMaterialized {
                snapshot_height, ..
            }) => {
                assert_eq!(snapshot_height, 1800)
            }
            other => panic!("expected a deferral for an unmaterialised epoch, got {other:?}"),
        }

        // A node that is AHEAD: current set is S(3), where `b` has exited.
        let ahead = VrfProposerSelector::production().with_snapshot_schedule(1000, 200);
        ahead.sync_active_set_at(800, vec![(a, MIN)], MIN).await;
        ahead
            .sync_active_set_at(1800, vec![(a, MIN), (b, MIN)], MIN)
            .await;
        ahead.sync_active_set_at(2800, vec![(a, MIN)], MIN).await;
        // A block from `b` at 2500 (epoch 2) is still valid for a node that has
        // moved on to epoch 3.
        assert!(ahead.is_eligible_proposer(&b, &vrf, 2500).await.unwrap());
        // ... and at 2900 (epoch 3) it is not.
        assert!(matches!(
            ahead.is_eligible_proposer(&b, &vrf, 2900).await,
            Ok(false) | Err(VrfError::ValidatorNotFound)
        ));
        // The boundary is exclusive: block S(2) itself is governed by S(1).
        assert!(matches!(
            ahead.is_eligible_proposer(&b, &vrf, 1800).await,
            Ok(false) | Err(VrfError::ValidatorNotFound)
        ));
        assert!(ahead.is_eligible_proposer(&b, &vrf, 1801).await.unwrap());
    }

    /// PSET-EPOCH: with no schedule attached (tests, devnets, older wiring) the
    /// selector behaves exactly as before: the current set decides.
    #[tokio::test]
    async fn pset_epoch_no_schedule_keeps_the_current_set_rule() {
        let a = PublicKey::new([0xA1; 32]);
        let sel = VrfProposerSelector::production();
        sel.sync_active_set(vec![(a, 32)], 32).await;
        assert!(sel
            .is_eligible_proposer(&a, &Hash::default(), 5_000)
            .await
            .unwrap());
    }

    // ── TOK1B: strict ed25519 in the admission binding check ───────────────

    /// Identity public key with R = identity and s = 0: not a valid signature under the
    /// TOK1B rule (small-order key and R).
    fn identity_key_signature() -> (PublicKey, crate::types::Signature) {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut sig = [0u8; 64];
        sig[0] = 1;
        (PublicKey::new(identity), crate::types::Signature::new(sig))
    }

    #[test]
    fn tok1b_binding_check_uses_the_strict_signature_rule() {
        let prev = Hash::new([3; 32]);
        let payload = b"block hash bytes";
        let bound = |seed: u8| -> [u8; 33] {
            crate::ecvrf::derive_public_key(&[seed; 32])
                .try_into()
                .expect("33-byte key")
        };
        let (key, sig) = identity_key_signature();
        let signing = ed25519_dalek::SigningKey::from_bytes(&[0x21; 32]);
        let honest = PublicKey::new(signing.verifying_key().to_bytes());
        // Both proposers hold a bound VRF key, so the VRF passes and the signature decides.
        let selector = VrfProposerSelector::production().with_tok1b_hardening(true);
        selector.record_bound_vrf_keys(
            0,
            [(key, bound(0x44)), (honest, bound(0x21))]
                .into_iter()
                .collect(),
        );

        let proof = selector
            .generate_vrf_proof(&[0x44; 32], &key, &prev, 7)
            .expect("vrf");
        assert!(selector
            .verify_vrf_math_at(&key, &proof, &prev, 10, 7)
            .expect("math"));
        assert!(!selector
            .verify_vrf_with_block_signature_at(&key, &proof, &prev, 10, 7, payload, &sig)
            .expect("verify"));

        // An honest proposer passes the same check.
        let proof = selector
            .generate_vrf_proof(&[0x21; 32], &honest, &prev, 7)
            .expect("vrf");
        assert!(selector
            .verify_vrf_with_block_signature_at(
                &honest,
                &proof,
                &prev,
                10,
                7,
                payload,
                &ed25519_sign_payload(&signing, payload),
            )
            .expect("verify"));
    }

    // ── TOK1B: block VRF checked under the registry-bound key ──────────────

    /// A proposer: ed25519 identity from `seed`; its bound VRF key derives from the same
    /// seed (`ecvrf::derive_public_key`), as the node binds it.
    fn tok1b_proposer(seed: u8) -> ([u8; 32], ed25519_dalek::SigningKey, PublicKey, [u8; 33]) {
        let secret = [seed; 32];
        let signing = ed25519_dalek::SigningKey::from_bytes(&secret);
        let pubkey = PublicKey::new(signing.verifying_key().to_bytes());
        let vrf_key: [u8; 33] = crate::ecvrf::derive_public_key(&secret)
            .try_into()
            .expect("33-byte key");
        (secret, signing, pubkey, vrf_key)
    }

    fn tok1b_selector(bound: &[(PublicKey, [u8; 33])]) -> VrfProposerSelector {
        let selector = VrfProposerSelector::production().with_tok1b_hardening(true);
        selector.record_bound_vrf_keys(0, bound.iter().copied().collect());
        selector
    }

    fn tok1b_admit(
        selector: &VrfProposerSelector,
        signing: &ed25519_dalek::SigningKey,
        pubkey: &PublicKey,
        proof: &VrfProof,
    ) -> bool {
        let payload = b"block hash bytes";
        selector
            .verify_vrf_with_block_signature_at(
                pubkey,
                proof,
                &Hash::new([3; 32]),
                10,
                7,
                payload,
                &ed25519_sign_payload(signing, payload),
            )
            .expect("verify")
    }

    #[test]
    fn tok1b_admits_an_rfc9381_proof_under_the_bound_key() {
        let (secret, signing, pubkey, vrf_key) = tok1b_proposer(0x21);
        let selector = tok1b_selector(&[(pubkey, vrf_key)]);
        let proof = selector
            .generate_vrf_proof(&secret, &pubkey, &Hash::new([3; 32]), 7)
            .expect("prove");
        assert_eq!(proof.proof.len(), crate::ecvrf::RFC9381_PROOF_LEN);
        assert!(tok1b_admit(&selector, &signing, &pubkey, &proof));
    }

    /// The grinding shape: the real proposer signs the block, but proves the VRF with a
    /// key of its choosing (a valid proof under that key). Only the bound key counts.
    #[test]
    fn tok1b_refuses_a_valid_proof_under_an_unbound_key() {
        let (_secret, signing, pubkey, vrf_key) = tok1b_proposer(0x21);
        let selector = tok1b_selector(&[(pubkey, vrf_key)]);
        for fresh in 1u8..=8 {
            let other = [fresh.wrapping_mul(17).wrapping_add(0x40); 32];
            let proof = selector
                .generate_vrf_proof(&other, &pubkey, &Hash::new([3; 32]), 7)
                .expect("prove");
            assert!(
                !tok1b_admit(&selector, &signing, &pubkey, &proof),
                "key {fresh}"
            );
        }
    }

    #[test]
    fn tok1b_refuses_a_proposer_with_no_bound_key() {
        let (secret, signing, pubkey, _) = tok1b_proposer(0x21);
        let (_, _, other_pubkey, other_key) = tok1b_proposer(0x22);
        let selector = tok1b_selector(&[(other_pubkey, other_key)]);
        let proof = selector
            .generate_vrf_proof(&secret, &pubkey, &Hash::new([3; 32]), 7)
            .expect("prove");
        assert!(!tok1b_admit(&selector, &signing, &pubkey, &proof));
        // No map recorded at all: fail closed.
        let empty = VrfProposerSelector::production().with_tok1b_hardening(true);
        let payload = b"block hash bytes";
        assert!(!matches!(
            empty.verify_vrf_with_block_signature_at(
                &pubkey,
                &proof,
                &Hash::new([3; 32]),
                10,
                7,
                payload,
                &ed25519_sign_payload(&signing, payload),
            ),
            Ok(true)
        ));
    }

    #[test]
    fn tok1b_refuses_pre_tok1b_proof_formats_even_from_the_bound_key() {
        let (secret, signing, pubkey, vrf_key) = tok1b_proposer(0x21);
        let selector = tok1b_selector(&[(pubkey, vrf_key)]);
        let legacy = VrfProposerSelector::production()
            .with_tok1b_hardening(false)
            .generate_vrf_proof(&secret, &pubkey, &Hash::new([3; 32]), 7)
            .expect("prove");
        assert_eq!(legacy.proof.len(), 114);
        assert!(!tok1b_admit(&selector, &signing, &pubkey, &legacy));
        let sha3 = VrfProof {
            proof: vec![0u8; 32],
            output: Hash::new([0; 32]),
        };
        assert!(!tok1b_admit(&selector, &signing, &pubkey, &sha3));
    }

    #[test]
    fn tok1b_refuses_a_wrong_output_or_a_wrong_signer() {
        let (secret, signing, pubkey, vrf_key) = tok1b_proposer(0x21);
        let (_, other_signing, _, _) = tok1b_proposer(0x22);
        let selector = tok1b_selector(&[(pubkey, vrf_key)]);
        let mut proof = selector
            .generate_vrf_proof(&secret, &pubkey, &Hash::new([3; 32]), 7)
            .expect("prove");
        assert!(!tok1b_admit(&selector, &other_signing, &pubkey, &proof));
        proof.output = Hash::new([0xEE; 32]);
        assert!(!tok1b_admit(&selector, &signing, &pubkey, &proof));
    }

    /// The keys in force come from exactly one snapshot, one epoch behind the governing
    /// one; a later binding never judges an earlier block, and no other snapshot stands in.
    #[test]
    fn tok1b_bound_key_is_one_epoch_behind_and_never_falls_back() {
        let (_, _, pubkey, key_g) = tok1b_proposer(0x21);
        let (_, _, _, key_a) = tok1b_proposer(0x31);
        let (_, _, _, key_b) = tok1b_proposer(0x41);
        // S(E) = 100 E - 10: snapshots 90, 190, 290, ...
        let selector = VrfProposerSelector::production()
            .with_tok1b_hardening(true)
            .with_snapshot_schedule(100, 10);
        selector.record_bound_vrf_keys(0, [(pubkey, key_g)].into_iter().collect());
        selector.record_bound_vrf_keys(90, [(pubkey, key_a)].into_iter().collect());
        selector.record_bound_vrf_keys(190, [(pubkey, key_b)].into_iter().collect());
        let key = |h| selector.bound_vrf_key(&pubkey, h).expect("held");
        assert_eq!(key(50), Some(key_g), "epoch 0: genesis keys");
        assert_eq!(key(150), Some(key_g), "governed by 90: keys of snapshot 0");
        assert_eq!(
            key(250),
            Some(key_a),
            "governed by 190: keys of snapshot 90"
        );
        assert_eq!(
            key(350),
            Some(key_b),
            "governed by 290: keys of snapshot 190"
        );
        // A key bound at snapshot 190 never judges a block governed by 190 or earlier.
        assert_ne!(key(250), Some(key_b));
        // Governed by 390 -> keys of 290, newer than anything held: behind, not a verdict.
        assert!(matches!(
            selector.bound_vrf_key(&pubkey, 450),
            Err(VrfError::SnapshotNotMaterialized {
                snapshot_height: 290,
                ..
            })
        ));
    }

    #[test]
    fn tok1b_bound_key_missing_snapshot_is_invalid_not_the_latest() {
        let (_, _, pubkey, key_a) = tok1b_proposer(0x31);
        let selector = VrfProposerSelector::production()
            .with_tok1b_hardening(true)
            .with_snapshot_schedule(100, 10);
        // Only snapshot 190 held: a block whose keys come from snapshot 90 (older than
        // anything held) has no valid VRF; the newer map is never used for it.
        selector.record_bound_vrf_keys(190, [(pubkey, key_a)].into_iter().collect());
        assert_eq!(
            selector.bound_vrf_key(&pubkey, 250).expect("not behind"),
            None
        );
        // Nothing recorded at all: behind.
        let empty = VrfProposerSelector::production().with_tok1b_hardening(true);
        assert!(matches!(
            empty.bound_vrf_key(&pubkey, 5),
            Err(VrfError::SnapshotNotMaterialized { .. })
        ));
    }

    /// No TOK1B genesis published in this process: selectors keep the existing rules.
    #[test]
    fn tok1b_rules_are_off_by_default() {
        assert!(!crate::tok1b_hardening::active());
        assert!(!VrfProposerSelector::new().tok1b_hardening());
        assert!(!VrfProposerSelector::production().tok1b_hardening());
    }
}
