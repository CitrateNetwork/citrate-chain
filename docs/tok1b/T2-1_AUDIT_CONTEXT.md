---
created: 2026-11-30T02:05:00Z
branch: spec/tok1b-t2-specs
author: Larry Klosowski
status: active (TOK1B SPEC-S2 T2-1 context notes; feeds T2-2..T2-6)
planset: tok1b-mainnet (citrate-federation .agentile/planset/2026-11-22-tok1b-mainnet/)
method: Trail of Bits audit-context-building (entry points, state, trust boundaries, invariants)
scope: citrate-chain @ 5095d46f (consensus, validator registry, SBTs, identity contracts); citrate-identity @ fd41642 (attestation path)
---

# T2-1: audit context for the identity-weighted consensus specs

This is a read-only context pass. It maps what exists today to the invariants the
white paper (v0.4, Internal annex 1) and the planset register (03_TLA_SPECS) tag, so the
TLA+ modules T2-2 (IdentityWeight), T2-3 (AttestorRegistry), T2-4 (CommitteeFinality) and
T2-6 (GenesisCheck) model the target design against a clear picture of the current code.
It records no new findings; open items already public in the planset (CRY-M2, the
`_committees` model) are cross-referenced. Paths are relative to the named repository.

## 1. System map

```
citrate-identity (auth.citrate.ai, off chain)
  OIDC issuer (panva oidc-provider), SIWE, passkey, password, Google
  in-house KYC engine: capture -> analyzers (PAD + 1:1 face match, document OCR/MRZ)
    -> sanctions screener -> decision -> HMAC-signed decision webhook -> KYC claim store
  exported only as OIDC claims kyc_status / kyc_verified_at / kyc_expires_at
        |
        | (no signed attestation, no on-chain writer today)
        v
citrate-chain (chain 40204)
  contracts: CitrateMemberSBT (owner-minted, subHash), coop MembershipSBT + KYCRegistry,
             ValidatorRegistry (ed25519 key -> stake, active set <= 100),
             TEEAttestationRegistry (device attestation pattern)
  node:      registry_sync (reads activeSet() at S(E)) -> VrfProposerSelector (membership)
             -> DagStore admission (VRF + ed25519) -> GhostDAG ordering
             -> FinalityGadget committee_for(height) -> CheckpointManager quorum
```

## 2. Entry points

### 2.1 ValidatorRegistry (`contracts/src/ValidatorRegistry.sol`)

| Entry point | Caller | Effect |
|---|---|---|
| `registerValidator(pubkey, sig)` payable | anyone with `msg.value >= minStake` | binds an ed25519 key to `msg.sender`; proof of key control is an ed25519 signature over an EIP-712 style digest through the 0x0120 precompile; may evict the smallest incumbent when the set is full (25% margin, churn cap 5 per epoch) |
| `increaseStake`, `initiateUnbond`, `withdraw`, `claimRewards`, `claimBounty` | staker / reporter | bond accounting; every exit escrows and stays slashable for `UNBOND + EVIDENCE` epochs |
| `submitEquivocation(pubkey, height, hA, sigA, hB, sigB)` | anyone except the staker | permissionless 100% slash, permanent ban of key and staker address |
| `slash(pubkey, tier, evidence)` | `slasher` | 5% / 20% tiers |
| `creditReward(pubkey, amount)` payable | `rewardMinter` (execution system address) | reward ring, per-epoch emission cap |
| `queueParam` / `executeParam` / `queueSlasher` / `executeSlasher` | `governance` | 2-day timelock, 50% max step, absolute bounds |
| `activeSet()` view | node `registry_sync` | sorted keys and effective stakes, 1/3 fixpoint clamp per key |

### 2.2 Node consensus (`core/consensus`, `node/src`)

| Entry point | Role |
|---|---|
| `node/src/registry_sync.rs` `RegistrySync::sync_for_snapshot` | at `S(E) = E x 1000 - 200` reads `activeSet()` and `minStake()` by a simulated call against the executor state, persists the snapshot, installs it in the selector keyed by `S(E)` |
| `core/consensus/src/vrf.rs` `is_eligible_proposer` | eligibility = membership in the governing snapshot with stake >= minStake (integer only); no per-slot lottery |
| `core/consensus/src/vrf.rs` `verify_vrf_with_block_signature_at` | ECVRF-P256 math plus an ed25519 signature over the block payload; legacy 32-byte proofs are refused at every height by `VrfProposerSelector::production()` |
| `core/consensus/src/checkpoint_gadget.rs` `FinalityGadget::committee_for(height)` | committee from the epoch snapshot, seed `committee_epoch_seed(genesis_hash, snapshot)` |
| `core/consensus/src/checkpoint.rs` `CommitteeSelector::select_weighted` | stake-weighted sampling without replacement, per seat `SHA-256(domain, seed, height, seat)` |
| `core/consensus/src/checkpoint.rs` `quorum_stake` / `finalize_checkpoint` | quorum is `floor(2 x total/3) + 1` of committee stake, committee >= 4 |

### 2.3 SBT and identity contracts

| Contract | Entry points | Notes |
|---|---|---|
| `contracts/src/core_membership/CitrateMemberSBT.sol` | `mintMember`, `renewTerm`, `quarantine`, `unquarantine`, `revoke`, `setKycVerified` (all `onlyOwner`) | one token per `subHash`; transfer blocked in `_update`; `subHash`, wallet and term are public, including in `tokenURI` |
| `contracts/src/coop/MembershipSBT.sol` | `mint`, `expel` (registrar) | one seat per `KYCRegistry.identityOf(account)`; worker-majority rule; soulbound by reverting transfer functions |
| `contracts/src/KYCRegistry.sol` | `setVerified`, `setVerifiedWithIdentity`, `revoke` (updater role) | address-keyed verified flag plus an identity tag |
| `contracts/src/TEEAttestationRegistry.sol` | device attestation | pattern for the device-scoped attestor (02 section 2.2) |

### 2.4 citrate-identity attestation path

| Entry point | Role |
|---|---|
| `src/verify-routes.ts` `/verify/consent`, `/verify/evidence`, `/verify/complete` | capture session (browser-bound token): consent, identity ciphertext, document and liveness evidence; `complete` runs the engine when the inference service is configured |
| `src/kyc-engine.ts` `VerificationEngine.runCase` | decrypt with the per-case DEK, analyzers, screening, three-tier decision, biometric destruction, HMAC-signed decision event |
| `src/kyc-routes.ts` `POST /kyc/webhook` | verifies the decision signature and writes the KYC claim |
| `src/config.ts` `findAccount().claims()` | exports `kyc_status`, `kyc_verified_at`, `kyc_expires_at` to relying parties |

There is no attestation signing key, no credential, no commitment, and no on-chain writer.
Every trust decision downstream of the engine rests on the OIDC claim and the operator
of the registry contracts.

## 3. State

| Component | State that matters to the invariants |
|---|---|
| ValidatorRegistry | `_validators[pubkey]` (staker, bondedStake, escrow, vested/ripe rewards, admissionMinStake, status), `pubkeyOfStaker`, `slashedPubkey`, `slashedStaker`, `_activeSet` (<= 100), `usedEquivocation`, governance params and pending queue |
| Node selector | per-snapshot sets `history[S(E)] = {stakes, min_stake}`; durable reward snapshot per epoch (retention 12 epochs) |
| Finality | pending checkpoints, durable signed-vote record (one hash per height per key), certificates, reorg floor, safety stop |
| CitrateMemberSBT | `_members[tokenId]` (subHash, term, quarantined, revoked, kycVerified), `_tokenIdPlusOneBySub` |
| Identity service | KYC cases (sealed identity, evidence with tiers and destroy-after), decisions with `expiresAt = verifiedAt + 365 days`, claim store |

## 4. Trust boundaries

| Boundary | Today | Target (02 section 2.2, 3.2) |
|---|---|---|
| Person to attestor | OIDC login plus KYC capture; decision by the in-house engine or a human reviewer | unchanged, plus dedup index and renewal continuity before signing (A-1) |
| Attestor to chain | none; an owner key mints `CitrateMemberSBT` and sets `kycVerified` | attestor commits `C = H(secret, attrs, attestor, expiry)` batches to AttestorRegistry within its scope and per-epoch cap |
| Member to SBT | owner-minted, identified by `subHash` | permissionless mint by ZK proof of `C in tree(R)`, `C` not revoked, nullifier `N = H(secret, "citrate-sbt")` |
| SBT to consensus weight | none; weight is bonded stake per ed25519 key, 1/3 cap per key | weight per tokenId `w(K) = attest(K) x f(stake)`, institutions in a capped pool |
| Node keys to identity | ed25519 key bound to a staker address; the P-256 VRF key is carried inside each proof and bound to nothing (CRY-M2) | validator ed25519, VRF P-256 and BLS aggregation keys bound to exactly one live tokenId, BLS with proof of possession |
| Committee randomness | `committee_epoch_seed(genesis_hash, epoch)`: public in advance; safe only while the set fits the committee | unbiasable beacon, private VRF self-selection per checkpoint step |
| Governance | `Governable` address on the registry; owner key on the SBT | SbtGovernor (SPEC-S1 T1-5), attestor add/remove by governance |

## 5. Invariant map (what each module must uphold, and the gap)

| INV | Statement (short) | Current code | Gap the spec must close | Spec |
|---|---|---|---|---|
| INV-W1 | weight > 0 only with a non-revocation proof no older than d | weight = stake; no attestation input | add `attest(K)` gate with proof age | T2-2 |
| INV-W2 | 1 <= w(K) <= 2 for eligible K, independent of node count | per-key stake, no upper bound per person, one key per staker address but any number of addresses | weight keyed by tokenId; `f` clamped to [1, 2] | T2-2 |
| INV-W3 | for each beneficial owner O, `W_owner(O) = min(fleet(N_O), 2 x S_O, cap x W_total)`, N_O and S_O summed over every institution O owns (owner ruling on P1-4); `fleet(N) = min(N, 100 + 10 x isqrt(N - 100))` (owner 2026-11-30 05:20Z, Q12) | none | integer `isqrt`, Q16.16, aggregation per owner | T2-2 |
| INV-W4 | per beneficial owner <= cap(n_inst) x W_total; pool <= 25%; no redistribution; caps on individual weight only (Q11), n_inst = institutions with a live node (Q13), owner 2026-11-30 05:20Z | 1/3 fixpoint clamp per key (redistributes by shrinking the total) | per-owner caps, pool scaling without redistribution | T2-2 |
| INV-W5 | a natural person's individual weight <= 2 | not modelled | employer devices count to the employer | T2-2 |
| INV-W6 | each SBT is bound as staff operator to at most one institution (P1-4) | not modelled | the registry refuses a second staff binding | T2-2 |
| INV-F2 | holder stake gives no weight; self-stake only through `f` | registry stake is the weight | weight independent of holder-tier stake | T2-2 |
| INV-I1 | chain holds only hiding commitments, roots, nullifiers, tokens | `subHash` (a hash of an identifier) and wallet published by CitrateMemberSBT and KYCRegistry events | MemberSBT v2 stores none of these | T2-3 |
| INV-I2 | at most one live SBT per nullifier | one token per `subHash` (owner-asserted) | nullifier set | T2-3 |
| INV-I3 | a used nullifier is never reusable | n/a | monotone nullifier set | T2-3 |
| INV-I4 | attestor acts only in scope; removal stops new attestations | one implicit attestor (owner key) | scope bitmap, governed removal | T2-3 |
| INV-I5 | mints per attestor per epoch <= cap; payout needs a fresh non-revocation proof | none | per-epoch counters, payout predicate | T2-3 |
| INV-I6 | SBT non-transferable | `_update` blocks transfers (CitrateMemberSBT); transfer functions revert (coop) | keep | T2-3 |
| INV-I7 | revocation reaches weight within d | revoke burns the token at once; no link to weight | bounded revocation latency | T2-3, T2-2 |
| INV-I8 | one attestor's minted share capped for attestor-governance votes | n/a | counters per attestor | T2-3 (with T1-5) |
| INV-C1 | per-step VRF self-selection from beacon and capped weights; full set below 10 x C | per-epoch seed from genesis hash, stake-weighted draw per height | per-step selection, beacon | T2-4 |
| INV-C2 | no conflicting finality while every committee has < 1/3 faulty weight, quorum > 2/3 of expected committee weight | proven for a fixed committee in `CheckpointFinalitySafety` | per-step committees; the `_committees` config is the must-fail baseline | T2-4 |
| INV-C3 | equivocation proof leads to slashing | `submitEquivocation` for block votes; checkpoint votes are a different domain | evidence for both domains, keyed by tokenId | T2-4 |
| INV-C4 | every aggregation key registered with a proof of possession | no BLS keys | PoP predicate at registration | T2-4 |
| INV-C5 | each VRF and validator key bound to exactly one live tokenId | VRF key unbound (CRY-M2) | registry binding | T2-4 |
| INV-C6 | quorum on active weight; 24 missed steps leave the eligible set | none | liveness counter | T2-4 |
| INV-S2, INV-S4 | genesis buckets sum to MAX_SUPPLY; nonce floor above every earlier nonce | genesis builder is ECON/GEN work | init-only checks on generated values | T2-6 |

## 6. Spec-to-code anchors for the conformance tests (T1-7, C1-2)

- Epoch geometry: `ValidatorRegistry.EPOCH = 1000`, `SNAPSHOT_LAG = 200` equal
  `node/src/registry_sync.rs` `EPOCH`, `SNAPSHOT_LAG`. The TOK1B epoch is one hour (02
  section 3.2), so registry v2 changes this geometry in both places at once.
- The node consumes `activeSet()` effective stakes byte-for-byte; registry v2 weights must be
  computed identically by contract and node (gate g4-registry). The Q16.16 `f` and the
  integer `isqrt` in IdentityWeight are written so the same integer steps exist in Solidity
  and Rust.
- Finality conformance already exists in `core/consensus/tests/finality_tla_conformance.rs`
  (action names and constants checked against `CheckpointFinalitySafety`). CommitteeFinality
  reuses its action names where the protocol step is the same.

## 7. Model drift noted for T2-4

The header of `specs/tla/consensus/CheckpointFinalitySafety.tla` says committees are seeded
by each candidate block's VRF output. The code (`committee_for` and `select_weighted`)
draws one committee per checkpoint height from the epoch seed, so siblings at one height see
the same committee. The `_committees` configuration remains the right must-fail baseline for
the TOK1B design (per-step self-selection with a varying committee), and CommitteeFinality
closes it by fixing one committee per (epoch, step) for every candidate.

## 8. Assumptions carried into the specs

| Ref | Assumption | Where it enters |
|---|---|---|
| A-1 | one person holds at most one live credential | IdentityWeight takes `owner(K)` as a function (each tokenId has one person); AttestorRegistry proves one SBT per nullifier, not per person |
| A-2 | faulty weight on every sampled committee < 1/3 | CommitteeFinality takes it as a hypothesis on each (epoch, step) committee |
| A-3 | employer hardware declared correctly | IdentityWeight counts employer devices to the institution by a declared map |
| ZK | proof soundness | AttestorRegistry abstracts the proof as a predicate over the commitment and revocation sets |

## 9. Consumers of validator, SBT and genesis values (crosswalk X3, X5, X7)

Every reader below breaks or silently misreads when registry v2 (C1-1), MemberSBT v2
(I3-3) or the new genesis (GEN-S1) changes a selector, a tuple layout, a key or an
address. Paths in citrate-core are at origin/main of 2026-11-30.

| Consumer | Repo and path | Reads or writes | Interface |
|---|---|---|---|
| Node snapshot sync | chain `node/src/registry_sync.rs` | `activeSet()` 0xfd4665ae, `minStake()`, EPOCH 1000, SNAPSHOT_LAG 200, durable snapshot codec v2 | X7 |
| Node registry address and activation | chain `node/src/main.rs` (`genesis::resolve_validator_registry`, `CITRATE_VALIDATOR_REGISTRY`) | registry address and activation height from the genesis profile | X2, X7 |
| Proposer eligibility | chain `core/consensus/src/vrf.rs` | per-snapshot stakes, `min_stake` | X7 |
| Checkpoint committee | chain `core/consensus/src/checkpoint_gadget.rs`, `checkpoint.rs` | epoch snapshot set, genesis hash in the seed and the vote message | X3, X7 |
| Block rewards | chain `core/execution` reward policy (`registry_sync` builds it) | `priorityFeeShareBps`, `rewardMinter`, `blockSubsidy`, proposer to staker map | X1, X7 |
| Membership bond | chain `contracts/src/core_membership/MemberBond.sol`, `MembershipStakeVault.sol` | the bond clone calls `registerValidator`; vault grants | X7, X8 |
| Economics constants | chain `core/economics/src/r1007.rs` | SBT and registry references in the r1007 economy | X1 |
| Grant and activation status | core `src-tauri/src/grant_status.rs` | `pubkeyOfStaker(address)`, `stakeOf(bytes32)`, `MemberBond.isKycVerified()`, a 32,000 SALT activation threshold | X1, X5, X7 |
| Validator activation | core `src-tauri/src/validator.rs`, `validator_activation.rs`, `node.rs` | `registerValidator(bytes32,bytes)` digest reconstruction (REGISTER_TYPEHASH, nonce), `validatorInfo` tuple order, 32,000 SALT principal | X7 |
| Earnings | core `src-tauri/src/earnings.rs` | registry reward views | X7, X9 |
| SBT art and agent SBTs | core `src-tauri/src/sbt_art.rs`, `agent_sbt.rs` | `CitrateMemberSBT.tokenURI`, `OrganizationSBT.isActive(uint256)` | X5 |
| Transaction decoder | core `kit/src/txdecode.rs` | selector table including `registerValidator(bytes32,bytes)` | X7 |
| Address book and profile | core `src-tauri/addresses/40204.json`, `40204.canonical.json`, `src-tauri/network/profiles.json`, `src-tauri/src/addresses.rs`, `network_profile.rs`, `release/network-cut.json`, `src-tauri/abis/40204.system-abis.json` | every system-contract address, genesis hash, ABIs | X2, X3, X4 |
| Embedded node genesis | core `src-tauri/src/node_genesis.rs`, `kit/src/rpc.rs` | genesis hash checks | X3, X4 |
| App UI | core `src/onboarding/activateValidator.ts`, `src/shell/grantReads.ts`, `src/shell/chainTruth.ts`, `src/bridge/domains/membership.ts`, `src/bridge/domains/node.ts`, `src/setup/cards/money/validator.ts` | activation flow, grant reads, chain truth | X5, X7 |
