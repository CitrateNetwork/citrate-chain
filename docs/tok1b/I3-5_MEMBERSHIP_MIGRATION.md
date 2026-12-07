---
created: 2026-11-30
branch: docs/tok1b-i3-5-member-migration
author: Larry Klosowski
status: proposed
planset: tok1b-mainnet (citrate-federation planset/tok1b-mainnet)
work-package: TOK1B-I3-5
invariants: INV-I1, INV-I2, INV-I3, INV-I6
depends-on: chain I2-2 AttestorRegistry (#521), chain I3-3 MemberSBT v2 (#530), chain I3-1 CitrateMembershipVerifier (#525), identity I1-2 dedup, core I3-4 proof generation
---

# I3-5: migration from CitrateMemberSBT and coop MembershipSBT to MemberSBT v2

## 1. Decision

Nothing is copied. On the TOK1B genesis (the 0.6.0 reroll) every member re-proves once and
mints a fresh MemberSBT v2 token. The only bridge between an old membership and a new one is
the person's own zero-knowledge membership proof against an attestor's commitment tree.

Reason: both legacy contracts store an identifier. `CitrateMemberSBT` stores
`subHash = keccak256(OIDC sub)` per token, publishes it in `MemberMinted` and `MemberRevoked`
events and in `tokenURI`; coop `MembershipSBT` stores a `KYCRegistry` identity tag per member
and emits it in `MemberAdmitted`. INV-I1 forbids any of these on chain. A snapshot of either
contract into block 0 would carry the identifiers, or the wallet-to-identifier links, into the
new chain. The genesis builder (GEN-S1) therefore imports no legacy membership state.

## 2. What exists today

| Contract | Where | Identity binding | Status and checks | Live |
|---|---|---|---|---|
| `CitrateMemberSBT` | `contracts/src/core_membership/` | `subHash` per token, one token per subHash ever | `isActive`, `isKycVerified`, quarantine, revoke (burn); owner-minted | r1007, address in `contracts/addresses/40204.json` |
| coop `MembershipSBT` (vendored) | `contracts/src/coop/` | `KYCRegistry.identityOf(account)` tag, one seat per tag | worker/investor class, AB 816 worker majority, expel | dormant ledger lineage |
| `KYCRegistry` | `contracts/src/KYCRegistry.sol` | address-keyed verified flag plus identity tag | updater role | r1007 |

## 3. What replaces them

| Legacy | MemberSBT v2 / AttestorRegistry |
|---|---|
| owner mints with `mintMember(to, subHash, term)` | anyone submits `mint(attestor, proof, to)` with a Semaphore v4 proof; the proof's message binds `to` (`verifier.mintMessage(memberSbtV2, to)`) |
| one token per `subHash`, ever | one token per nullifier, ever (`AttestorRegistry.isNullifierUsed`); one token per wallet |
| one seat per KYC identity tag | same nullifier rule; the person behind two legacy memberships gets ONE v2 token |
| `isActive(tokenId)` | `isActive(tokenId)` (same selector) = `isLive(tokenId)` |
| `isKycVerified(tokenId)` | no flag: a v2 token exists only behind a KYC-individual attestation; money out additionally needs a fresh re-proof (`attestedUntil`, I3-8) |
| term (`termStart`, `termEnd`, `renewTerm`) | no term on the token: the attestor revokes a lapsed credential (zeroes its leaf and posts a new root); `attestedUntil` = proof time + 30 days, refreshed by the I3-8 re-proof (TOK-ZK) |
| quarantine by the owner key | `suspend` by the slasher only (consensus misconduct; bound once); `unsuspend` by the slasher or governance |
| revoke (burn) by the owner key | no equivalent: governance holds no power over a token and nothing burns one (paper G.7). The attestor revokes the credential; the token lapses after d (`isAttested` false: no weight, no payouts, and no vote until it re-proves, owner 2026-11-30 05:20Z; `syncAttestation` moves it out of the live count) |
| revoked sub can never re-mint (v1 Q1) | the nullifier stays used for ever, so the same secret never mints a second token; the attestor's one-person gate (identity I1-2) refuses a fresh credential for the same person |
| token ids from 0 | token ids from 1 (0 means none in `memberOf`) |
| `tokenURI` with wallet and subHash attributes | `tokenURI` with the wallet emblem, token id and status only |
| worker / investor class (coop) | not on chain in v2 (see section 6, open question) |

## 4. Member flow at the reroll

1. Before the ceremony (N2-1), r1007 keeps running with v1; nothing on r1007 changes. At the
   reroll r1007 becomes a refusing profile (X4) and v1 is not deployed on the new chain.
2. The attestor (citrate-identity, I2-3) commits each verified person's Semaphore identity
   commitment to its AttestorRegistry tree. The commitment comes from the holder secret generated
   on the member's device (I3-4) and carries no attribute-derived value (INV-I1). A person who held both a v1
   token and a coop seat is one person record after dedup (I1-2) and gets one credential lineage.
3. The app (citrate-core, I3-4) builds the membership proof and submits `mint`, directly or
   through a relayer, to the member's custody wallet. A second wallet of the same person fails
   with `NullifierUsed`.
4. Grants and validator bindings follow the new token id: NodeGrantPool grants (X8) and
   ValidatorRegistry v2 key bindings (X7) are issued against v2 token ids, never against v1 ids
   or wallets. The r1007 `MemberBond` / `MembershipStakeVault` grants do not carry over.
5. No contract deadline: a member may re-prove at any time after genesis. Until then the
   member has no v2 token, no vote, no weight and no grant.

## 5. Consumer changes (0.6.0 lanes and chain)

| Consumer | Today | Change |
|---|---|---|
| L3-WP06 money cards, onboarding (`src/setup/cards/money/*`, `src/onboarding/*`, `src/bridge/domains/membership.ts`) | v1 reads and `/userinfo` | read `memberOf(wallet)`: tokenId 0 = not a member; status 1 with `attestedUntil < now` = re-verify; never show "member" for a pending tx |
| core `src-tauri/src/grant_status.rs` | `MemberBond.isKycVerified()`, `pubkeyOfStaker`, a SALT activation threshold literal | `MemberSBTv2.memberOf` / `isLive` plus X8 grant state; amounts from the supply-scale constant (X1) |
| core `src-tauri/src/sbt_art.rs` | v1 `tokenURI` | v2 `tokenURI` (same emblem generator, fewer attributes) |
| chain `MemberBond.sol`, `MembershipStakeVault.sol` | `sbt.isKycVerified(memberTokenId)` | retired with v1; NodeGrantPool (ECON-S2 E2-1) replaces the vault |
| chain `AgentSBT` member parent | `isActive(uint256)` on the parent | unchanged selector on v2 (`test_isActiveSelector_dropInForParentLinkage`) |
| chain deploy scripts `DeployCoreMembership`, `DeployGenesisMembership` | deploy v1 | GEN-S1 decides the TOK1B block-0 set; v2 and AttestorRegistry use `Genesis.MemberSBTv2`, `Genesis.AttestorRegistry` salts (X2) |
| address books (`contracts/addresses/40204.json`) | `CitrateMemberSBT` pin | X3: the new book from the TOK1B builder; no lane guesses an address |

## 6. Open questions (for the TOK1B lead, owner where marked)

1. [OWNER] Coop rail. The coop `MembershipSBT` encodes worker and investor classes and the
   AB 816 worker majority. v2 has no class. Proposal: if the coop rail ships on the TOK1B
   genesis, its next version keys a seat by a live v2 token id (`isLive`) instead of the
   `KYCRegistry` identity tag, and keeps the class in the coop contract. If it does not ship
   at 0.6.0, it stays out of block 0.
2. Successor contracts. Nullifiers live in AttestorRegistry, so a later MemberSBT v3 under the
   same registry and nullifier domain could not mint for existing members. A v3 therefore
   either takes over as the registry's minter and imports v2 token state by its own governed
   migration, or uses a new nullifier domain while v2's minter role is withdrawn first, so no
   person can hold a live v2 and a live v3 token at once. Decide before any v3 work.
3. Re-proof window. The contract sets no deadline; whether the app and governance announce one
   (for the electorate count at the first SbtGovernor proposals) is a product decision.

## 7. Evidence

Forge (host 1, forge 1.9.0, closure-scoped compile with the repository `foundry.toml`):
`contracts/test/identity/MemberMigration.t.sol`, 9 tests:

| Test | Shows |
|---|---|
| `test_control_v1MintStoresTheIdentifierHash` | positive control: the storage probe finds v1's subHash |
| `test_v1Holder_reprovesIntoV2_withoutTheIdentifier` | a v1 holder mints v2 by proof; neither v2 nor the registry writes the subHash |
| `test_personWithV1AndCoopSeat_getsOneV2Token` | one person, two legacy memberships, two wallets, two attestors: one v2 token |
| `test_statusMapping_v1IsActiveEqualsV2IsLive` | active and quarantined map one to one (quarantine to suspend); v1 revoke maps to a credential lapse on v2; ids re-key by wallet |
| `test_isActiveSelector_dropInForParentLinkage` | AgentSBT-style parents keep working |
| `test_v1OnlySurfaces_absentFromV2` and its control | `isKycVerified`, `tokenIdForSub`, `isSubBound`, `getMember`, `setKycVerified`, `renewTerm`, `mintMember`, `revoke` do not exist on v2 |
| `test_v2StartsEmpty_noImportPath` | no imported state at genesis |
| `test_suspendedInV2_cannotMintASecondToken` | v1 Q1 kept by the nullifier |

The I3-7 tripwire (`contracts/.semgrep/no-pii-storage.yml`) excludes exactly the three legacy
contracts above; removing their exclusions makes it fire 7 times. Once GEN-S1 drops them from
the TOK1B block-0 set and they are archived, the exclusions go.
