---
created: 2026-11-30
branch: spec/tok1b-c2-4-equivocation-slashing
author: Larry Klosowski
status: draft (design only; C2-5 build deferred)
---
# TOK1B C2-5: encrypted transaction submission against front-running (design note)

Planset 05 CONS-S2 C2-5: "Encrypted submission against front-running (design + build)", method
`sharp-edges`. White paper v0.4 Part H: "Transactions can be submitted encrypted so that no producer
can read them before they are ordered [designed]". This note is the design half only. Nothing here is
built, and nothing here changes node or chain behaviour.

## 1. Goal and the property to prove

A block producer or committee member must not learn a transaction's contents before the transaction's
position in the total order is fixed. Stated as an invariant for a future TLA+ module
(`EncryptedOrdering`, CONS-S2 extension of `CommitteeFinality`):

- INV-X1 (order before reveal): no honest party releases a decryption share for ciphertext `c`
  before a finalized checkpoint fixes `c`'s position.
- INV-X2 (no orphan reveal): a share released for `c` is never usable to decrypt a different
  ciphertext (shares bind the ciphertext hash, epoch key id, chain id and genesis hash).
- INV-X3 (liveness): once `c` is ordered, its plaintext is executed or `c` is dropped as
  undecryptable within `D` checkpoint steps, while fewer than the threshold of key holders is faulty.

## 2. Options

| Option | How | Fits Citrate | Main sharp edge |
|---|---|---|---|
| A. User commit-reveal | Commit `H(tx, salt)`, reveal after the commit is final | No new crypto | Two transactions per action; a user who does not reveal still occupies block space; the reveal itself can be front-run unless execution is bound to the commit slot |
| B. Threshold encryption to an epoch key | Users encrypt to a public key produced by a distributed key generation (DKG) among a decryption committee; members publish shares after ordering | Uses the BLS12-381 stack of C2-3 and the committee machinery of C2-2 | DKG per epoch; liveness depends on a threshold of share holders; colluding threshold can still read early |
| C. Timelock (identity-based) encryption to a future beacon round | Encrypt to round `r`; the beacon's unique signature for `r` is the decryption key | Needs a UNIQUE threshold BLS signature per round | Citrate's committee produces a multi-signature aggregate of individual keys (C2-3), which is not unique per round, so it cannot serve as the key without a threshold DKG anyway |

Recommendation for the owner: option B, with the decryption committee drawn per epoch from the same
eligible set as finality (C2-2), a threshold above two thirds of the committee's weight (the same
assumption A-2 that finality already rests on), and a CCA2-secure threshold scheme (TDH2-style, or a
Fujisaki-Okamoto transform) over BLS12-381 G1. Option A stays available as an opt-in fallback that
needs no protocol change.

PQ note (crosswalk X15, D-6): the epoch key is classical, like the BLS and VRF consensus keys. The
confidentiality it gives lasts only until ordering, after which the plaintext is public anyway, so a
later quantum adversary gains nothing from recorded ciphertexts.

## 3. Pipeline (option B)

1. Epoch `e` begins: the decryption committee runs a DKG; the epoch public key `PK_e` and its key id
   are posted on chain with a transcript every node can verify (each dealer's commitments).
2. A user submits an envelope: plaintext header (sender, nonce, fee cap, gas limit, chain id) plus
   ciphertext `c = Enc(PK_e, tx_body; AAD = chain id || genesis hash || key id || header hash)`.
3. Producers order envelopes like ordinary transactions. Fees are charged from the plaintext header,
   so an undecryptable envelope still pays for its space.
4. When a checkpoint that contains `c` finalizes, each committee member publishes a share for `c`
   signed with its validator key. A share before finality is equivocation-class misbehaviour and
   slashable through the C2-4 evidence path (two artefacts signed by one key that together prove the
   rule was broken).
5. Any node combines threshold-many verified shares, decrypts, checks that the body matches the
   header (sender, nonce, chain id), and executes it at its already fixed position. If shares do not
   arrive within `D` steps, or the body does not match, the envelope is dropped; its fee stays charged.

## 4. Sharp edges (sharp-edges review, ahead of any code)

- Malleability: a non-CCA2 scheme lets a producer maul `c` into a related ciphertext. Require CCA2
  and bind the header hash into the AAD.
- Replay across epochs and chains: shares and ciphertexts bind key id, chain id and genesis hash, or a
  share from one epoch decrypts another's traffic. This also covers the reroll (crosswalk X10).
- Metadata: sender, nonce, fee and size stay visible. That is enough to front-run some actions
  (a known arbitrage bot's nonce). Padding to fixed size classes reduces size leakage; nothing hides
  the sender without a separate mixing design, which is out of scope.
- Gas estimation: a producer cannot simulate an encrypted body. The gas limit in the header is
  binding; out-of-gas after decryption reverts as usual.
- Censorship: producers can drop envelopes they cannot read. Inclusion pressure comes from the
  weighted VRF lottery (C2-1) rotating producers; an inclusion-list rule is a later option.
- Key material: share secrets live in the node next to the BLS signing key. Zeroize on drop, never
  log, never put them in the RPC surface (zeroize-audit applies as for C2-3).
- Liveness coupling: if the decryption committee stalls, ordered envelopes are dropped after `D`,
  but ordinary transactions keep flowing. Finality never waits for decryption.
- Collusion: a threshold of colluding members can decrypt early. This is the same trust assumption
  as finality, stated once (A-2), not a new one.

## 5. Owner questions

1. Option B as the design for 0.6.0 beta, or ship option A only (no protocol change) and keep B for
   mainnet?
2. Drop window `D` and whether an undecryptable envelope's fee is burned or routed by FeeRouter.
3. Whether encrypted submission is opt-in per transaction (recommended) or required for some
   contract classes.

## 6. Work plan if approved

TLA+ `EncryptedOrdering` with negatives (share before finality; share not bound to the ciphertext;
no drop window), then the DKG and threshold scheme as a node module on the C2-3 BLS stack, the
envelope transaction type, and fuzz targets for envelope and share parsing (C2-6 pattern). A new
cryptographic dependency, if any, goes through an LQ X11 line first.
