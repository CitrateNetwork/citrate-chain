---
title: "STARK soundness for precompile 0x0131: grinding-free derivation and the FRI batching patch"
created: 2026-12-08
branch: feat/b21-plonky3-vendor (patch, derivation); feat/b21-membership-air (AIR_MEMBERSHIP_V2 numbers, statement hash)
author: Larry Klosowski + Claude Opus 5.5
status: DRAFT for independent class-C review and the external pre-genesis audit (owner decision R3.10). Not runtime-proven on any chain.
chain: 40204 (TOK1B genesis only)
---

# STARK soundness for precompile 0x0131

This page is the one source for the soundness numbers of the proofs that precompile
0x0131 verifies. Other pages (the 0x0131 spec, the ADR addendum) link here instead of
restating them. The numbers are not typed in by hand: they are printed and asserted by
`crates/citrate-stark/tests/membership_security.rs`, and the table in section 5 is a copy of
that test's output at the commit named there.

## 1. Rules for counting

- **Grinding is not counted** (lead decision 1, 2026-12-08). The parameter set keeps a 20-bit
  query PoW and a 10-bit batch PoW as defence in depth, but every number here is computed with
  all grinding sites set to zero. Removing all proof-of-work would not lower any figure below.
- **Classical, proven**: Plonky3's `p3-security` calculator in the proven regimes. The unique-decoding
  regime (UDR) is unconditional. The list-decoding regime (LDR) uses the Johnson-bound
  correlated-agreement results the calculator cites (DKT26 Theorem 5.12, and the
  mutual-correlated-agreement result of ePrint 2026/2056); both are recent and are in the
  external audit scope. We report both regimes and claim the better one, as the calculator does.
- **Quantum, conservative**: every round-by-round error term is halved (a quadratic speed-up
  for finding a bad Fiat-Shamir challenge), and the commitment-collision term is charged at
  digest_bits / 3 (the BHT collision bound) instead of digest_bits / 2.
- **Floors**: proven classical >= 128 bits and quantum >= 100 bits, both without grinding.
  The statement hash (leaf, node, nullifier) is a separate, statement-level bound (section 6).

## 2. Why the upstream batching fell short

The polynomial commitment scheme (PCS) opens k (function, point) pairs: every committed column at
each of its opening points (trace at zeta and zeta*g, quotient chunks, the hiding random
codewords). It proves them all with one FRI instance on the batched DEEP quotient

    Q(x) = sum_j c_j * (f_j(z_j) - f_j(x)) / (z_j - x).

Upstream Plonky3 (`TwoAdicFriPcs::open`) takes `c_j = alpha^j` for one challenge `alpha`. Then
`alpha -> Q` is a parameterized curve of degree k - 1, and the proximity-gap bound for curves
([BCI+20] Theorem 1.5; the Johnson-regime bound DKT26 Theorem 5.12 as `p3-security` evaluates it)
is

    Pr_alpha[ Q is delta-close to RS but the q_j have no correlated agreement ]  <=  (k - 1) * C_m / |K|,

with K = KoalaBear^8 (|K| ~ 2^247), C_m = 8 n (m + 1/2)^3 / (3 rho_minus), n the LDE domain size and
m the Johnson proximity parameter. For the membership AIR, k = 538, so log2(k - 1) = 9.07 bits are
lost: the batch-combination term was 193.5 bits without the batch PoW (k = 712 for
AIR_MEMBERSHIP_V2 would lose 9.5), below the 200 bits a
100-bit quantum floor needs. Raising queries or the blowup does not move it (it is a field-size
term), and widening the AIR makes it worse.

## 3. The fix: independent coefficients (patch 0001)

`third_party/plonky3/patches/0001-fri-independent-batching-coefficients.patch` changes the
PCS to draw one independent coefficient per (function, point) pair:

    c_0 = 1,   c_1 .. c_{k-1}  uniform in K, independent.

Then `Q` is a uniform point of the affine space `q_0 + span(q_1, .., q_{k-1})`, and correlated
agreement over affine spaces holds with the error of a single line ([BCI+20] Theorem 1.6; as we
read it, its proof reduces the affine-space statement to the line statement, see the open point
below):

    Pr_c[ Q is delta-close to RS but no correlated agreement ]  <=  C_m / |K|.

This is the k = 2 value of the same formula: the factor (k - 1) is gone, and the term no longer
depends on the AIR width. Patch 0002 adds `BatchCoefficients::Independent` to the calculator,
which charges exactly that.

Transcript and implementation facts the derivation relies on (each is checked in code):

1. **Order.** The coefficients are drawn after every claimed evaluation `f_j(z_j)` is absorbed and
   after the batch grind, as one fixed-length step whose length k - 1 is fixed by the claim shape
   (`PcsShape::pattern`), so the transcript seed covers it. Test:
   `vendored_stack.rs::fri_batches_openings_with_independent_coefficients`.
2. **No reuse.** One ladder runs across commitments, matrices, points and columns *and across
   heights*, so no coefficient is shared between two pairs (upstream restarts the powers of
   `alpha` at every height). The verifier rejects a coefficient count that differs from the
   claim count (`FriError::BatchCoefficientCountMismatch`) instead of indexing past it.
3. **Sampling.** Each coefficient is sampled as 8 base-field elements by the same codec upstream
   used for `alpha` (`ExtensionFieldCodec` over `FieldToFieldCodec`, guarded by
   `assert_challenge_security`), from a SHA3-384 duplex sponge seeded with the 0x0131 domain tag.
   In the random-oracle model the k - 1 draws are independent and uniform up to the codec's
   statistical distance, which is the same per-element distance the upstream `alpha` had.
4. **Roll-in.** Lower-height reduced openings are rolled into FRI with powers of the fold
   challenge `beta`; that is the low-degree-test term and is unchanged.

**For the external auditor (open point):** we use the Johnson-regime line bound at the
calculator's m (DKT26) through the BCI+20 affine-space reduction. BCI+20 states Theorem 1.6 for
its own line bound; please confirm that the reduction carries over to the DKT26 bound at the same
radius, as we assume. If it does not, the fallback is the unique-decoding regime (section 5),
which is below the floor, so this point is blocking for the quantum claim.

**Cost.** The prover computes one row-wise dot product per (matrix, point) instead of one per
matrix; the verifier's per-query work is unchanged (it already did one combination per point).
The transcript draws k - 1 more extension elements (711 for AIR_MEMBERSHIP_V2). Proof size is
unchanged. Measured on build host 1 (DO-Regular vCPU, single-threaded verify, release, 5 proofs
each, both with the patch): AIR_MEMBERSHIP_V1 verify 54 to 109 ms, AIR_MEMBERSHIP_V2 53 to 72 ms;
the precompile gas schedule is re-measured on the 0x0131 PR.

## 4. What does not change

The AIR, the trace and quotient commitments, the DEEP step, FRI folding and queries, and the
Merkle commitments are upstream code at rev 0d803737. Proofs are not compatible with upstream
Plonky3 (the transcript differs), which is intended: 0x0131 accepts only this protocol, under its
own domain tag.

## 5. Numbers (grinding not counted)

AIR_MEMBERSHIP_V2 at height 512 (hiding doubles it to 1024), parameter set
KB8-K384-SHA3_384-R8-Q140-QP20-BP10-A2-IB, k = 712 batched functions, 384 constraints of degree
at most 3. Output of `cargo test --release -p citrate-stark --test membership_security -- --nocapture`
on build host 1, 2026-12-08, with patches 0001 + 0002:

| Term (bits) | Proven UDR | Proven LDR (Johnson) | Conjectured |
|---|---|---|---|
| air-composition | 238.4 | 227.9 | 238.4 |
| deep-ali | 233.8 | 223.3 | 233.8 |
| low-degree-test (query / commit) | 116.2 | 202.6 | 416.4 / 234.0 |
| batch-combination | 234.0 | **202.6** | 234.0 |
| commitment-collision | 192.0 | 192.0 | 192.0 |
| **classical** | 116.2 | **192.0** | 192.0 |
| **quantum** (terms / 2, collision 384 / 3) | 58.1 | **101.3** | 116.9 |

Claimed: 192 bits classical proven and 101.3 bits quantum, both in the Johnson regime, without
grinding. The quantum figure is bound by the low-degree-test and batch-combination terms
(202.6 / 2); the margin over the 100-bit floor is 1.3 bits. The unconditional UDR figures are lower
(116.2 classical, 58.1 quantum) and are not claimed. For reference, AIR_MEMBERSHIP_V1 (retired id 1,
k = 538) gave the same LDR figures with the patch (192.0 / 101.3) and 193.5 bits on the batch term
without it.

Proof size (AIR_MEMBERSHIP_V2, production parameters, 5 proofs): 612 to 627 KB (V1: 559 to 572 KB),
under the 960 KiB TOK1B transaction cap and the 1 MiB verifier decode cap.

## 6. Statement hash (AIR_MEMBERSHIP_V2)

The proof system figures above say nothing about the hash the statement is written in. AIR id 1
used Poseidon2-16 truncated to 8 limbs (about 248 bits), so a leaf collision (two secrets, one
leaf: two nullifiers per scope, a double mint) cost about 2^124 classically and about 2^83 under
the BHT rule (digest bits / 3). Lead decision 2 retired id 1 before genesis.

AIR id 2 writes the statement in a sponge over Poseidon2-24 (KoalaBear, canonical constants):
rate 12, capacity 12, digest 12 limbs (about 372 bits). Each hash type t starts from
`IV_t = (0^12 || DOM_t, LEN_t, 0^10)` and absorbs fixed-length 12-limb blocks into the rate:

| Type | DOM_t | LEN_t | Blocks |
|---|---|---|---|
| leaf | "LEAF" 0x4C454146 | 12 | s |
| node | "NODE" 0x4E4F4445 | 24 | left, right |
| nullifier | "NULL" 0x4E554C4C | 23 | s, (scope(11) || 0) |

**Domain separation.** A 12-limb node has 24 limbs of data, which fill a width-24 permutation, so
a tag cannot sit beside the data in one permutation (the open question in the handoff). The sponge
puts every tag in the capacity, which data never writes: blocks enter the rate only, and the
capacity after the first permutation is permutation output, not a prover-chosen value. Sponges
with distinct capacity IVs are independent in the ideal-permutation model, and each type's input
length is fixed by its tag (and recorded in the IV), so no padding rule is needed. The AIR pins
every capacity lane of every first block (constraints C4, C5, C9) and the capacity carry into
every second block (C6, C10); `tests/membership_proofs.rs` refuses a node or leaf hashed under
another type's IV and a child absorbed into a capacity lane. A wider single permutation
(Poseidon2-32, tag in lanes 24..32) was the alternative; it was not chosen because it widens the
trace to about 356 columns (proof about 950 KB, against the 960 KiB transaction cap).

**Generic bounds.** With a 372-bit capacity and a 372-bit digest, the sponge's
indifferentiability bound (about 2^186 classical, capacity / 2) covers collisions and preimages
alike; collisions cost about 2^124 under the BHT rule (372 / 3). The double-mint path is therefore at about 124 quantum bits, above the 100-bit floor;
the end-to-end quantum figure is min(101.3, 124) = 101.3, set by the proof system.

**Trace cost.** Nodes and nullifiers take two permutation rows each: 43 used rows of the 512 the
hiding budget already requires, so the height (and the FRI terms) are unchanged.

## References

- [BCI+20] Ben-Sasson, Carmon, Ishai, Kopparty, Saraf. Proximity Gaps for Reed-Solomon Codes. FOCS 2020, ePrint 2020/654. Theorem 1.5 (lines, curves), Theorem 1.6 (affine spaces).
- DKT26, as cited by `third_party/plonky3/security/src/assumption.rs` (Johnson-bound line MCA at an explicit m).
- ePrint 2026/2056 (mutual correlated agreement), as cited by `p3-security`'s list-decoding regime.
- ePrint 2024/1037 (Haböck, Al Kindi): zero knowledge for STARKs (hiding budget).
