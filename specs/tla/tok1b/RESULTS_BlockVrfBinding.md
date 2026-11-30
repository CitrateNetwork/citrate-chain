---
created: 2026-11-30
branch: fix/tok1b-sec225-1-vrf-binding
author: Larry Klosowski
status: active
---
# BlockVrfBinding: TLC results

Module `specs/tla/tok1b/BlockVrfBinding.tla`. The TOK1B block VRF is checked under the
VRF key bound to the proposer's tokenId in ValidatorRegistryV2 (INV-C5). The block VRF
output is read by fork choice (`(blue_work, vrf_output, hash)`), so the property is that a
proposer has exactly one admissible output per alpha.

TLC 2.16 (tla2tools 1.7.1, jar sha256
d532ba31aafe17afba1130f92410d9257454ff7393d1eb2fe032f0c07f352da5), JDK 21.0.13.1,
`-deadlock` (the spec terminates when every block is proposed).

| cfg | expect | result | distinct states |
|---|---|---|---|
| BlockVrfBinding.cfg | pass | pass | 4,096 |
| BlockVrfBinding_unbound.negative.cfg | violated INV_VrfUnique | violated INV_VrfUnique | 4 |
| BlockVrfBinding_grind.negative.cfg | violated INV_NoGrind | violated INV_NoGrind | 35 |

Constants: Proposers {1, 2, 3}, Faulty {3}, Keys {1, 2, 3, 4}, Alphas {0, 1}, R = 8.

Unbound negative (BindKey = FALSE: the verifier takes the key from the block), trace:
1. Init: nothing proposed.
2. Faulty proposer 3 proves alpha 0 with key 1 (bound to proposer 1); the block is
   admitted with output 6, while its own bound key gives Vrf(3, 0) = 0.

Grind negative: proposer 3 gets two admitted blocks for one alpha with different outputs,
so it can choose the one that wins the tie-break.

Code counterpart: `VrfProposerSelector::verify_tok1b_vrf` (core/consensus/src/vrf.rs) uses
`bound_vrf_key(proposer, height)` and `ecvrf::verify_rfc9381`; tests
`tok1b_refuses_a_valid_proof_under_an_unbound_key` and
`tok1b_refuses_a_proposer_with_no_bound_key`.
