---
created: 2026-11-30
branch: tok1b/i3-1-membership-verifier
author: Larry Klosowski
status: proposed
planset: tok1b-mainnet
work-package: TOK1B-I3-1
invariants: INV-I1, INV-I2, INV-I3, INV-I4, INV-I7, INV-W1
---

# I3-1: membership circuit (reused) and verifier contract

## 1. What is reused, exactly

The membership circuit is **Semaphore v4, reused unchanged**. No Citrate circuit is written.
Citrate adds only a Solidity wrapper (`CitrateMembershipVerifier`) around the unmodified
Semaphore Groth16 verifier, plus forge tests.

| Item | Value |
|---|---|
| Upstream repo | https://github.com/semaphore-protocol/semaphore |
| Release vendored | tag `v4.14.5`, commit `dbab5553c486a09d5e1042e5271e3316224cc176` (2026-10-17) |
| Circuit | `packages/circuits/src/semaphore.circom` sha256 `d67fbae4504476569c03ce7beb23bacf4c4ebb9cbd8f49888f57ed14b288e486`; deps `@zk-kit/binary-merkle-root.circom@2.0.0` (npm integrity `sha512-YaOmt1tq9mGwuQmk6ijlNbBRT71dxZciyuGOaNyL4eyosOeQbiM3u0WFDWbaHaKonpYupDn2Z5gUDHy0dtH0uQ==`), `circomlib@2.0.5` |
| npm `@semaphore-protocol/contracts@4.14.5` | integrity `sha512-IvdRfOvD9pKJa3oG3pC27tqEKckz7thOHECSoAlRpVKFNyUMKGlJNms5FFsKzKV5jKHbN0NiP3fxWUFxbeMycg==` |
| npm `@semaphore-protocol/circuits@4.14.5` | integrity `sha512-bwuzpq13PrIWZka/Wnmv4an36TOafEp2ayEYUDB1ZR1f/jEwyysJaj/siTLsiNur3mVRydeBqGyCvJHk4x66tg==` |
| npm `@semaphore-protocol/proof@4.14.5` (prover) | integrity `sha512-orwvmeq4m1xFROTZpBHsfRteW0/c0RbVA3rLeN21IeX8XW/jLJDIgBWyZVsw/D/BR8t42NgFcOPmT07AqWay1A==`; uses `snarkjs@0.7.5` and artifacts version `4.13.0` |
| `verification-keys.json` (proof package, v4.14.5) | sha256 `d96ec60593b6fc2334f1f04e008e07425d5536d7777f6ac21d996fc80779b3c9` |

Vendored files (`contracts/src/identity/zk/vendor/semaphore-4.14.5/`, byte-identical to the tag;
`SHA256SUMS` in that directory, check with `shasum -a 256 -c SHA256SUMS`):

| File | sha256 |
|---|---|
| `base/SemaphoreVerifier.sol` | `d0ad3ab6a72fa2b0cfbe6655792dffd3c02142ffeae68dca62c8b24528d98f19` |
| `base/SemaphoreVerifierKeyPts.sol` | `ccbd2fc316a07be40ca1fa1b3475ee704b7d92d4f6922810d295fba83e92732b` |
| `base/Constants.sol` | `ca401dd3031f73cc0005f6238ff22f09a35888cef91d2b03c1d1253415cc5991` |
| `interfaces/ISemaphoreVerifier.sol` | `c73548f8d2133d544785909b68facd3d77434c15b9bde23ea95098c6c7c3ea7b` |
| `LICENSE` (MIT) | `cfcf88f57e7bdeeae0a02b1ed1c2e320b88ebfe527fd25b5237b7dc829c7620c` |

Semaphore.sol (groups, on-chain LeanIMT) is NOT vendored: the attestor registry (I2-2) holds roots.

## 2. Audit record, and the gap it leaves

| Version | Auditor | Report | Scope |
|---|---|---|---|
| v4.0.0 | PSE | https://semaphore.pse.dev/Semaphore_4.0.0_Audit.pdf (sha256 `1ba06a05c8735bb3fcd02bb3bf2c85563f12c1fe43cfd2f137e79f070cb27c47`, fetched 2026-11-30) | circuits, contracts, libraries |
| v3.0.0 | Veridise | https://semaphore.pse.dev/Semaphore_3.0.0_Audit.pdf | circuits, contracts |

**The audited v4.0.0 circuit had a critical bug the audit did not catch.** zk-kit
BinaryMerkleRoot 1.0.0 used each path bit as a selector without constraining it to 0 or 1, so a
proof could be made for a leaf that is not in the tree (disclosed by PSE 2025-07-01, reported as
found by OtterSec; zk-kit/zk-kit.circom#24, semaphore#999). The fix (BinaryMerkleRoot 2.0.0: one
`merkleProofIndex` split by `Num2Bits`) landed in Semaphore 4.13.0 (semaphore#1012) with new
production keys from a new phase-2 ceremony (semaphore#1037). Every v4.0.0 to v4.12.x key and
verifier is unsafe; this PR vendors v4.14.5, whose keys are the post-fix ones.

I found no published independent audit of the 4.13 delta (the BinaryMerkleRoot 2.0.0 change
and the new keys). So the reuse is "audited base plus an unaudited, small, public fix". This is
recorded as an AUD-S2 item: the internal audit (A2-x) and the external audit before mainnet
(A2-6) must cover `semaphore.circom` at the hash above with `binary-merkle-root@2.0.0`,
including a constraint-level check that `merkleProofIndex` and `merkleProofLength` are fully
constrained. The fuzz and wrong-root tests here do not prove circuit soundness.

## 3. Production artifacts (ceremony output) and their match to the verifier

Artifacts: `https://snark-artifacts.pse.dev/semaphore/4.13.0/semaphore-<depth>.{wasm,zkey}`,
from the PSE "Semaphore Binary Merkle Root Fix" phase-2 ceremony
(https://ceremony.pse.dev/projects/Semaphore%20Binary%20Merkle%20Root%20Fix; secondary sources
report over 302 contributions across the 32 circuits; I3-2 verifies the transcript itself).

Check run on 2026-11-30 (snarkjs 0.7.5, `zKey.exportVerificationKey` on each zkey): for every
depth 1..32 the delta and IC points equal the vendored `SemaphoreVerifierKeyPts` entry, and alpha,
beta and gamma equal the constants in `SemaphoreVerifier.sol`. **32 of 32 match.**

| Depth | wasm sha256 | zkey sha256 | vk = vendored verifier |
|---|---|---|---|
| 1 | 70289ef3bdfa86e97debdb227e76721b392f45b5e73d5e7136d93a04dce0dff9 | 471a978875f91411b21ba5a2fbea41df30ec45eb23e3ac045edf7f30a2846a08 | yes |
| 2 | 877a989a8881ff6651866cfa32088f60e4abcb02a26f2e995868dfabd7f9385b | 110e2d9de78730aa4f5c78c75017cfe4d769b4b7ce60f58484fb14733d7b0f35 | yes |
| 3 | 48e15502f710be0a623d573d472edeeaf918fd5eee0b2ca9b407c4e4f20d12f2 | c36653c42784df35a01f3d93415af9ad8292a540f8deb134a6a34a01752a89d3 | yes |
| 4 | ec0ed0ae7eb0264070b36a247cf4aad8157c5550f0731d3462019526e5e9ae4f | 90c94bad7ad97eeb9314750e443d84da783e38a21f55538d72b10d258064f6e6 | yes |
| 5 | 74ee373fc66bf81ca89de52602b555f16ef0e54c0e36e5b69c6e109d146acfb5 | a1431c24dc49e98d07d48e7bdacc002875bcb02a799d9156c6aa6bcbe0838926 | yes |
| 6 | 432293aa5c8e7d503148824ff17a8ad7318058a656af568837f30675d867827e | 24a7ef2c7f4c809a502e876cb3295535a73710ec7bc3827b5a15018e434a674a | yes |
| 7 | 3ba75768d5dfbee9d52b732b69eefb1725c8c356a3de9c2f2a71dbc401a0ea61 | d77851ee4bd496c6b5f70fbfa550f113a89bad972efd4c541267e566163d0600 | yes |
| 8 | 4edc07444a1d48d09014c963e315d3351b6e12838d83fcb1962071614b1c94b9 | d02521afe7133a97421244374d4bc005c1ebd7d7cf7c51e88b7e99fdaf183146 | yes |
| 9 | a75f9d92dc826629e3490596ec99055bbecc006050dee6bf8e81b99c9a54f16a | 0eae4df76414b885a2f0793740330de896ab13f07504f97c81b5fe92868ce90e | yes |
| 10 | 1e9e1e3ad9917164bc96c751e32fae724400b92063f5a2cfd22ca64674bf4f96 | f644af6753be9d48454d8f9bb74bf2e9a416dd7d1a704c3cf1d50e535969a19a | yes |
| 11 | 8261bedcadf797674ebf89fa3ed09e4cd37747bb77c8b21379f9d7c582ed8189 | 04d46b1be01a5ff56129318e64f3ec2c833277674a6cb787ca562893de2ec49d | yes |
| 12 | 3b7c0b34b00e5c87946d6e1689c05ce75f2dd93618ceb803dd369ff6ad65876e | 3beb3d676455cca9c7c66f34a6147f8ba213b1db1812e2c1be2c00f129477229 | yes |
| 13 | 517a55315564fc1622aee17df0ec4579aacf7f2c21753887016f728c9ce1596c | 54378ba8d31fff7c89857228cb9dc089e837f6c8b256ab0a1b8c8cdbdcf815f9 | yes |
| 14 | 7a525e7c179b16731de40f902563200480dce98d7015ddda634de5da344b9f6b | 2e85d8f4a841bc0d1e223316082d3f64c855ff52083a53278dae92f49b54ff9e | yes |
| 15 | d6c588754c6f1af9555cb14bbf01091116c7dbc605adc3cedd4ed644a5800c60 | 076f4d7e6e2484f4cd19226b5ef622f36f6de7a99e44570e4b29c9d4fb0dfca0 | yes |
| 16 | 06df31461d17db86897fc234f0e6e5f5e2f6add1b8c821b5c6ae75030b3e0d7c | 948763c7315a337b7722c0344a28af4be66fbbc618474d6dbe9036e799d1a3b5 | yes |
| 17 | c8a9fa66d491cc6a14daba40060d53659c99ca9d9b1277cc48c1a174cb5947c4 | 5c750bf1fdec2b1bb4b04f66a4e64c08215c9f3f862ffb3f35de511cc6417112 | yes |
| 18 | 70e2ac9d915265708742c4d8dbbe20662b22f701d9e78745c5bc2a0262093317 | ef278d79e103d6944be80428ad65acdef22bdd6fe32f95a8f0ed182e1b6601ce | yes |
| 19 | 18f939aca1233779a75c8bbfb69f0ffb6a146a88b2c1160cb9265f9357f1a706 | 7329ed1332c163788b36da10be73ac3eb004fbf1b8b308e1778cf815dd209e3b | yes |
| 20 | 6f71e55586929e520e76027ebe067daac8b41e2f4b8057313a5fd0304e1e44ee | 33f9a067a80c7daf90e085449073613a9559a1904dd40aeb6d603afb7988c2cc | yes |
| 21 | 5bb3cb390c6a62c7317c3004d7a8f3fab44bcc4d879d327ec1a26a9e983025b5 | f5c502f249c5b11d8f87889a3c8a42f9b6b6c30ac0d37629c389a15883191793 | yes |
| 22 | 79d95ebdac70924fff9c507911693cc5f5edc5330a96d86b2123b53f03b58642 | 2e5c4eec112cbaab97cb54897aa4640acce0b66a98d5a612840d794403dfdbd7 | yes |
| 23 | 53a29c9237badd0965a3d0e004dc727a455071ac48f4050c9febcc0a4708725d | 0cc98beaec499a27fb30d94316780ac61ec41e8c6fce4f79fe0af63ba3783621 | yes |
| 24 | 0ea5d513aaf0c340c5a2bbb1ed60ed6d5843ad162dabcab95dd35c9fb3960b1b | b02f7c575b5057adf85d2d15f2aa274fd3c964d4ec9f0184d032fec94513263a | yes |
| 25 | 2f1b63ecd98acf5b621144e7dceac3c1aaa0f71b58b0d7ac9dd51c9cb6e18143 | 61e799d74d3d2628dbf12ed8d50b46b050baf5130b88da36e3b516c7b8b6ce85 | yes |
| 26 | 29031da511ac66be34f4d215eb836d45961e6ada73676056d60342c78bfe7224 | 8c358355090cd238acdd0b519004d84012f8b98a3c017c1926d93be9a0e8d401 | yes |
| 27 | 6801d5e339e29ff88e886970c162dc75fd59edb5b22b970dafd9f8d7cc680954 | acac2a49f009661188f5374cc8e499ec717b3316e8dc8cce07fe6e0a1c076d37 | yes |
| 28 | d32b206277f6c4b64d73a7b0fa9317b3659b25cccb82ad54529f0049d5cb9622 | 639dce9a7cb1ad94eeb367ae8cbe72f3a2108198a3458917b266a352885e89ad | yes |
| 29 | 43b7015494de8af35e3f8f566fbdc2e21d6900d75fb9c63aa298f8629e466d91 | 9d29520b970b9e36df899a83d6ae22411db1c7478ace4ae73a0b7273eb19c11f | yes |
| 30 | f9f7ebeef01bd01dc5fc598afd51e7eea24657f75221a0ab0998d7773820d707 | a4668a81cd85fdbd160befafe9e764ad846704c9b32ba875c1e29da87df4e4b8 | yes |
| 31 | 8d26ceed0ee85cd427685a302a9346104a32dd7543cc354b77f8c19f5e9a670d | c36a97eff543ff8df8079f84f9ef38ae078d691aaf1295545b66edc47309ecac | yes |
| 32 | 528333d1247f585d33c5a40f46053fb7f8b1f5b8b8fa29118abfc47a60921dc5 | 2e5f7a9f880c337134ee4c7fc4e53573813b4c9c6ae46221c0b56e7992304650 | yes |

## 4. Citrate bindings (the only new logic)

Proof statement (unchanged Semaphore): knowledge of `secret` whose identity commitment
C = Poseidon(pubkey(secret)) is a leaf of the tree with root R; nullifier = Poseidon(hash(scope), secret).
Public inputs: `[R, nullifier, hash(message), hash(scope)]`, hash(x) = keccak256(x) >> 8.

`CitrateMembershipVerifier.verify(attestor, credScope, proof, message) returns (uint64 asOf)` checks:
1. depth in 1..32 (a vk exists);
2. `proof.scope == sbtScope = keccak256(abi.encode("citrate-sbt/v1", chainid))`, fixed at deploy, so
   one secret has one nullifier on this chain (INV-I2, INV-I3). The ADR (fed#718) said "fixed in the
   circuit"; with the circuit unchanged it is fixed in the verifier, which is equivalent for the
   on-chain check;
3. the attestor holds `credScope` (INV-I4) and the root is known for (attestor, credScope);
4. a replaced root is accepted only for `rootGrace` (<= 1 day; proposed 1 hour) after it was
   replaced, and the attestation is dated at the replacement time, not at "now";
5. the Groth16 proof, with `message` derived by the consumer: `mintMessage(consumer, to)` or
   `reproofMessage(consumer, tokenId, nonce)`, so a proof cannot be redirected to another wallet,
   token, contract or chain (T2-5 ProVerif front-running query).

The verifier is stateless. The nullifier set lives in AttestorRegistry.consumeMint (I2-2).

## 5. Deviation from planset 02 section 2.2 and ADR fed#718 (needs TOK-ID2 / lead sign-off)

Planset 02 sketches C = H(secret, attrs, attestor, expiry), a separate revocation tree with a
non-membership proof, and a `renewal_continuity` circuit. All three would be new circuit code.
With Semaphore reused unchanged:

| Planset element | Unchanged-Semaphore equivalent |
|---|---|
| C = H(secret, attrs, attestor, expiry) | C = Semaphore identity commitment (no attribute input at all, which is stricter for INV-I1). Attestor binding = which attestor's tree holds C. Expiry = the attestor removes the leaf at expiry. |
| "C not in the revocation tree" | Revocation sets C's leaf to 0 (LeanIMT update) and posts the new root. Membership in a root proves non-revocation as of the time that root stopped being current (`asOf`). The revocation list stays a public event log for audit, not a circuit input. |
| `renewal_continuity` circuit | Same holder secret means the same C. The attestor re-admits C after the holder signs a fresh challenge with the identity key (Semaphore v4 EdDSA-Poseidon signature, `@semaphore-protocol/identity` signMessage / verifySignature), checked off chain in citrate-identity. No circuit. A new secret means a new C, refused by I1-2 dedup. |
| N = H(secret, "citrate-sbt") | N = Poseidon(hash(sbtScope), secret) |

INV-I7 (revocation reaches weight within d): a root containing a revoked C has supersededAt <= the
revocation time, so any attestation from it has asOf <= the revocation time and lapses by
revocation + d (I3-8 sets attestedUntil = asOf + d).

## 6. Tests (forge, host 1)

`contracts/test/identity/zk/CitrateMembershipVerifier.t.sol`, 23 tests against REAL proofs from
the production depth-20 artifacts (`fixtures/SemaphoreFixtures.sol`, generated by
`fixtures/gen-semaphore-fixtures.mjs`, which refuses artifacts whose sha256 differs from the pins):
valid mint passes (verify gas about 240,000); a second member mints; reused nullifier and a fresh
proof by the same secret both revert `NullifierUsed`; unknown root, substituted root, another
attestor's root, expired replaced root all fail; a replaced root in grace is dated at replacement;
wrong scope field and a relabelled wrong-scope proof fail; out-of-scope or removed attestor fails;
front-running to another wallet, mint proof used as re-proof, other consumer all fail; depth 0/33,
wrong depth key, non-canonical nullifier (n + r), zero points, fuzzed point mutation and fuzzed
message all fail. Mutants (scope check, grace check, asOf dating, attestor scope check) each kill
at least one test.

Not covered here (follow-ups from ADR fed#718 section 5, chain lane): the REVM-vs-arkworks BN254
differential test and the 0x06-0x08 pin test in `core/execution` (Rust; X11 applies).

## 7. Crypto audit fed#753 follow-ups

- **A2K-04, A2-2b verification-key tripwire.** `contracts/test/identity/zk/VkPinTripwire.t.sol`
  pins sha256 of the 14 key words of every depth 1..32 of the vendored verifier
  (`fixtures/VkPins.sol`, generated by `fixtures/gen-vk-pins.py` from the upstream tags, asserted
  equal to v4.13.0), refuses all 64 earlier key sets (v4.0.0..v4.12.x ceremony keys and
  v4.13.0-beta dev keys), pins alpha/beta/gamma as PUSH32 immediates in the deployed verifier, and
  shows a REAL proof made with the v4.0.0 circuit and key is rejected (`fixtures/AuditFixtures.sol`,
  `gen-audit-fixtures.mjs`). Red evidence: the seeded v4.0.0 depth-20 key reverts `DeniedKey`, and
  flipping one bit of the vendored depth-20 key fails the suite with `PinMismatch(20, ...)`. Runs in
  the normal forge CI. A pin change needs a remediation-register row.
- **A2K-05, root 0.** Semaphore 4.14.5 does not range-check `merkleProofLength`; a length above the
  circuit depth yields a valid proof of root 0 for any secret (vector `OOR_ROOT_0`, which the vendored
  verifier accepts). `CitrateMembershipVerifier.verify` now refuses `merkleTreeRoot == 0` with
  `UnknownRoot(0)` itself, independent of the root source; red before the fix, green after. Depths
  outside 1..32 were already refused (`DepthNotSupported`). The vendored file is unchanged.
