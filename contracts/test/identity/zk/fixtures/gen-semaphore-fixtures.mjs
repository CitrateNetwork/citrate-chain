// SPDX-License-Identifier: Apache-2.0
// TOK1B I3-1 / I3-8: generates contracts/test/identity/zk/fixtures/SemaphoreFixtures.sol and
// ReproofFixtures.sol (`reproof` argument), the real
// Groth16 proofs the forge tests verify against the vendored Semaphore v4.14.5 verifier.
//
// Test tooling only. It is not part of any Rust, node or contract build, and nothing in CI runs
// it (JS/circom tooling stays out of the node build, X11). Run it by hand from an empty scratch
// directory, never inside the repo:
//
//   npm i @semaphore-protocol/identity@4.14.5 @semaphore-protocol/group@4.14.5 \
//         @semaphore-protocol/proof@4.14.5 ethers@6
//   curl -O https://snark-artifacts.pse.dev/semaphore/4.13.0/semaphore-20.wasm
//   curl -O https://snark-artifacts.pse.dev/semaphore/4.13.0/semaphore-20.zkey
//   node <repo>/contracts/test/identity/zk/fixtures/gen-semaphore-fixtures.mjs > SemaphoreFixtures.sol
//
// The script refuses artifacts whose sha256 differs from the pins below (the production
// artifacts of the "Semaphore Binary Merkle Root Fix" ceremony; see docs/tok1b/I3-1_*.md).
// Groth16 proofs are randomised, so a rerun yields different proof points; the public inputs
// (roots, nullifiers, message and scope hashes) are deterministic.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { Identity } from "@semaphore-protocol/identity";
import { Group } from "@semaphore-protocol/group";
import { generateProof, verifyProof } from "@semaphore-protocol/proof";
import { AbiCoder, keccak256, toUtf8Bytes, getAddress } from "ethers";

const DEPTH = 20;
// sha256 pins of the depth-20 circuit wasm and proving file (I3-1 doc section 3).
const WASM_SHA256 = "6f71e55586929e520e76027ebe067daac8b41e2f4b8057313a5fd0304e1e44ee";
const PROVING_SHA256 = "33f9a067a80c7daf90e085449073613a9559a1904dd40aeb6d603afb7988c2cc";
const wasmFile = `semaphore-${DEPTH}.wasm`;
const provingFile = `semaphore-${DEPTH}.zkey`;
for (const [f, want] of [[wasmFile, WASM_SHA256], [provingFile, PROVING_SHA256]]) {
    const got = createHash("sha256").update(readFileSync(f)).digest("hex");
    if (got !== want) throw new Error(`${f}: sha256 ${got} != pinned ${want}`);
}
const artifacts = { wasm: wasmFile, zkey: provingFile };

// Must match CitrateMembershipVerifier and the test (forge default chain id 31337).
const CHAIN_ID = 31337n;
const CONSUMER = getAddress("0x000000000000000000000000000000000000c17a");
const ALICE = getAddress("0x00000000000000000000000000000000000a11ce");
const BOB = getAddress("0x0000000000000000000000000000000000000b0b");
const abi = AbiCoder.defaultAbiCoder();
const u = (h) => BigInt(h);
const scopeFor = (chainId) => u(keccak256(abi.encode(["string", "uint256"], ["citrate-sbt/v1", chainId])));
const MINT_TAG = keccak256(toUtf8Bytes("citrate-sbt/v1/mint"));
const REPROOF_TAG = keccak256(toUtf8Bytes("citrate-sbt/v1/reproof"));
const mintMsg = (to) => u(keccak256(abi.encode(["bytes32", "uint256", "address", "address"], [MINT_TAG, CHAIN_ID, CONSUMER, to])));
const reproofMsg = (tokenId, nonce) =>
    u(keccak256(abi.encode(["bytes32", "uint256", "address", "uint256", "uint256"], [REPROOF_TAG, CHAIN_ID, CONSUMER, tokenId, nonce])));

// Fixed test identities (never used outside tests).
const A = new Identity("tok1b-i3-1-fixture-member-a");
const B = new Identity("tok1b-i3-1-fixture-member-b");
const C = new Identity("tok1b-i3-1-fixture-member-c");
const D = new Identity("tok1b-i3-1-fixture-member-d");

const g1 = new Group([A.commitment, B.commitment, C.commitment]); // first posted root
const g2 = new Group([A.commitment, B.commitment, C.commitment, D.commitment]); // D added
const g3 = new Group([A.commitment, B.commitment, C.commitment, D.commitment]);
g3.removeMember(0); // A revoked: leaf set to 0 (revocation by removal, see the I3-1 doc)

const SCOPE = scopeFor(CHAIN_ID);
const WRONG_SCOPE = u(keccak256(toUtf8Bytes("not-citrate-sbt")));

async function prove(name, id, group, message, scope) {
    const p = await generateProof(id, group, message, scope, DEPTH, artifacts);
    if (!(await verifyProof(p))) throw new Error(`${name}: off-chain verify failed`);
    return { name, p };
}

// `node gen.mjs` -> SemaphoreFixtures.sol (I3-1); `node gen.mjs reproof` -> ReproofFixtures.sol (I3-8).
const REPROOF_SET = process.argv[2] === "reproof";
const LIB = REPROOF_SET ? "ReproofFixtures" : "SemaphoreFixtures";
const proofs = REPROOF_SET ? [
    await prove("REPROOF_A_T1_N1_R1", A, g1, reproofMsg(1n, 1n), SCOPE),
    await prove("REPROOF_A_T1_N1_R2", A, g2, reproofMsg(1n, 1n), SCOPE),
    await prove("REPROOF_A_T2_N0_R2", A, g2, reproofMsg(2n, 0n), SCOPE),
    await prove("REPROOF_B_T1_N0_R2", B, g2, reproofMsg(1n, 0n), SCOPE)
] : [
    await prove("MINT_A_ALICE", A, g1, mintMsg(ALICE), SCOPE),
    await prove("MINT_A_BOB", A, g1, mintMsg(BOB), SCOPE),
    await prove("MINT_B_BOB", B, g1, mintMsg(BOB), SCOPE),
    await prove("REPROOF_A_T1_N0_R2", A, g2, reproofMsg(1n, 0n), SCOPE),
    await prove("REPROOF_A_T1_N0_R1", A, g1, reproofMsg(1n, 0n), SCOPE),
    await prove("MINT_A_ALICE_WRONG_SCOPE", A, g1, mintMsg(ALICE), WRONG_SCOPE)
];

const out = [];
out.push("// SPDX-License-Identifier: Apache-2.0");
out.push("// GENERATED by gen-semaphore-fixtures.mjs (TOK1B I3-1). Do not edit by hand.");
out.push("// Real Groth16 proofs from the Semaphore 4.13.0 production artifacts, depth " + DEPTH + ".");
out.push("pragma solidity ^0.8.26;");
out.push("");
out.push(`library ${LIB} {`);
out.push(`    uint256 internal constant DEPTH = ${DEPTH};`);
out.push(`    address internal constant CONSUMER = ${CONSUMER};`);
out.push(`    address internal constant ALICE = ${ALICE};`);
out.push(`    address internal constant BOB = ${BOB};`);
out.push(`    uint256 internal constant ROOT_1 = ${g1.root};`);
out.push(`    uint256 internal constant ROOT_2 = ${g2.root};`);
out.push(`    uint256 internal constant ROOT_3_A_REVOKED = ${g3.root};`);
out.push(`    uint256 internal constant WRONG_SCOPE = ${WRONG_SCOPE};`);
for (const { name, p } of proofs) {
    out.push("");
    out.push(`    function ${name}() internal pure returns (uint256 root, uint256 nullifier, uint256 scope, uint256 message, uint256[8] memory points) {`);
    out.push(`        root = ${p.merkleTreeRoot};`);
    out.push(`        nullifier = ${p.nullifier};`);
    out.push(`        scope = ${p.scope};`);
    out.push(`        message = ${p.message};`);
    out.push(`        points = [`);
    out.push(p.points.map((x) => `            uint256(${x})`).join(",\n"));
    out.push(`        ];`);
    out.push(`    }`);
}
out.push("}");
console.log(out.join("\n"));
process.exit(0);
