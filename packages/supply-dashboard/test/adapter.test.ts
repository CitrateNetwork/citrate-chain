import { test } from "node:test";
import assert from "node:assert/strict";
import { keccak_256 } from "@noble/hashes/sha3";
import canonical from "../src/canonical.json" with { type: "json" };
import fixtureBook from "./fixture-book.json" with { type: "json" };
import { loadBook } from "../src/book.ts";
import { loadEconomics } from "../src/economics.ts";
import { readClock, readSupplySnapshot } from "../src/adapter.ts";
import { READ_METHODS, SELECTORS, httpTransport, readOnly } from "../src/rpc.ts";
import { FixtureChain, MEMBER_A, release } from "./fixture-chain.ts";

const econ = loadEconomics(canonical);
const book = loadBook(fixtureBook, econ);
const GENESIS_TS = econ.secondsPerYear;

test("pinned selectors are the keccak of the NodeGrantPool view signatures", () => {
  const sel = (s: string) => "0x" + Buffer.from(keccak_256(s)).subarray(0, 4).toString("hex");
  assert.equal(SELECTORS.totalGranted, sel("totalGranted()"));
  assert.equal(SELECTORS.totalSelfStake, sel("totalSelfStake()"));
});

test("the fixture book is marked and refused unless the caller allows fixtures", async () => {
  assert.equal(book.status, "fixture");
  const chain = new FixtureChain(econ, book, GENESIS_TS);
  await assert.rejects(readSupplySnapshot(chain.transport(), book, econ, { baseFeeBurned: chain.baseFeeBurned() }), /fixture/);
});

test("the node's chain id must equal the book's", async () => {
  const chain = new FixtureChain(econ, book, GENESIS_TS);
  const t = chain.transport();
  const lying = async (m: string, p: unknown[]) => (m === "eth_chainId" ? "0x1" : t(m, p));
  await assert.rejects(readSupplySnapshot(lying, book, econ, { allowFixture: true, baseFeeBurned: chain.baseFeeBurned() }), /chain id/);
});

test("the adapter only sends read methods, reads state at the head and checks the head", async () => {
  const chain = new FixtureChain(econ, book, GENESIS_TS);
  chain.mine(econ.secondsPerMonth, [release(book.holders.EMISSION_POOL, MEMBER_A, econ.beta.perMonthGrains)]);
  const seen: Array<[string, unknown[]]> = [];
  const t = chain.transport();
  const spy = async (m: string, p: unknown[]) => {
    seen.push([m, p]);
    return t(m, p);
  };
  const s = await readSupplySnapshot(spy, book, econ, { allowFixture: true, baseFeeBurned: chain.baseFeeBurned() });
  assert.equal(s.blockNumber, 1n);
  for (const [m] of seen) assert.ok(READ_METHODS.has(m), m);
  const heads = seen.filter(([m, p]) => m === "eth_getBlockByNumber" && p[0] === "latest");
  assert.equal(heads.length, 2, "head read before and after the state reads");
  const stateReads = seen.filter(([m]) => m !== "eth_getBlockByNumber" && m !== "eth_chainId");
  assert.ok(stateReads.length > 0 && stateReads.every(([, p]) => p[1] === "latest"));
});

test("a head that moves during the read is retried, then refused", async () => {
  const chain = new FixtureChain(econ, book, GENESIS_TS);
  const t = chain.transport();
  let moves = 1;
  const movingOnce = async (m: string, p: unknown[]) => {
    if (m === "eth_call" && moves > 0) {
      moves -= 1;
      chain.mine(1n);
    }
    return t(m, p);
  };
  // The first attempt sees the head move; the second is stable at the new head.
  const fee = () => ({ ...chain.baseFeeBurned(), throughBlock: 1n });
  const s = await readSupplySnapshot(movingOnce, book, econ, { allowFixture: true, baseFeeBurned: fee() });
  assert.equal(s.blockNumber, 1n);
  const always = async (m: string, p: unknown[]) => {
    if (m === "eth_call") chain.mine(1n);
    return t(m, p);
  };
  await assert.rejects(readSupplySnapshot(always, book, econ, { allowFixture: true, baseFeeBurned: fee(), attempts: 2 }), /moved/);
});

test("readOnly refuses any state-changing or signing method", async () => {
  const t = readOnly(async () => "0x0");
  for (const m of ["eth_sendRawTransaction", "eth_sendTransaction", "eth_sign", "personal_sign", "debug_setHead"]) {
    await assert.rejects(t(m, []), /read-only/);
  }
  assert.equal(await t("eth_chainId", []), "0x0");
});

test("without a base-fee figure the snapshot fails closed", async () => {
  const chain = new FixtureChain(econ, book, GENESIS_TS);
  await assert.rejects(readSupplySnapshot(chain.transport(), book, econ, { allowFixture: true }), /base fee/);
});

test("a base-fee figure from an indexer must cover the pinned block", async () => {
  const chain = new FixtureChain(econ, book, GENESIS_TS);
  chain.mine(1n);
  const baseFeeBurned = { grains: 0n, throughBlock: 0n, ref: "indexer test" };
  await assert.rejects(readSupplySnapshot(chain.transport(), book, econ, { allowFixture: true, baseFeeBurned }), /through block/);
  const ok = await readSupplySnapshot(chain.transport(), book, econ, {
    allowFixture: true,
    baseFeeBurned: { ...baseFeeBurned, throughBlock: 1n },
  });
  assert.equal(ok.baseFeeBurned.source.kind, "indexer");
});

test("readClock derives the median clock from the last W block timestamps and labels it", async () => {
  const chain = new FixtureChain(econ, book, GENESIS_TS);
  const W = econ.emission.clockMedianWindow;
  for (let i = 0; i < W + 2; i++) chain.mine(econ.emission.clockMedianWindow > 0 ? 1n : 0n);
  chain.mine(econ.secondsPerYear); // one far-future producer timestamp
  const c = await readClock(chain.transport(), econ);
  assert.equal(c.betaStart, GENESIS_TS);
  assert.ok(c.clock < chain.head.timestamp);
  assert.equal(c.source.kind, "derived");
});

test("httpTransport posts JSON-RPC 2.0 and surfaces RPC errors", async () => {
  const bodies: string[] = [];
  const fakeFetch = (async (_url: string, init: { body: string }) => {
    bodies.push(init.body);
    const req = JSON.parse(init.body);
    const payload = req.method === "eth_chainId" ? { jsonrpc: "2.0", id: req.id, result: "0x9d0c" } : { jsonrpc: "2.0", id: req.id, error: { code: -32601, message: "nope" } };
    return { ok: true, status: 200, json: async () => payload };
  }) as unknown as typeof fetch;
  const t = httpTransport("http://rpc.invalid", fakeFetch);
  assert.equal(await t("eth_chainId", []), "0x9d0c");
  await assert.rejects(t("eth_blockNumber", []), /nope/);
  assert.equal(JSON.parse(bodies[0]!).jsonrpc, "2.0");
});
