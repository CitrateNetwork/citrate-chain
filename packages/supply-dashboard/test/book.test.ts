import { test } from "node:test";
import assert from "node:assert/strict";
import canonical from "../src/canonical.json" with { type: "json" };
import fixtureBook from "./fixture-book.json" with { type: "json" };
import { loadBook } from "../src/book.ts";
import { loadEconomics } from "../src/economics.ts";

const econ = loadEconomics(canonical);
const b = () => JSON.parse(JSON.stringify(fixtureBook));

test("the fixture book loads and is marked fixture", () => {
  const book = loadBook(fixtureBook, econ);
  assert.equal(book.status, "fixture");
  assert.equal(book.chainId, econ.chainId);
  assert.ok(Object.values(book.holders).every((a) => a.startsWith("0xf1c7")), "fixture addresses are visibly fake");
});

test("books: wrong chain id, duplicate holders, missing buckets, bad status and case are refused", () => {
  const wrongChain = b();
  wrongChain.chainId = wrongChain.chainId + 1;
  assert.throws(() => loadBook(wrongChain, econ), /chain id/);
  const dup = b();
  dup.holders.RESERVE_C = dup.holders.RESERVE_B;
  assert.throws(() => loadBook(dup, econ), /distinct/);
  const missing = b();
  delete missing.holders.TREASURY;
  assert.throws(() => loadBook(missing, econ), /TREASURY/);
  const extra = b();
  extra.holders.OTHER = "0xf1c7000000000000000000000000000000000009";
  assert.throws(() => loadBook(extra, econ), /unknown/);
  const status = b();
  status.status = "final";
  assert.throws(() => loadBook(status, econ), /status/);
  const upper = b();
  upper.burner = upper.burner.toUpperCase().replace("0X", "0x");
  assert.throws(() => loadBook(upper, econ), /lowercase/);
});

test("a rehearsal or ceremony book must name its genesis hash", () => {
  const r = b();
  r.status = "ceremony";
  assert.throws(() => loadBook(r, econ), /genesis hash/);
  r.genesisHash = "0x" + "ab".repeat(32);
  assert.equal(loadBook(r, econ).status, "ceremony");
});
