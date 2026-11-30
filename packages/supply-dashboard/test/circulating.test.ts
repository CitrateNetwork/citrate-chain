import { test } from "node:test";
import assert from "node:assert/strict";
import canonical from "../src/canonical.json" with { type: "json" };
import fixtureBook from "./fixture-book.json" with { type: "json" };
import { loadBook } from "../src/book.ts";
import { BUCKET_IDS, loadEconomics } from "../src/economics.ts";
import { circulatingSupply } from "../src/circulating.ts";
import { snapshot } from "./snapshot.ts";

const econ = loadEconomics(canonical);
const book = loadBook(fixtureBook, econ);

test("the genesis fixture totals exactly 1e27 grains and nothing circulates", () => {
  const s = snapshot(econ, book);
  const total = BUCKET_IDS.reduce((a, id) => a + s.holders[id].grains, 0n);
  assert.equal(total, econ.maxSupplyGrains);
  assert.equal(total.toString(), "1" + "0".repeat(27));
  const r = circulatingSupply(s, econ);
  assert.equal(r.circulating.grains, 0n);
  assert.equal(r.totalSupply.grains, econ.maxSupplyGrains);
});

test("circulating supply excludes granted stake (INV-G1)", () => {
  const paid = econ.beta.perMonthGrains;
  const base = circulatingSupply(snapshot(econ, book, { out: { EMISSION_POOL: paid } }), econ);
  assert.equal(base.circulating.grains, paid);
  // Grants bind pool SALT to nodes inside the pool contract; nothing enters circulation.
  for (const n of [1n, 7n, 100n]) {
    const r = circulatingSupply(snapshot(econ, book, { out: { EMISSION_POOL: paid }, totalGranted: n * econ.grantGrains }), econ);
    assert.equal(r.circulating.grains, paid, `${n} grants`);
    assert.equal(r.nonCirculating.find((f) => f.id === "NODE_GRANT_POOL")?.grains, econ.allocationGrains.NODE_GRANT_POOL);
    assert.equal(r.memo.find((f) => f.id === "NODE_GRANT_POOL.totalGranted")?.grains, n * econ.grantGrains);
  }
});

test("member self-stake held by the pool contract still counts as circulating", () => {
  const paid = econ.beta.perMonthGrains;
  const own = econ.grantGrains;
  const r = circulatingSupply(
    snapshot(econ, book, { out: { EMISSION_POOL: paid }, in: { NODE_GRANT_POOL: own }, totalSelfStake: own, totalGranted: econ.grantGrains }),
    econ,
  );
  assert.equal(r.circulating.grains, paid);
  assert.equal(r.nonCirculating.find((f) => f.id === "NODE_GRANT_POOL")?.grains, econ.allocationGrains.NODE_GRANT_POOL);
});

test("burned SALT leaves total and circulating supply", () => {
  const paid = econ.beta.perMonthGrains;
  const viaBurner = econ.grantGrains;
  const fee = econ.grantGrains / BigInt(econ.emission.clockMedianWindow);
  const r = circulatingSupply(snapshot(econ, book, { out: { EMISSION_POOL: paid }, burner: viaBurner, baseFee: fee }), econ);
  assert.equal(r.burned.grains, viaBurner + fee);
  assert.equal(r.totalSupply.grains, econ.maxSupplyGrains - viaBurner - fee);
  assert.equal(r.circulating.grains, paid - viaBurner - fee);
});

test("every bucket outside the pool is its holder balance, named by address and block", () => {
  const r = circulatingSupply(snapshot(econ, book), econ);
  assert.deepEqual(r.nonCirculating.map((f) => f.id), [...BUCKET_IDS]);
  for (const f of r.nonCirculating) {
    if (f.id === "NODE_GRANT_POOL") {
      assert.equal(f.source.kind, "derived");
      continue;
    }
    assert.equal(f.source.kind, "eth_getBalance", f.id);
    if (f.source.kind === "eth_getBalance") assert.equal(f.source.address, book.holders[f.id as (typeof BUCKET_IDS)[number]]);
  }
  assert.equal(r.memo.find((f) => f.id === "maxSupply")?.source.kind, "constant");
});

test("inconsistent reads are refused, not shown", () => {
  assert.throws(() => circulatingSupply(snapshot(econ, book, { totalGranted: econ.maxSupplyGrains }), econ), /NodeGrantPool/);
  assert.throws(() => circulatingSupply(snapshot(econ, book, { burner: 1n }), econ), /exceeds/);
});
