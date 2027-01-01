import { test } from "node:test";
import assert from "node:assert/strict";
import canonical from "../src/canonical.json" with { type: "json" };
import fixtureBook from "./fixture-book.json" with { type: "json" };
import { loadBook } from "../src/book.ts";
import { BUCKET_IDS, loadEconomics } from "../src/economics.ts";
import { readClock, readSupplySnapshot } from "../src/adapter.ts";
import { buildSupplyView, formatSalt } from "../src/view.ts";
import { renderSupplyDashboard } from "../src/render.ts";
import { FixtureChain, MEMBER_A, release } from "./fixture-chain.ts";

const econ = loadEconomics(canonical);
const book = loadBook(fixtureBook, econ);

async function fixtureView() {
  const chain = new FixtureChain(econ, book, econ.secondsPerYear);
  chain.mine(econ.secondsPerMonth, [release(book.holders.EMISSION_POOL, MEMBER_A, econ.beta.perMonthGrains)]);
  const t = chain.transport();
  const snapshot = await readSupplySnapshot(t, book, econ, { allowFixture: true, baseFeeBurned: chain.baseFeeBurned() });
  const clock = await readClock(t, econ);
  return buildSupplyView({ econ, book, snapshot, clock, t0: null });
}

test("formatSalt is exact (no rounding) and groups thousands", () => {
  assert.equal(formatSalt(econ.maxSupplyGrains, econ.decimals), "1,000,000,000");
  assert.equal(formatSalt(econ.grantGrains / 1000n, econ.decimals), "0.2");
  assert.equal(formatSalt(1n, econ.decimals), "0." + "0".repeat(econ.decimals - 1) + "1");
});

test("the view is plain JSON with a format tag, decimal-string amounts and sources", async () => {
  const v = await fixtureView();
  const round = JSON.parse(JSON.stringify(v));
  assert.equal(round.format, "tok1b-supply-view/1");
  assert.equal(round.book.status, "fixture");
  assert.equal(round.circulating.grains, econ.beta.perMonthGrains.toString());
  assert.deepEqual(round.buckets.map((b: { id: string }) => b.id), [...BUCKET_IDS]);
  for (const b of round.buckets) assert.ok(b.source && b.genesisSource, b.id);
});

test("the page shows a fixture banner, neutral bucket ids and no price or holder-benefit copy", async () => {
  const html = renderSupplyDashboard(await fixtureView());
  assert.match(html, /Fixture data, not chain state/);
  for (const id of BUCKET_IDS) assert.ok(html.includes(`>${id}<`), id);
  assert.ok(!html.includes("\u2014"), "no em-dash");
  for (const w of [/price/i, /\$/, /USD/, /valuation/i, /return/i, /profit/i, /yield/i]) assert.doesNotMatch(html, w);
});

test("the page escapes every text it prints", async () => {
  const v = await fixtureView();
  const evil = { ...v, book: { ...v.book, note: "<script>alert(1)</script>" } };
  const html = renderSupplyDashboard(evil);
  assert.ok(!html.includes("<script>"));
  assert.ok(html.includes("&lt;script&gt;"));
});

test("the page has no banner for a ceremony book", async () => {
  const v = await fixtureView();
  const html = renderSupplyDashboard({ ...v, book: { ...v.book, status: "ceremony" } });
  assert.doesNotMatch(html, /Fixture data/);
});
