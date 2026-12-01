import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import canonical from "../src/canonical.json" with { type: "json" };
import { BUCKET_IDS, loadEconomics, type Economics } from "../src/economics.ts";
import { vestedAt } from "../src/vesting.ts";

const SRC = join(dirname(fileURLToPath(import.meta.url)), "..", "src");
const clone = (): Record<string, any> => JSON.parse(JSON.stringify(canonical));

test("allocation buckets sum to the max supply, exactly 1e27 grains", () => {
  const e = loadEconomics(canonical);
  let sum = 0n;
  for (const id of BUCKET_IDS) sum += e.allocationGrains[id];
  assert.equal(sum, e.maxSupplyGrains);
  assert.equal(e.maxSupplyGrains, BigInt(canonical.derived.max_supply_grains));
  // The pin the brief asks for: 1B SALT at 18 decimals.
  assert.equal(e.maxSupplyGrains.toString(), "1" + "0".repeat(27));
  assert.equal(e.source.sourceSha256, canonical.source_sha256);
});

test("every bucket is one of the seven neutral identifiers", () => {
  assert.deepEqual(Object.keys(canonical.config.allocation).sort(), [...BUCKET_IDS].sort());
});

// SALT SUPPLY SCALE (owner 2026-11-30): dividing the scale by 1,000 divides every derived amount
// by exactly 1,000, and the smallest live amount does not round to zero.
test("supply scale 1/1000: every derived amount scales exactly, none rounds to zero", () => {
  const one = loadEconomics(canonical);
  const milli = loadEconomics(canonical, { num: 1n, den: 1000n });
  const pairs = (e: Economics, start: bigint): Array<[string, bigint]> => [
    ["maxSupplyGrains", e.maxSupplyGrains],
    ...BUCKET_IDS.map((id): [string, bigint] => [`allocation.${id}`, e.allocationGrains[id]]),
    ...e.emission.epochScheduleGrains.map((g, i): [string, bigint] => [`emission.epoch${i}`, g]),
    ["emission.floorEpochGrains", e.emission.floorEpochGrains],
    ["beta.perMonthGrains", e.beta.perMonthGrains],
    ["beta.poolGrains", e.beta.poolGrains],
    ["beta.perIdentityCapGrains", e.beta.perIdentityCapGrains],
    ["grantGrains", e.grantGrains],
    ["vesting.atCliff", vestedAt(e, { start }, start + e.vesting.TEAM_VESTING.cliffMonths * e.secondsPerMonth)],
    ["vesting.halfway", vestedAt(e, { start }, start + (e.vesting.TEAM_VESTING.vestMonths / 2n) * e.secondsPerMonth)],
  ];
  const a = pairs(one, 0n);
  const b = pairs(milli, 0n);
  assert.equal(a.length, b.length);
  let smallest: bigint | null = null;
  for (let i = 0; i < a.length; i++) {
    const [name, full] = a[i]!;
    const [, scaled] = b[i]!;
    assert.ok(scaled > 0n, `${name} rounds to zero at 1/1000`);
    assert.equal(scaled * 1000n, full, `${name} is not exactly 1/1000`);
    if (smallest === null || scaled < smallest) smallest = scaled;
  }
  // The smallest live amount is the per-node grant; at 1/1000 it is still a positive grain count.
  assert.equal(smallest, milli.grantGrains);
});

test("a scale that does not divide an amount exactly is refused", () => {
  assert.throws(() => loadEconomics(canonical, { num: 1n, den: 10n ** 30n }), /not exact/);
});

test("a tampered allocation is refused", () => {
  const c = clone();
  // One basis point more for TREASURY, with a derived table that agrees, so only the sum is wrong.
  c.config.allocation.TREASURY += 1;
  c.derived.allocation_salt["allocation.TREASURY"] += c.config.supply.max_supply_salt / 10_000;
  assert.throws(() => loadEconomics(c), /sum/);
});

test("a derived table that disagrees with the config is refused", () => {
  const c = clone();
  c.derived.allocation_salt["allocation.RESERVE_B"] += 1;
  assert.throws(() => loadEconomics(c), /RESERVE_B/);
});

test("an emission schedule that disagrees with the halving rule is refused", () => {
  const c = clone();
  c.derived.emission_schedule[1].base_salt += 1;
  assert.throws(() => loadEconomics(c), /emission_schedule/);
});

// Tripwire: the package source never writes a SALT amount; all amounts come from canonical.json.
test("no SALT amount literal in src", () => {
  for (const f of readdirSync(SRC).filter((n) => n.endsWith(".ts"))) {
    const text = readFileSync(join(SRC, f), "utf8")
      .split("\n")
      .filter((l) => !l.trim().startsWith("//") && !l.trim().startsWith("*"))
      // Unit declarations (basis points, milliseconds) are not amounts; each is marked.
      .filter((l) => !/^(export )?const [A-Z_]+ = [\d_]+n?; \/\/ unit, not an amount$/.test(l.trim()))
      .join("\n");
    const hits = text.match(/\b\d[\d_]{3,}n?\b|\b\d+e\d+\b|10n\s*\*\*\s*\d+n/g) ?? [];
    assert.deepEqual(hits, [], `${f} carries numeric literals ${hits.join(", ")}`);
  }
});

test("no em-dash in src", () => {
  for (const f of readdirSync(SRC)) {
    assert.ok(!readFileSync(join(SRC, f), "utf8").includes("\u2014"), f);
  }
});
