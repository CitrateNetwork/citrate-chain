import { test } from "node:test";
import assert from "node:assert/strict";
import canonical from "../src/canonical.json" with { type: "json" };
import { loadEconomics } from "../src/economics.ts";
import { lockedAt, vestedAt, vestingCalendar } from "../src/vesting.ts";

const econ = loadEconomics(canonical);
const M = econ.secondsPerMonth;
const V = econ.vesting.TEAM_VESTING;
const TOTAL = econ.allocationGrains.TEAM_VESTING;
const START = econ.secondsPerYear;

test("the cliff blocks every release before 12 months", () => {
  assert.equal(V.cliffMonths, 12n);
  for (const t of [START - 1n, START, START + M, START + V.cliffMonths * M - 1n]) {
    assert.equal(vestedAt(econ, { start: START }, t), 0n, `t=${t - START}`);
    assert.equal(lockedAt(econ, { start: START }, t), TOTAL);
  }
});

test("at the cliff the accrued 12 of 48 months vest, then linearly to the end", () => {
  assert.equal(V.vestMonths, 48n);
  const atCliff = vestedAt(econ, { start: START }, START + V.cliffMonths * M);
  assert.equal(atCliff, (TOTAL * V.cliffMonths) / V.vestMonths);
  assert.equal(vestedAt(econ, { start: START }, START + V.vestMonths * M), TOTAL);
  assert.equal(vestedAt(econ, { start: START }, START + 2n * V.vestMonths * M), TOTAL);
  assert.equal(lockedAt(econ, { start: START }, START + V.vestMonths * M), 0n);
});

test("the monthly calendar is monotone, starts locked and ends fully vested", () => {
  const cal = vestingCalendar(econ, { start: START });
  assert.equal(cal.rows.length, Number(V.vestMonths) + 1);
  assert.equal(cal.rows[0]?.vestedGrains, 0n);
  assert.equal(cal.rows.at(-1)?.lockedGrains, 0n);
  for (let i = 1; i < cal.rows.length; i++) {
    assert.ok(cal.rows[i]!.vestedGrains >= cal.rows[i - 1]!.vestedGrains);
    assert.equal(cal.rows[i]!.vestedGrains + cal.rows[i]!.lockedGrains, TOTAL);
  }
  assert.equal(cal.rows.find((r) => r.event === "cliff")?.month, Number(V.cliffMonths));
  assert.equal(cal.source.ref, "canonical.json config.vesting.TEAM_VESTING");
});
