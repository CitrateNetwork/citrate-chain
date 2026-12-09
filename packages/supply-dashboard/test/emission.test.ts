import { test } from "node:test";
import assert from "node:assert/strict";
import canonical from "../src/canonical.json" with { type: "json" };
import { loadEconomics } from "../src/economics.ts";
import {
  advanceClock,
  baseOwed,
  betaOwed,
  emissionCalendar,
  epochAt,
  halvingDates,
  split,
} from "../src/emission.ts";

const econ = loadEconomics(canonical);
const M = econ.secondsPerMonth;
const P = econ.emission.halvingPeriodSecs;
const BETA_START = econ.secondsPerYear; // derived positive start
const T0 = BETA_START + econ.beta.maxMonths * M;

test("halving dates come from the clock origin T0 and the generated period", () => {
  const d = halvingDates(econ, T0, 4);
  assert.deepEqual(
    d.map((x) => x.at),
    [1n, 2n, 3n, 4n].map((k) => T0 + k * econ.emission.halvingPeriodMonths * M),
  );
  assert.equal(P, econ.emission.halvingPeriodMonths * M);
  assert.equal(d[0]?.source.ref, "canonical.json config.emission.halving_period_months");
});

test("the epoch flips exactly at T0 + period on the emission clock, not on block count", () => {
  const sched = { betaStart: BETA_START, t0: T0 };
  assert.equal(epochAt(econ, sched, T0 + P - 1n)?.epoch, 0);
  assert.equal(epochAt(econ, sched, T0 + P)?.epoch, 1);
  assert.equal(epochAt(econ, sched, T0 - 1n), null, "no base epoch before T0");
});

test("one producer with a far-future timestamp cannot move the clock past the halving", () => {
  const W = econ.emission.clockMedianWindow;
  const honest = Array.from({ length: W }, (_, i) => T0 + P - BigInt(W) + BigInt(i));
  const window = [...honest.slice(1), T0 + 10n * P]; // newest block lies far in the future
  const clock = advanceClock(T0 + P - BigInt(W), window, W);
  assert.ok(clock < T0 + P);
  assert.equal(epochAt(econ, { betaStart: BETA_START, t0: T0 }, clock)?.epoch, 0);
  assert.throws(() => advanceClock(0n, honest.slice(1), W), /window/);
  assert.equal(advanceClock(T0 + P, honest, W), T0 + P, "the clock never goes back");
});

test("base emission matches the generated schedule and the floor epochs", () => {
  const s = { betaStart: BETA_START, t0: T0 };
  let cum = 0n;
  econ.emission.epochScheduleGrains.forEach((g, k) => {
    cum += g;
    assert.equal(baseOwed(econ, s, T0 + BigInt(k + 1) * P), cum, `epoch ${k}`);
  });
  const n = BigInt(econ.emission.epochScheduleGrains.length);
  assert.equal(baseOwed(econ, s, T0 + (n + 1n) * P), cum + econ.emission.floorEpochGrains);
  // Cross-check with canonical.json's cumulative table (paper G.6).
  for (const row of canonical.derived.emission_schedule) {
    const at = T0 + BigInt(row.ends_after_years) * econ.secondsPerYear;
    assert.equal(baseOwed(econ, s, at), BigInt(row.cumulative_base_salt) * econ.grainsPerSalt);
  }
  assert.equal(baseOwed(econ, { betaStart: BETA_START, t0: null }, T0 + P), 0n, "nothing before mainnet");
});

test("beta releases are flat per month from the beta start until T0 or the maximum duration", () => {
  const noT0 = { betaStart: BETA_START, t0: null };
  assert.equal(betaOwed(econ, noT0, BETA_START - 1n), 0n);
  assert.equal(betaOwed(econ, noT0, BETA_START + M), econ.beta.perMonthGrains);
  assert.equal(betaOwed(econ, noT0, BETA_START + 2n * M), 2n * econ.beta.perMonthGrains);
  const cap = econ.beta.maxMonths * econ.beta.perMonthGrains;
  assert.equal(betaOwed(econ, noT0, BETA_START + (econ.beta.maxMonths + 3n) * M), cap);
  const earlyT0 = { betaStart: BETA_START, t0: BETA_START + econ.beta.minMonths * M };
  assert.equal(betaOwed(econ, earlyT0, earlyT0.t0 + 5n * M), econ.beta.minMonths * econ.beta.perMonthGrains);
});

test("60/40 split: the participation share is held unpaid in the pool", () => {
  const base = econ.emission.epochScheduleGrains[0]!;
  const s = split(econ, base);
  assert.equal(s.consensus + s.participation, base);
  assert.equal(s.consensus * 10_000n, base * econ.emission.consensusShareBps);
  const cal = emissionCalendar(econ, { betaStart: BETA_START, t0: T0, months: 30 });
  let cum = 0n;
  for (const row of cal.rows) {
    assert.equal(row.consensusPaidGrains + row.participationHeldGrains, row.baseGrains);
    assert.equal(row.releasedGrains, row.betaGrains + row.consensusPaidGrains, "held share never released");
    cum += row.releasedGrains;
    assert.equal(row.cumulativeReleasedGrains, cum, "held share never counted as released");
  }
  const firstBase = cal.rows.find((r) => r.baseGrains > 0n);
  assert.ok(firstBase && firstBase.participationHeldGrains > 0n);
});

test("calendar without T0 lists the halvings as offsets from T0, never as guessed dates", () => {
  const cal = emissionCalendar(econ, { betaStart: BETA_START, t0: null, months: 12 });
  assert.equal(cal.t0, null);
  assert.ok(cal.halvings.every((h) => h.at === null && h.offsetFromT0 > 0n));
  assert.equal(cal.rows.filter((r) => r.betaGrains > 0n).length, Number(econ.beta.maxMonths));
});
