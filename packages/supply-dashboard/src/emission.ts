// The TOK1B emission schedule as the dashboard projects it. It mirrors the node's one
// time-based rule (citrate-chain core/economics/src/tok1b_emission.rs, ECON-S1 E1-1, and
// tok1b_split.rs, E1-4; specs/tla/tok1b/EmissionClock.tla) so the calendar and the chain agree:
//   * clock = max(previous clock, median of the last W producer timestamps) (INV-E1, INV-E2);
//   * beta: a flat release per month from the beta start, until T0 or the maximum beta
//     duration (INV-E7), allocated by work-contribution tier (the tier table is chain data,
//     never a constant here);
//   * base: from T0 only; halving epoch k releases its generated amount evenly (INV-E1, E3);
//   * split: consensus = floor(base x consensus bps / 10,000), participation = the rest, and the
//     participation share stays UNPAID in the emission pool until its duties exist (INV-E6,
//     owner 2026-11-30 05:20Z Q16).
import { BPS, constantSource, type Economics, type Source } from "./economics.ts";

export interface Schedule {
  /** Beta start: the TOK1B block-0 timestamp (unix seconds). */
  readonly betaStart: bigint;
  /** Mainnet T0 (unix seconds), or null while unset (the beta). */
  readonly t0: bigint | null;
}

function checkedT0(s: Schedule): bigint | null {
  if (s.t0 !== null && s.t0 < s.betaStart) throw new Error("emission: T0 is before the beta start");
  return s.t0;
}

/** The clock after a block whose window holds the last W producer timestamps (its own included). */
export function advanceClock(prev: bigint, window: readonly bigint[], w: number): bigint {
  if (window.length !== w || w % 2 !== 1) throw new Error(`emission: clock window of ${window.length} (need ${w}, odd)`);
  const sorted = [...window].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const median = sorted[(w - 1) / 2] as bigint;
  return prev > median ? prev : median;
}

const min = (a: bigint, b: bigint) => (a < b ? a : b);
const sat = (a: bigint, b: bigint) => (a > b ? a - b : 0n);

/** Base release of halving epoch k: the generated table, then the floor epoch. */
export function epochAmount(e: Economics, k: number): bigint {
  return e.emission.epochScheduleGrains[k] ?? e.emission.floorEpochGrains;
}

/** Cumulative beta release at clock c. */
export function betaOwed(e: Economics, s: Schedule, c: bigint): bigint {
  const t0 = checkedT0(s);
  const end = t0 === null ? c : min(c, t0);
  const elapsed = min(sat(end, s.betaStart), e.beta.maxMonths * e.secondsPerMonth);
  return (e.beta.perMonthGrains * elapsed) / e.secondsPerMonth;
}

/** Cumulative base release at clock c: zero without T0; whole epochs plus the current one pro rata. */
export function baseOwed(e: Economics, s: Schedule, c: bigint): bigint {
  const t0 = checkedT0(s);
  if (t0 === null) return 0n;
  const d = sat(c, t0);
  const p = e.emission.halvingPeriodSecs;
  const k = d / p;
  const rem = d % p;
  let whole = 0n;
  const table = e.emission.epochScheduleGrains;
  for (let i = 0; BigInt(i) < k && i < table.length; i++) whole += table[i] as bigint;
  whole += e.emission.floorEpochGrains * sat(k, BigInt(table.length));
  return whole + (epochAmount(e, Number(k)) * rem) / p;
}

/** The INV-E6 split of one amount. */
export function split(e: Economics, total: bigint): { consensus: bigint; participation: bigint } {
  const consensus = (total * e.emission.consensusShareBps) / BPS;
  return { consensus, participation: total - consensus };
}

/** The halving epoch at clock c, or null before T0 / without T0. */
export function epochAt(e: Economics, s: Schedule, c: bigint): { epoch: number; startsAt: bigint; endsAt: bigint } | null {
  const t0 = checkedT0(s);
  if (t0 === null || c < t0) return null;
  const k = (c - t0) / e.emission.halvingPeriodSecs;
  return { epoch: Number(k), startsAt: t0 + k * e.emission.halvingPeriodSecs, endsAt: t0 + (k + 1n) * e.emission.halvingPeriodSecs };
}

export interface Halving {
  /** 1 for the first halving. */
  readonly index: number;
  /** Unix seconds on the emission clock, or null while T0 is unset. */
  readonly at: bigint | null;
  readonly offsetFromT0: bigint;
  /** Base release of the epoch that starts here. */
  readonly epochGrains: bigint;
  readonly source: Source;
}

/** The first `count` halvings: T0 + k x halving period on the emission clock. */
export function halvingDates(e: Economics, t0: bigint | null, count: number): Halving[] {
  const out: Halving[] = [];
  for (let k = 1; k <= count; k++) {
    const offset = BigInt(k) * e.emission.halvingPeriodSecs;
    out.push({
      index: k,
      at: t0 === null ? null : t0 + offset,
      offsetFromT0: offset,
      epochGrains: epochAmount(e, k),
      source: constantSource("config.emission.halving_period_months"),
    });
  }
  return out;
}

export interface CalendarRow {
  /** Month index from the beta start (1 = the first month). */
  readonly month: number;
  readonly from: bigint;
  readonly to: bigint;
  readonly betaGrains: bigint;
  readonly baseGrains: bigint;
  readonly consensusPaidGrains: bigint;
  /** The 40% participation share of the month: scheduled, held in the pool, not paid. */
  readonly participationHeldGrains: bigint;
  /** What leaves the emission pool this month (beta + consensus share). */
  readonly releasedGrains: bigint;
  readonly cumulativeReleasedGrains: bigint;
}

export interface EmissionCalendar {
  readonly betaStart: bigint;
  readonly t0: bigint | null;
  readonly rows: CalendarRow[];
  readonly halvings: Halving[];
  readonly sources: Source[];
}

/**
 * A monthly projection on the emission clock from the beta start. Releases are capped by the
 * emission pool's genesis amount (INV-E4). It is a schedule, not a reading: the chain's pool
 * balance is the reading.
 */
export function emissionCalendar(e: Economics, opts: Schedule & { months: number; halvings?: number }): EmissionCalendar {
  const s: Schedule = { betaStart: opts.betaStart, t0: opts.t0 };
  checkedT0(s);
  const rows: CalendarRow[] = [];
  let released = 0n;
  const pool = e.allocationGrains.EMISSION_POOL;
  for (let m = 1; m <= opts.months; m++) {
    const from = s.betaStart + BigInt(m - 1) * e.secondsPerMonth;
    const to = from + e.secondsPerMonth;
    const beta = betaOwed(e, s, to) - betaOwed(e, s, from);
    const base = baseOwed(e, s, to) - baseOwed(e, s, from);
    const { consensus } = split(e, base);
    const left = pool - released;
    const betaPaid = min(beta, left);
    const consensusPaid = min(consensus, left - betaPaid);
    released += betaPaid + consensusPaid;
    rows.push({
      month: m,
      from,
      to,
      betaGrains: betaPaid,
      baseGrains: base,
      consensusPaidGrains: consensusPaid,
      participationHeldGrains: base - consensusPaid,
      releasedGrains: betaPaid + consensusPaid,
      cumulativeReleasedGrains: released,
    });
  }
  return {
    betaStart: s.betaStart,
    t0: s.t0,
    rows,
    halvings: halvingDates(e, s.t0, opts.halvings ?? e.emission.epochScheduleGrains.length),
    sources: [
      constantSource("config.beta.release_salt_per_month"),
      constantSource("config.beta.duration_max_months"),
      constantSource("derived.emission_schedule"),
      constantSource("config.emission.floor_salt_per_year"),
      constantSource("config.emission.consensus_share_bps"),
      constantSource("config.emission.participation_share_bps"),
      constantSource("config.allocation.EMISSION_POOL"),
    ],
  };
}
