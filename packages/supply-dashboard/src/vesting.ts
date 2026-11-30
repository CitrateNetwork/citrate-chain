// The TEAM_VESTING calendar (INV-V1: 4-year vest, 1-year cliff), from
// canonical.json config.vesting.TEAM_VESTING. Nothing vests before the cliff; at the cliff the
// months accrued since the start vest at once; after it, vesting is linear per second until the
// vest end. The start is chain data (the vesting contract's start, or the block-0 timestamp
// when the contract has no separate start); the calendar names which one it used.
import { constantSource, type Economics, type Source } from "./economics.ts";

export interface VestingTerms {
  /** Vest start, unix seconds. */
  readonly start: bigint;
  /** Grains under vesting; defaults to the TEAM_VESTING bucket. */
  readonly totalGrains?: bigint;
}

const total = (e: Economics, v: VestingTerms) => v.totalGrains ?? e.allocationGrains.TEAM_VESTING;

/** Grains vested at time t. */
export function vestedAt(e: Economics, v: VestingTerms, t: bigint): bigint {
  const { cliffMonths, vestMonths } = e.vesting.TEAM_VESTING;
  const cliff = v.start + cliffMonths * e.secondsPerMonth;
  if (t < cliff) return 0n;
  const span = vestMonths * e.secondsPerMonth;
  const elapsed = t - v.start;
  return elapsed >= span ? total(e, v) : (total(e, v) * elapsed) / span;
}

/** Grains still locked at time t. */
export function lockedAt(e: Economics, v: VestingTerms, t: bigint): bigint {
  return total(e, v) - vestedAt(e, v, t);
}

export interface VestingRow {
  readonly month: number;
  readonly at: bigint;
  readonly vestedGrains: bigint;
  readonly lockedGrains: bigint;
  readonly event: "start" | "locked" | "cliff" | "vest" | "end";
}

export interface VestingCalendar {
  readonly start: bigint;
  readonly totalGrains: bigint;
  readonly rows: VestingRow[];
  readonly source: Source;
}

/** One row per month from the start to the vest end. */
export function vestingCalendar(e: Economics, v: VestingTerms): VestingCalendar {
  const { cliffMonths, vestMonths } = e.vesting.TEAM_VESTING;
  const rows: VestingRow[] = [];
  for (let m = 0n; m <= vestMonths; m++) {
    const at = v.start + m * e.secondsPerMonth;
    const event = m === 0n ? "start" : m < cliffMonths ? "locked" : m === cliffMonths ? "cliff" : m === vestMonths ? "end" : "vest";
    rows.push({ month: Number(m), at, vestedGrains: vestedAt(e, v, at), lockedGrains: lockedAt(e, v, at), event });
  }
  return { start: v.start, totalGrains: total(e, v), rows, source: constantSource("config.vesting.TEAM_VESTING") };
}
