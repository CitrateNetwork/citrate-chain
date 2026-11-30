// The TOK1B economics the dashboard computes with, loaded from the generated
// economics/generated/canonical.json (citrate-chain, scripts/econ/econ_gen.py from
// economics/salt-economics.toml). Every SALT amount in this package comes from here; the
// package source writes none (SALT SUPPLY SCALE rule, owner 2026-11-30, and the tripwire in
// test/economics.test.ts).

/** The seven genesis buckets by neutral identifier (owner-approved names). Amounts only. */
export const BUCKET_IDS = [
  "EMISSION_POOL",
  "NODE_GRANT_POOL",
  "TEAM_VESTING",
  "TREASURY",
  "RESERVE_A",
  "RESERVE_B",
  "RESERVE_C",
] as const;
export type BucketId = (typeof BUCKET_IDS)[number];

/** The basis-point denominator. */
export const BPS = 10_000n; // unit, not an amount

/**
 * Supply scale applied to every amount: grains = SALT x 10^decimals x num / den. The unit scale
 * is the generated economics as is; tests use 1/1000 to prove no amount rounds to zero.
 */
export interface SupplyScale {
  readonly num: bigint;
  readonly den: bigint;
}
export const UNIT_SCALE: SupplyScale = { num: 1n, den: 1n };

/** Where a figure comes from. */
export type Source =
  | { kind: "constant"; ref: string }
  /** An account balance read at the node's executed head (`head` = that block, 0x number). */
  | { kind: "balance"; ref: string; address: string; head: string }
  /** A contract view call at the node's executed head. */
  | { kind: "call"; ref: string; address: string; method: string; head: string }
  /** A field of one block (by number). */
  | { kind: "block"; ref: string; block: string }
  | { kind: "indexer"; ref: string; throughBlock: string }
  | { kind: "derived"; ref: string; from: string[] };

export const CANONICAL_FILE = "economics/generated/canonical.json";
export const constantSource = (key: string): Source => ({ kind: "constant", ref: `canonical.json ${key}` });

export interface Economics {
  readonly source: { file: string; sourceSha256: string };
  readonly scale: SupplyScale;
  readonly decimals: number;
  /** Grains per SALT at this scale (10^decimals x num / den). */
  readonly grainsPerSalt: bigint;
  readonly chainId: bigint;
  readonly maxSupplyGrains: bigint;
  readonly allocationBps: Readonly<Record<BucketId, bigint>>;
  readonly allocationGrains: Readonly<Record<BucketId, bigint>>;
  readonly secondsPerMonth: bigint;
  readonly secondsPerYear: bigint;
  readonly emission: {
    /** Base release of each halving epoch from T0, the generated table (derived.emission_schedule). */
    readonly epochScheduleGrains: readonly bigint[];
    /** Release of every epoch after the table: floor_salt_per_year x years per epoch. */
    readonly floorEpochGrains: bigint;
    readonly halvingPeriodMonths: bigint;
    readonly halvingPeriodSecs: bigint;
    readonly consensusShareBps: bigint;
    readonly participationShareBps: bigint;
    /** Producer timestamps in the clock's median (odd). */
    readonly clockMedianWindow: number;
  };
  readonly beta: {
    readonly perMonthGrains: bigint;
    readonly minMonths: bigint;
    readonly maxMonths: bigint;
    readonly perIdentityCapBps: bigint;
    /** The fixed maximum beta release: per month x maximum months (the INV-E9 pool). */
    readonly poolGrains: bigint;
    readonly perIdentityCapGrains: bigint;
  };
  readonly vesting: { readonly TEAM_VESTING: { readonly cliffMonths: bigint; readonly vestMonths: bigint } };
  /** Granted node stake per eligible member (grant_pool.grant_salt). */
  readonly grantGrains: bigint;
}

class EconomicsError extends Error {}
const fail = (msg: string): never => {
  throw new EconomicsError(`canonical.json: ${msg}`);
};

const obj = (v: unknown, path: string): Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : fail(`${path} is not an object`);
const int = (v: unknown, path: string): bigint => {
  if (typeof v === "number" && Number.isSafeInteger(v) && v >= 0) return BigInt(v);
  if (typeof v === "string" && /^[0-9]+$/.test(v)) return BigInt(v);
  return fail(`${path} is not a non-negative integer`);
};

/** SALT to grains at `scale`, refusing any amount the scale does not divide exactly. */
export function saltToGrains(salt: bigint, decimals: number, scale: SupplyScale, what: string): bigint {
  const raw = salt * 10n ** BigInt(decimals) * scale.num;
  if (scale.den <= 0n || scale.num <= 0n) fail("scale must be positive");
  if (raw % scale.den !== 0n) fail(`${what}: scale ${scale.num}/${scale.den} is not exact`);
  return raw / scale.den;
}

/** Loads and checks canonical.json; throws on any shape or consistency error (fail closed). */
export function loadEconomics(json: unknown, scale: SupplyScale = UNIT_SCALE): Economics {
  const root = obj(json, "root");
  const cfg = obj(root.config, "config");
  const derived = obj(root.derived, "derived");
  const units = obj(cfg.units, "config.units");
  const decimals = Number(int(units.decimals, "config.units.decimals"));
  const g = (salt: bigint, what: string) => saltToGrains(salt, decimals, scale, what);

  const maxSalt = int(obj(cfg.supply, "config.supply").max_supply_salt, "config.supply.max_supply_salt");
  const maxSupplyGrains = g(maxSalt, "max supply");
  if (int(derived.max_supply_grains, "derived.max_supply_grains") !== saltToGrains(maxSalt, decimals, UNIT_SCALE, "max"))
    fail("derived.max_supply_grains disagrees with config.supply");

  const alloc = obj(cfg.allocation, "config.allocation");
  const allocSalt = obj(derived.allocation_salt, "derived.allocation_salt");
  const keys = Object.keys(alloc).sort();
  if (keys.join() !== [...BUCKET_IDS].sort().join()) fail(`config.allocation buckets ${keys.join()} are not the seven neutral ids`);
  const allocationBps = {} as Record<BucketId, bigint>;
  const allocationGrains = {} as Record<BucketId, bigint>;
  let bpsSum = 0n;
  let grainSum = 0n;
  for (const id of BUCKET_IDS) {
    const bps = int(alloc[id], `config.allocation.${id}`);
    const salt = int(allocSalt[`allocation.${id}`], `derived.allocation_salt.${id}`);
    if (salt * BPS !== maxSalt * bps) fail(`derived.allocation_salt ${id} disagrees with config.allocation`);
    allocationBps[id] = bps;
    allocationGrains[id] = g(salt, `allocation ${id}`);
    bpsSum += bps;
    grainSum += allocationGrains[id];
  }
  if (bpsSum !== BPS) fail(`config.allocation sum is ${bpsSum} bps, not ${BPS}`);
  if (grainSum !== maxSupplyGrains) fail("allocation grains sum differs from the max supply");

  const secondsPerMonth = int(units.seconds_per_month, "config.units.seconds_per_month");
  const secondsPerYear = int(units.seconds_per_year, "config.units.seconds_per_year");
  const monthsPerYear = secondsPerYear / secondsPerMonth;
  if (monthsPerYear * secondsPerMonth !== secondsPerYear) fail("seconds_per_year is not whole months");

  const em = obj(cfg.emission, "config.emission");
  const first = int(em.first_epoch_salt, "config.emission.first_epoch_salt");
  const floorPerYear = int(em.floor_salt_per_year, "config.emission.floor_salt_per_year");
  const halvingPeriodMonths = int(em.halving_period_months, "config.emission.halving_period_months");
  if (halvingPeriodMonths % monthsPerYear !== 0n) fail("halving period is not whole years");
  const yearsPerEpoch = halvingPeriodMonths / monthsPerYear;
  const floorEpochSalt = floorPerYear * yearsPerEpoch;
  const schedule = derived.emission_schedule;
  if (!Array.isArray(schedule) || schedule.length === 0) fail("derived.emission_schedule is empty");
  const epochScheduleGrains: bigint[] = [];
  (schedule as unknown[]).forEach((row, k) => {
    const r = obj(row, `derived.emission_schedule[${k}]`);
    const base = int(r.base_salt, `derived.emission_schedule[${k}].base_salt`);
    // The halving rule: first / 2^k, never below the floor epoch.
    const halved = first >> BigInt(k);
    const expect = halved > floorEpochSalt ? halved : floorEpochSalt;
    if (base !== expect) fail(`derived.emission_schedule[${k}].base_salt ${base} breaks the halving rule (${expect})`);
    epochScheduleGrains.push(g(base, `emission epoch ${k}`));
  });
  const consensusShareBps = int(em.consensus_share_bps, "config.emission.consensus_share_bps");
  const participationShareBps = int(em.participation_share_bps, "config.emission.participation_share_bps");
  if (consensusShareBps + participationShareBps !== BPS) fail("emission split does not sum to 100%");
  const clockMedianWindow = Number(int(em.clock_median_window, "config.emission.clock_median_window"));
  if (clockMedianWindow % 2 !== 1) fail("clock_median_window must be odd");

  const beta = obj(cfg.beta, "config.beta");
  const perMonthGrains = g(int(beta.release_salt_per_month, "config.beta.release_salt_per_month"), "beta release");
  const maxMonths = int(beta.duration_max_months, "config.beta.duration_max_months");
  const perIdentityCapBps = int(beta.per_identity_cap_bps, "config.beta.per_identity_cap_bps");
  const poolGrains = perMonthGrains * maxMonths;

  const vest = obj(obj(cfg.vesting, "config.vesting").TEAM_VESTING, "config.vesting.TEAM_VESTING");
  const cliffMonths = int(vest.cliff_months, "config.vesting.TEAM_VESTING.cliff_months");
  const vestMonths = int(vest.vest_months, "config.vesting.TEAM_VESTING.vest_months");
  if (cliffMonths > vestMonths || vestMonths === 0n) fail("vesting cliff after the vest end");

  return Object.freeze({
    source: { file: CANONICAL_FILE, sourceSha256: String(root.source_sha256 ?? fail("source_sha256 missing")) },
    scale,
    decimals,
    grainsPerSalt: g(1n, "one SALT"),
    chainId: int(obj(cfg.genesis, "config.genesis").chain_id, "config.genesis.chain_id"),
    maxSupplyGrains,
    allocationBps,
    allocationGrains,
    secondsPerMonth,
    secondsPerYear,
    emission: {
      epochScheduleGrains,
      floorEpochGrains: g(floorEpochSalt, "floor epoch"),
      halvingPeriodMonths,
      halvingPeriodSecs: halvingPeriodMonths * secondsPerMonth,
      consensusShareBps,
      participationShareBps,
      clockMedianWindow,
    },
    beta: {
      perMonthGrains,
      minMonths: int(beta.duration_min_months, "config.beta.duration_min_months"),
      maxMonths,
      perIdentityCapBps,
      poolGrains,
      perIdentityCapGrains: (poolGrains * perIdentityCapBps) / BPS,
    },
    vesting: { TEAM_VESTING: { cliffMonths, vestMonths } },
    grantGrains: g(int(obj(cfg.grant_pool, "config.grant_pool").grant_salt, "config.grant_pool.grant_salt"), "grant"),
  });
}
