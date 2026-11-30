// The dashboard view model: plain JSON (amounts as decimal grain strings) built from one
// snapshot, the clock reading and the generated economics. Format tag tok1b-supply-view/1; the
// explorer's GET /api/supply serves exactly this object (crosswalk X16).
import type { ClockReading } from "./adapter.ts";
import type { Book } from "./book.ts";
import { circulatingSupply, type Figure, type SupplySnapshot } from "./circulating.ts";
import { BUCKET_IDS, constantSource, type BucketId, type Economics, type Source } from "./economics.ts";
import { emissionCalendar } from "./emission.ts";
import { vestingCalendar } from "./vesting.ts";

export const VIEW_FORMAT = "tok1b-supply-view/1";

/** Exact decimal SALT from grains: thousands grouped, fraction trimmed, never rounded. */
export function formatSalt(grains: bigint, decimals: number): string {
  const neg = grains < 0n;
  const g = neg ? -grains : grains;
  const unit = 10n ** BigInt(decimals);
  const whole = (g / unit).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  const frac = (g % unit).toString().padStart(decimals, "0").replace(/0+$/, "");
  return (neg ? "-" : "") + whole + (frac.length > 0 ? "." + frac : "");
}

export interface FigureView {
  readonly id: string;
  readonly grains: string;
  readonly salt: string;
  readonly source: Source;
}

export interface SupplyView {
  readonly format: typeof VIEW_FORMAT;
  readonly chainId: string;
  readonly blockNumber: string;
  readonly blockTimestamp: string;
  readonly book: { readonly status: string; readonly note: string; readonly genesisHash: string | null };
  readonly economics: { readonly file: string; readonly sourceSha256: string; readonly decimals: number };
  readonly circulating: FigureView;
  readonly totalSupply: FigureView;
  readonly burned: FigureView;
  readonly buckets: ReadonlyArray<{
    readonly id: BucketId;
    readonly genesisGrains: string;
    readonly genesisSalt: string;
    readonly genesisSource: Source;
    readonly grains: string;
    readonly salt: string;
    readonly source: Source;
  }>;
  readonly memo: readonly FigureView[];
  readonly clock: { readonly betaStart: string; readonly clock: string; readonly source: Source };
  readonly emission: {
    readonly t0: string | null;
    readonly rows: ReadonlyArray<Record<string, string | number>>;
    readonly halvings: ReadonlyArray<{ readonly index: number; readonly at: string | null; readonly offsetFromT0Months: string; readonly epochSalt: string }>;
    readonly sources: readonly Source[];
  };
  readonly vesting: {
    readonly start: string;
    readonly startSource: Source;
    readonly cliffMonths: string;
    readonly vestMonths: string;
    readonly rows: ReadonlyArray<{ readonly month: number; readonly at: string; readonly vestedSalt: string; readonly lockedSalt: string; readonly event: string }>;
    readonly source: Source;
  };
}

export interface ViewInputs {
  readonly econ: Economics;
  readonly book: Book;
  readonly snapshot: SupplySnapshot;
  readonly clock: ClockReading;
  /** Mainnet T0 from its governance record, or null during the beta. */
  readonly t0: bigint | null;
  /** Vest start when the vesting contract names one; defaults to block 0's timestamp. */
  readonly vestingStart?: { readonly at: bigint; readonly source: Source };
  /** Months of emission calendar from the beta start. */
  readonly months?: number;
}

export function buildSupplyView(i: ViewInputs): SupplyView {
  const e = i.econ;
  const d = e.decimals;
  const fv = (f: Figure): FigureView => ({ id: f.id, grains: f.grains.toString(), salt: formatSalt(f.grains, d), source: f.source });
  const r = circulatingSupply(i.snapshot, e);
  const months = i.months ?? Number(e.beta.maxMonths + e.emission.halvingPeriodMonths);
  const cal = emissionCalendar(e, { betaStart: i.clock.betaStart, t0: i.t0, months });
  const vStart = i.vestingStart ?? { at: i.clock.betaStart, source: { kind: "eth_getBlockByNumber", ref: "block 0 timestamp (no separate vesting start read)", block: "0x0" } as Source };
  const vc = vestingCalendar(e, { start: vStart.at });
  return {
    format: VIEW_FORMAT,
    chainId: i.snapshot.chainId.toString(),
    blockNumber: i.snapshot.blockNumber.toString(),
    blockTimestamp: i.snapshot.blockTimestamp.toString(),
    book: { status: i.book.status, note: i.book.note, genesisHash: i.book.genesisHash },
    economics: { file: e.source.file, sourceSha256: e.source.sourceSha256, decimals: d },
    circulating: fv(r.circulating),
    totalSupply: fv(r.totalSupply),
    burned: fv(r.burned),
    buckets: BUCKET_IDS.map((id, k) => {
      const now = r.nonCirculating[k] as Figure;
      return {
        id,
        genesisGrains: e.allocationGrains[id].toString(),
        genesisSalt: formatSalt(e.allocationGrains[id], d),
        genesisSource: constantSource(`config.allocation.${id}`),
        grains: now.grains.toString(),
        salt: formatSalt(now.grains, d),
        source: now.source,
      };
    }),
    memo: r.memo.map(fv),
    clock: { betaStart: i.clock.betaStart.toString(), clock: i.clock.clock.toString(), source: i.clock.source },
    emission: {
      t0: i.t0 === null ? null : i.t0.toString(),
      rows: cal.rows.map((row) => ({
        month: row.month,
        from: row.from.toString(),
        betaSalt: formatSalt(row.betaGrains, d),
        baseSalt: formatSalt(row.baseGrains, d),
        consensusPaidSalt: formatSalt(row.consensusPaidGrains, d),
        participationHeldSalt: formatSalt(row.participationHeldGrains, d),
        cumulativeReleasedSalt: formatSalt(row.cumulativeReleasedGrains, d),
      })),
      halvings: cal.halvings.map((h) => ({
        index: h.index,
        at: h.at === null ? null : h.at.toString(),
        offsetFromT0Months: (h.offsetFromT0 / e.secondsPerMonth).toString(),
        epochSalt: formatSalt(h.epochGrains, d),
      })),
      sources: cal.sources,
    },
    vesting: {
      start: vStart.at.toString(),
      startSource: vStart.source,
      cliffMonths: e.vesting.TEAM_VESTING.cliffMonths.toString(),
      vestMonths: e.vesting.TEAM_VESTING.vestMonths.toString(),
      rows: vc.rows.map((row) => ({
        month: row.month,
        at: row.at.toString(),
        vestedSalt: formatSalt(row.vestedGrains, d),
        lockedSalt: formatSalt(row.lockedGrains, d),
        event: row.event,
      })),
      source: vc.source,
    },
  };
}
