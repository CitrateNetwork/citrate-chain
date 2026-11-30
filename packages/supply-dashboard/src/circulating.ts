// Circulating supply of the TOK1B genesis:
//   total supply   = max supply (block 0 holds exactly MAX_SUPPLY_GRAINS; emission debits the
//                    pool and never mints, INV-S1) minus burned;
//   burned         = Burner balance (locked forever) + base fees destroyed (INV-F3);
//   non-circulating = EMISSION_POOL holder balance
//                   + NodeGrantPool balance minus member self-stake (= available + totalGranted;
//                     granted stake never circulates, INV-G1)
//                   + TEAM_VESTING holder balance (locked and vested-unclaimed)
//                   + TREASURY contract balance + RESERVE_A/B/C holder balances;
//   circulating    = total supply minus non-circulating.
// Inconsistent reads are refused rather than shown.
import type { BookStatus } from "./book.ts";
import { BUCKET_IDS, constantSource, type BucketId, type Economics, type Source } from "./economics.ts";

export interface Reading {
  readonly grains: bigint;
  readonly source: Source;
}

export interface SupplySnapshot {
  readonly chainId: bigint;
  readonly blockNumber: bigint;
  readonly blockTimestamp: bigint;
  readonly bookStatus: BookStatus;
  readonly holders: Readonly<Record<BucketId, Reading>>;
  readonly nodeGrantPool: { readonly totalGranted: Reading; readonly totalSelfStake: Reading };
  readonly burnerBalance: Reading;
  /** Base fees destroyed through the pinned block (INV-F3). */
  readonly baseFeeBurned: Reading;
}

export interface Figure {
  readonly id: string;
  readonly grains: bigint;
  readonly source: Source;
}

export interface CirculatingResult {
  readonly circulating: Figure;
  readonly totalSupply: Figure;
  readonly burned: Figure;
  /** One figure per bucket, in BUCKET_IDS order. */
  readonly nonCirculating: Figure[];
  /** Readings shown for context (granted stake, member self-stake, the two burn lines). */
  readonly memo: Figure[];
}

const fig = (id: string, r: Reading): Figure => ({ id, grains: r.grains, source: r.source });
const derived = (id: string, grains: bigint, ref: string, from: string[]): Figure => ({ id, grains, source: { kind: "derived", ref, from } });

export function circulatingSupply(s: SupplySnapshot, e: Economics): CirculatingResult {
  const ngp = s.holders.NODE_GRANT_POOL;
  const { totalGranted, totalSelfStake } = s.nodeGrantPool;
  if (totalGranted.grains + totalSelfStake.grains > ngp.grains)
    throw new Error("circulating: NodeGrantPool reports more bonded than its balance (inconsistent read)");

  const nonCirculating: Figure[] = BUCKET_IDS.map((id: BucketId) =>
    id === "NODE_GRANT_POOL"
      ? derived(id, ngp.grains - totalSelfStake.grains, "NodeGrantPool balance minus totalSelfStake() (available + granted)", [
          `${ngp.source.ref} @ ${ngp.source.kind === "eth_getBalance" ? ngp.source.address : "?"}`,
          totalSelfStake.source.ref,
        ])
      : fig(id, s.holders[id]),
  );
  const nonCircSum = nonCirculating.reduce((a, f) => a + f.grains, 0n);
  const burnedGrains = s.burnerBalance.grains + s.baseFeeBurned.grains;
  if (nonCircSum + burnedGrains > e.maxSupplyGrains)
    throw new Error("circulating: non-circulating plus burned exceeds the max supply (inconsistent read)");

  const max = { id: "maxSupply", grains: e.maxSupplyGrains, source: constantSource("derived.max_supply_grains") };
  const burned = derived("burned", burnedGrains, "Burner balance + base fees burned", ["burnerBalance", "baseFeeBurned"]);
  const totalSupply = derived("totalSupply", e.maxSupplyGrains - burnedGrains, "max supply minus burned", [max.source.ref, "burned"]);
  const circulating = derived("circulating", totalSupply.grains - nonCircSum, "total supply minus non-circulating buckets", [
    "totalSupply",
    ...BUCKET_IDS,
  ]);
  return {
    circulating,
    totalSupply,
    burned,
    nonCirculating,
    memo: [
      max,
      fig("NODE_GRANT_POOL.totalGranted", totalGranted),
      fig("NODE_GRANT_POOL.totalSelfStake", totalSelfStake),
      fig("burnerBalance", s.burnerBalance),
      fig("baseFeeBurned", s.baseFeeBurned),
    ],
  };
}
