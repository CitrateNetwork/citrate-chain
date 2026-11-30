// Test-only snapshots for the pure circulating-supply computation. FIXTURE DATA, NOT CHAIN STATE.
// Balances start at the generated genesis distribution; tests move derived amounts around.
import type { Book } from "../src/book.ts";
import type { Reading, SupplySnapshot } from "../src/circulating.ts";
import { BUCKET_IDS, type BucketId, type Economics } from "../src/economics.ts";

const TAG = "0x1";

const bal = (address: string, grains: bigint, ref: string): Reading => ({
  grains,
  source: { kind: "eth_getBalance", ref, address, block: TAG },
});

export interface Moves {
  /** Grains moved out of each holder (beta releases, treasury spends). */
  readonly out?: Partial<Record<BucketId, bigint>>;
  /** Grains moved into each holder (member self-stake into the pool). */
  readonly in?: Partial<Record<BucketId, bigint>>;
  readonly totalGranted?: bigint;
  readonly totalSelfStake?: bigint;
  readonly burner?: bigint;
  readonly baseFee?: bigint;
}

export function snapshot(e: Economics, book: Book, m: Moves = {}): SupplySnapshot {
  const holders = {} as Record<BucketId, Reading>;
  for (const id of BUCKET_IDS) {
    const g = e.allocationGrains[id] - (m.out?.[id] ?? 0n) + (m.in?.[id] ?? 0n);
    holders[id] = bal(book.holders[id], g, `${id} holder balance`);
  }
  const pool = book.holders.NODE_GRANT_POOL;
  const call = (method: string, grains: bigint): Reading => ({
    grains,
    source: { kind: "eth_call", ref: `NodeGrantPool.${method}`, address: pool, method, block: TAG },
  });
  return {
    chainId: book.chainId,
    blockNumber: 1n,
    blockTimestamp: e.secondsPerYear,
    bookStatus: book.status,
    holders,
    nodeGrantPool: { totalGranted: call("totalGranted()", m.totalGranted ?? 0n), totalSelfStake: call("totalSelfStake()", m.totalSelfStake ?? 0n) },
    burnerBalance: bal(book.burner, m.burner ?? 0n, "Burner balance"),
    baseFeeBurned: { grains: m.baseFee ?? 0n, source: { kind: "indexer", ref: "test", throughBlock: TAG } },
  };
}
