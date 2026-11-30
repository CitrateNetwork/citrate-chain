// Read-only chain adapter (fills the circulating.ts SupplySnapshot): reads the balances and contract state the circulating-supply figure
// needs, by address from the book (crosswalk X3), all at ONE pinned block. Data sources:
//   * eth_chainId: must equal the book's chain id;
//   * eth_getBalance(holder, block) for each of the seven bucket holders and the Burner;
//   * eth_call NodeGrantPool.totalGranted() / totalSelfStake() (contracts/src/econ/NodeGrantPool.sol);
//   * eth_getBlockByNumber: the pinned block's timestamp, block 0's timestamp (the beta start),
//     the last W timestamps (the emission clock), and, when scanning, baseFeePerGas x gasUsed.
import type { Book } from "./book.ts";
import type { Reading, SupplySnapshot } from "./circulating.ts";
import { BUCKET_IDS, type BucketId, type Economics, type Source } from "./economics.ts";
import { SELECTORS, quantity, readOnly, toQuantity, type Transport } from "./rpc.ts";

export interface SnapshotOptions {
  /** Block to pin; defaults to eth_blockNumber. */
  readonly blockNumber?: bigint;
  /** Accept a book whose status is `fixture` (tests and local previews only). */
  readonly allowFixture?: boolean;
  /** Cumulative base fees burned through `throughBlock`, from an indexer (X16). */
  readonly baseFeeBurned?: { readonly grains: bigint; readonly throughBlock: bigint; readonly ref: string };
  /** Sum baseFeePerGas x gasUsed over blocks 0..pinned by eth_getBlockByNumber (short chains). */
  readonly scanBaseFee?: boolean;
}

interface RpcBlock {
  number: bigint;
  timestamp: bigint;
  baseFeePerGas: bigint;
  gasUsed: bigint;
}

async function block(t: Transport, n: bigint): Promise<RpcBlock> {
  const b = (await t("eth_getBlockByNumber", [toQuantity(n), false])) as Record<string, unknown> | null;
  if (b === null || typeof b !== "object") throw new Error(`adapter: block ${n} not found`);
  return {
    number: quantity(b.number, `block ${n} number`),
    timestamp: quantity(b.timestamp, `block ${n} timestamp`),
    baseFeePerGas: b.baseFeePerGas === undefined || b.baseFeePerGas === null ? 0n : quantity(b.baseFeePerGas, `block ${n} baseFeePerGas`),
    gasUsed: quantity(b.gasUsed, `block ${n} gasUsed`),
  };
}

function uint256(v: unknown, what: string): bigint {
  if (typeof v !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(v)) throw new Error(`adapter: ${what} did not return one uint256`);
  return BigInt(v);
}

export async function readSupplySnapshot(transport: Transport, book: Book, e: Economics, opts: SnapshotOptions = {}): Promise<SupplySnapshot> {
  if (book.status === "fixture" && opts.allowFixture !== true)
    throw new Error("adapter: the fixture book is refused (not chain addresses); pass allowFixture for tests or previews");
  const t = readOnly(transport);
  const chainId = quantity(await t("eth_chainId", []), "eth_chainId");
  if (chainId !== book.chainId) throw new Error(`adapter: node chain id ${chainId} differs from the book (${book.chainId})`);
  const n = opts.blockNumber ?? quantity(await t("eth_blockNumber", []), "eth_blockNumber");
  const tag = toQuantity(n);
  const pinned = await block(t, n);

  const balance = async (address: string, ref: string): Promise<Reading> => ({
    grains: quantity(await t("eth_getBalance", [address, tag]), `eth_getBalance ${address}`),
    source: { kind: "eth_getBalance", ref, address, block: tag },
  });
  const holders = {} as Record<BucketId, Reading>;
  for (const id of BUCKET_IDS) holders[id] = await balance(book.holders[id], `${id} holder balance`);

  const pool = book.holders.NODE_GRANT_POOL;
  const call = async (method: keyof typeof SELECTORS): Promise<Reading> => ({
    grains: uint256(await t("eth_call", [{ to: pool, data: SELECTORS[method] }, tag]), `NodeGrantPool.${method}()`),
    source: { kind: "eth_call", ref: `NodeGrantPool.${method}()`, address: pool, method: `${method}()`, block: tag },
  });
  const nodeGrantPool = { totalGranted: await call("totalGranted"), totalSelfStake: await call("totalSelfStake") };
  const burnerBalance = await balance(book.burner, "Burner balance (locked forever)");

  let baseFeeBurned: Reading;
  if (opts.baseFeeBurned !== undefined) {
    const b = opts.baseFeeBurned;
    if (b.throughBlock !== n) throw new Error(`adapter: base fee figure runs through block ${b.throughBlock}, the snapshot is pinned at ${n}`);
    baseFeeBurned = { grains: b.grains, source: { kind: "indexer", ref: b.ref, throughBlock: toQuantity(b.throughBlock) } };
  } else if (opts.scanBaseFee === true) {
    let sum = 0n;
    for (let i = 0n; i <= n; i++) {
      const b = i === n ? pinned : await block(t, i);
      sum += b.baseFeePerGas * b.gasUsed;
    }
    baseFeeBurned = {
      grains: sum,
      source: { kind: "derived", ref: "sum of baseFeePerGas x gasUsed, blocks 0..pinned", from: ["eth_getBlockByNumber"] },
    };
  } else {
    throw new Error("adapter: no base fee burned figure (pass baseFeeBurned from the indexer, or scanBaseFee)");
  }

  return { chainId, blockNumber: n, blockTimestamp: pinned.timestamp, bookStatus: book.status, holders, nodeGrantPool, burnerBalance, baseFeeBurned };
}

export interface ClockReading {
  /** Block 0's timestamp: the beta start of the TOK1B genesis. */
  readonly betaStart: bigint;
  /** Median of the last W producer timestamps at the pinned block; the node's clock is at least this. */
  readonly clock: bigint;
  readonly blockNumber: bigint;
  readonly source: Source;
}

/** The emission clock inputs, derived from block timestamps (no clock RPC exists yet). */
export async function readClock(transport: Transport, e: Economics, opts: { blockNumber?: bigint } = {}): Promise<ClockReading> {
  const t = readOnly(transport);
  const n = opts.blockNumber ?? quantity(await t("eth_blockNumber", []), "eth_blockNumber");
  const genesis = await block(t, 0n);
  const w = BigInt(e.emission.clockMedianWindow);
  let count = n + 1n < w ? n + 1n : w;
  if (count % 2n === 0n) count -= 1n;
  const ts: bigint[] = [];
  for (let i = n - count + 1n; i <= n; i++) ts.push((await block(t, i)).timestamp);
  ts.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const clock = ts[(ts.length - 1) / 2] as bigint;
  return {
    betaStart: genesis.timestamp,
    clock,
    blockNumber: n,
    source: {
      kind: "derived",
      ref: `median of the last ${count} block timestamps at ${toQuantity(n)} (config.emission.clock_median_window); the node clock is max(previous, median)`,
      from: ["eth_getBlockByNumber"],
    },
  };
}
