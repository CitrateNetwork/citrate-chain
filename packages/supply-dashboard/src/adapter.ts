// Read-only chain adapter (fills the circulating.ts SupplySnapshot): reads the balances and
// contract state the circulating-supply figure needs, by address from the book (crosswalk X3),
// all at ONE executed head (checked before and after). Data sources:
//   * eth_chainId: must equal the book's chain id;
//   * the balance of each of the seven bucket holders and the Burner, at the executed head;
//   * NodeGrantPool.totalGranted() / totalSelfStake() view calls (contracts/src/econ/NodeGrantPool.sol);
//   * eth_getBlockByNumber: the head block (number, hash, timestamp) before and after the reads,
//     block 0's timestamp (the beta start) and the last W timestamps (the emission clock);
//   * base fees burned: the caller's figure from a source covering every DAG block (see below).
import type { Book } from "./book.ts";
import type { Reading, SupplySnapshot } from "./circulating.ts";
import { BUCKET_IDS, type BucketId, type Economics, type Source } from "./economics.ts";
import { SELECTORS, quantity, readOnly, toQuantity, type Transport } from "./rpc.ts";

export interface SnapshotOptions {
  /** Accept a book whose status is `fixture` (tests and local previews only). */
  readonly allowFixture?: boolean;
  /**
   * Cumulative base fees burned through `throughBlock`, from a source that covers EVERY block
   * of the DAG (an indexer over all blocks, or a node counter; X16). It must run through the
   * head the state was read at. A walk over block numbers is not offered: on the GHOSTDAG
   * BlockDAG a height walk misses sibling blocks and would undercount the burn, overstating
   * circulating supply.
   */
  readonly baseFeeBurned?: { readonly grains: bigint; readonly throughBlock: bigint; readonly ref: string };
  /** Read attempts while the head keeps moving (default 3). */
  readonly attempts?: number;
}

interface RpcBlock {
  number: bigint;
  hash: string;
  timestamp: bigint;
}

/** One block by number, or the executed head with "latest". */
async function block(t: Transport, n: bigint | "latest"): Promise<RpcBlock> {
  const tag = n === "latest" ? "latest" : toQuantity(n);
  const b = (await t("eth_getBlockByNumber", [tag, false])) as Record<string, unknown> | null;
  if (b === null || typeof b !== "object") throw new Error(`adapter: block ${tag} not found`);
  if (typeof b.hash !== "string") throw new Error(`adapter: block ${tag} has no hash`);
  return {
    number: quantity(b.number, `block ${tag} number`),
    hash: b.hash,
    timestamp: quantity(b.timestamp, `block ${tag} timestamp`),
  };
}

function uint256(v: unknown, what: string): bigint {
  if (typeof v !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(v)) throw new Error(`adapter: ${what} did not return one uint256`);
  return BigInt(v);
}

/**
 * Reads every figure at the node's executed head. The node serves account state at its head
 * only (chain#425), so the reads pass "latest" and the adapter checks the head itself: the head
 * block (number and hash) is read before and after the state reads, and the snapshot is kept only
 * when both agree. Otherwise it reads again, up to `attempts` times, then fails.
 */
export async function readSupplySnapshot(transport: Transport, book: Book, e: Economics, opts: SnapshotOptions = {}): Promise<SupplySnapshot> {
  if (book.status === "fixture" && opts.allowFixture !== true)
    throw new Error("adapter: the fixture book is refused (not chain addresses); pass allowFixture for tests or previews");
  if (opts.baseFeeBurned === undefined)
    throw new Error("adapter: no base fee burned figure (pass baseFeeBurned from a source covering every DAG block)");
  const t = readOnly(transport);
  const chainId = quantity(await t("eth_chainId", []), "eth_chainId");
  if (chainId !== book.chainId) throw new Error(`adapter: node chain id ${chainId} differs from the book (${book.chainId})`);
  const attempts = opts.attempts ?? 3;
  for (let i = 0; i < attempts; i++) {
    const before = await block(t, "latest");
    const head = toQuantity(before.number);
    const balance = async (address: string, ref: string): Promise<Reading> => ({
      grains: quantity(await t("eth_getBalance", [address, "latest"]), `balance of ${address}`),
      source: { kind: "balance", ref, address, head },
    });
    const holders = {} as Record<BucketId, Reading>;
    for (const id of BUCKET_IDS) holders[id] = await balance(book.holders[id], `${id} holder balance`);
    const pool = book.holders.NODE_GRANT_POOL;
    const call = async (method: keyof typeof SELECTORS): Promise<Reading> => ({
      grains: uint256(await t("eth_call", [{ to: pool, data: SELECTORS[method] }, "latest"]), `NodeGrantPool.${method}()`),
      source: { kind: "call", ref: `NodeGrantPool.${method}()`, address: pool, method: `${method}()`, head },
    });
    const nodeGrantPool = { totalGranted: await call("totalGranted"), totalSelfStake: await call("totalSelfStake") };
    const burnerBalance = await balance(book.burner, "Burner balance (locked forever)");
    const after = await block(t, "latest");
    if (after.hash !== before.hash || after.number !== before.number) continue;

    const b = opts.baseFeeBurned;
    if (b.throughBlock !== before.number)
      throw new Error(`adapter: base fee figure runs through block ${b.throughBlock}, the state was read at head ${before.number}`);
    const baseFeeBurned: Reading = { grains: b.grains, source: { kind: "indexer", ref: b.ref, throughBlock: toQuantity(b.throughBlock) } };
    return { chainId, blockNumber: before.number, blockTimestamp: before.timestamp, bookStatus: book.status, holders, nodeGrantPool, burnerBalance, baseFeeBurned };
  }
  throw new Error(`adapter: the head moved during each of ${attempts} read attempts`);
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
