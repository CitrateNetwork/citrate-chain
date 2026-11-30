// Test-only in-memory chain for the read-only adapter. FIXTURE DATA, NOT CHAIN STATE.
//
// Block 0 is built from the generated economics (canonical.json): every bucket holder of the
// book holds exactly its bucket's grains, nothing else holds SALT. Later blocks apply the
// scenario operations below; every amount a test passes is derived from the economics
// (SALT SUPPLY SCALE rule), never a literal.
import type { Book } from "../src/book.ts";
import type { Economics } from "../src/economics.ts";
import { BUCKET_IDS } from "../src/economics.ts";
import { SELECTORS, type Transport } from "../src/rpc.ts";

interface Block {
  number: bigint;
  timestamp: bigint;
  baseFeePerGas: bigint;
  gasUsed: bigint;
  balances: Map<string, bigint>;
  totalGranted: bigint;
  totalSelfStake: bigint;
}

const hex = (v: bigint): string => "0x" + v.toString(16);
const word = (v: bigint): string => "0x" + v.toString(16).padStart(64, "0");

export class FixtureChain {
  readonly blocks: Block[] = [];
  readonly calls: string[] = [];
  readonly book: Book;
  readonly econ: Economics;

  constructor(econ: Economics, book: Book, genesisTimestamp: bigint) {
    this.econ = econ;
    this.book = book;
    const balances = new Map<string, bigint>();
    for (const id of BUCKET_IDS) balances.set(book.holders[id], econ.allocationGrains[id]);
    this.blocks.push({
      number: 0n,
      timestamp: genesisTimestamp,
      baseFeePerGas: 0n,
      gasUsed: 0n,
      balances,
      totalGranted: 0n,
      totalSelfStake: 0n,
    });
  }

  get head(): Block {
    const b = this.blocks[this.blocks.length - 1];
    if (b === undefined) throw new Error("no blocks");
    return b;
  }

  /** Appends one block `dt` seconds after the head and applies `ops` to it. */
  mine(dt: bigint, ops: Array<(b: Block) => void> = [], fee?: { baseFeePerGas: bigint; gasUsed: bigint; payer: string }): Block {
    const prev = this.head;
    const b: Block = {
      number: prev.number + 1n,
      timestamp: prev.timestamp + dt,
      baseFeePerGas: fee?.baseFeePerGas ?? 0n,
      gasUsed: fee?.gasUsed ?? 0n,
      balances: new Map(prev.balances),
      totalGranted: prev.totalGranted,
      totalSelfStake: prev.totalSelfStake,
    };
    for (const op of ops) op(b);
    if (fee !== undefined) move(b, fee.payer, null, fee.baseFeePerGas * fee.gasUsed);
    this.blocks.push(b);
    return b;
  }

  /** Sum of every balance at a block (the burned base fees are gone from state). */
  totalBalances(n: bigint): bigint {
    let s = 0n;
    for (const v of this.at(n).balances.values()) s += v;
    return s;
  }

  /** Base fees destroyed through the head, as an all-blocks indexer would report them. */
  baseFeeBurned(): { grains: bigint; throughBlock: bigint; ref: string } {
    let grains = 0n;
    for (const b of this.blocks) grains += b.baseFeePerGas * b.gasUsed;
    return { grains, throughBlock: this.head.number, ref: "test fixture: base fees of every fixture block" };
  }

  at(n: bigint): Block {
    const b = this.blocks[Number(n)];
    if (b === undefined) throw new Error(`no block ${n}`);
    return b;
  }

  transport(): Transport {
    return async (method, params) => {
      this.calls.push(method);
      const tag = (t: unknown): Block => (t === "latest" ? this.head : this.at(BigInt(t as string)));
      // The node serves account state at its executed head only (chain#425).
      const headOnly = (t: unknown): Block => {
        if (t !== "latest") throw new Error("historical state not available on this node");
        return this.head;
      };
      switch (method) {
        case "eth_chainId":
          return hex(this.book.chainId);
        case "eth_blockNumber":
          return hex(this.head.number);
        case "eth_getBalance": {
          const [addr, t] = params as [string, string];
          return hex(headOnly(t).balances.get(addr.toLowerCase()) ?? 0n);
        }
        case "eth_call": {
          const [call, t] = params as [{ to: string; data: string }, string];
          const b = headOnly(t);
          if (call.to.toLowerCase() !== this.book.holders.NODE_GRANT_POOL) return "0x";
          if (call.data === SELECTORS.totalGranted) return word(b.totalGranted);
          if (call.data === SELECTORS.totalSelfStake) return word(b.totalSelfStake);
          throw new Error(`fixture: unknown call ${call.data}`);
        }
        case "eth_getBlockByNumber": {
          const [t] = params as [string, boolean];
          const b = tag(t);
          return {
            number: hex(b.number),
            hash: word(b.number + 1n),
            timestamp: hex(b.timestamp),
            baseFeePerGas: hex(b.baseFeePerGas),
            gasUsed: hex(b.gasUsed),
          };
        }
        default:
          throw new Error(`fixture: method ${method} not served`);
      }
    };
  }
}

/** Moves grains between accounts in block `b`; `to === null` destroys them (base-fee burn). */
export function move(b: { balances: Map<string, bigint> }, from: string, to: string | null, amount: bigint): void {
  const have = b.balances.get(from) ?? 0n;
  if (have < amount) throw new Error(`fixture: ${from} holds ${have}, needs ${amount}`);
  b.balances.set(from, have - amount);
  if (to !== null) b.balances.set(to, (b.balances.get(to) ?? 0n) + amount);
}

/** Binds `n` grants of the generated grant amount inside the pool (balance unchanged, INV-G1). */
export const grant = (econ: Economics, n: bigint) => (b: Block) => {
  b.totalGranted += econ.grantGrains * n;
};

/** A member bonds its own SALT as self-stake into the pool contract. */
export const selfStake = (pool: string, member: string, amount: bigint) => (b: Block) => {
  move(b, member, pool, amount);
  b.totalSelfStake += amount;
};

/** The protocol pays a beta release out of the emission pool holder to a member. */
export const release = (emissionPool: string, member: string, amount: bigint) => (b: Block) => {
  move(b, emissionPool, member, amount);
};

/** A member sends SALT into the Burner (buy-and-burn path). */
export const burnViaBurner = (burner: string, member: string, amount: bigint) => (b: Block) => {
  move(b, member, burner, amount);
};

/** Test-only member addresses (not chain addresses). */
export const MEMBER_A = "0x000000000000000000000000000000000000aaa1";
export const MEMBER_B = "0x000000000000000000000000000000000000aaa2";
