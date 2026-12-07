// The address book the adapter reads (crosswalk X3). Addresses come ONLY from a book: the
// ceremony book (N2-1) or the rehearsal book (N1-6) written by the genesis builder (N1-3), or,
// until those exist, the shipped fixture book, which is marked `fixture` and refused by the
// adapter unless the caller opts in. No new-genesis address is written in this package.
import { BUCKET_IDS, type BucketId, type Economics } from "./economics.ts";

export const BOOK_FORMAT = "tok1b-supply-book/1";
export const BOOK_STATUSES = ["fixture", "rehearsal", "ceremony"] as const;
export type BookStatus = (typeof BOOK_STATUSES)[number];

export interface Book {
  readonly format: typeof BOOK_FORMAT;
  readonly status: BookStatus;
  readonly note: string;
  readonly chainId: bigint;
  readonly genesisHash: string | null;
  /** The account or contract holding each genesis bucket (EMISSION_POOL: the protocol account). */
  readonly holders: Readonly<Record<BucketId, string>>;
  /** The Burner contract (value sent to it is locked forever). */
  readonly burner: string;
}

const ADDR = /^0x[0-9a-f]{40}$/;

function address(v: unknown, what: string): string {
  if (typeof v !== "string") throw new Error(`book: ${what} missing`);
  if (v !== v.toLowerCase()) throw new Error(`book: ${what} must be lowercase hex`);
  if (!ADDR.test(v)) throw new Error(`book: ${what} is not a 20-byte address`);
  return v;
}

/** Loads and checks a book against the economics (chain id, all seven buckets, distinct holders). */
export function loadBook(json: unknown, e: Economics): Book {
  const b = json as Record<string, unknown>;
  if (b === null || typeof b !== "object") throw new Error("book: not an object");
  if (b.format !== BOOK_FORMAT) throw new Error(`book: format must be ${BOOK_FORMAT}`);
  if (!BOOK_STATUSES.includes(b.status as BookStatus)) throw new Error(`book: status must be one of ${BOOK_STATUSES.join(", ")}`);
  const chainId = BigInt(b.chainId as number);
  if (chainId !== e.chainId) throw new Error(`book: chain id ${chainId} differs from the economics (${e.chainId})`);
  const raw = (b.holders ?? {}) as Record<string, unknown>;
  const holders = {} as Record<BucketId, string>;
  for (const id of BUCKET_IDS) holders[id] = address(raw[id], `holders.${id}`);
  const extra = Object.keys(raw).filter((k) => !(BUCKET_IDS as readonly string[]).includes(k));
  if (extra.length > 0) throw new Error(`book: unknown holders ${extra.join(", ")}`);
  const burner = address(b.burner, "burner");
  const all = [...Object.values(holders), burner];
  if (new Set(all).size !== all.length) throw new Error("book: holders and burner must be distinct accounts");
  const gh = b.genesisHash ?? null;
  if (gh !== null && !(typeof gh === "string" && /^0x[0-9a-f]{64}$/.test(gh))) throw new Error("book: genesisHash is not a 32-byte hash");
  if (b.status !== "fixture" && gh === null) throw new Error("book: a rehearsal or ceremony book names its genesis hash");
  return Object.freeze({
    format: BOOK_FORMAT,
    status: b.status as BookStatus,
    note: typeof b.note === "string" ? b.note : "",
    chainId,
    genesisHash: gh as string | null,
    holders: Object.freeze(holders),
    burner,
  });
}
