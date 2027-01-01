// Read-only JSON-RPC. The transport the adapter uses is wrapped by `readOnly`, which refuses
// every method outside the read set, so the dashboard can never send or sign.
export type Transport = (method: string, params: unknown[]) => Promise<unknown>;

export const READ_METHODS: ReadonlySet<string> = new Set([
  "eth_chainId",
  "eth_blockNumber",
  "eth_getBalance",
  "eth_call",
  "eth_getBlockByNumber",
]);

/**
 * Function selectors of the NodeGrantPool views (citrate-chain contracts/src/econ/NodeGrantPool.sol,
 * TOK1B E2-1): keccak256 of the signature, first four bytes (checked in test/adapter.test.ts).
 */
export const SELECTORS = {
  totalGranted: "0x3b919ba8",
  totalSelfStake: "0xfc901a1d",
} as const;

export function readOnly(t: Transport): Transport {
  return async (method, params) => {
    if (!READ_METHODS.has(method)) throw new Error(`rpc: ${method} refused (read-only adapter)`);
    return t(method, params);
  };
}

/** A JSON-RPC 2.0 HTTP transport. `fetchImpl` defaults to the global fetch. */
export function httpTransport(url: string, fetchImpl: typeof fetch = fetch): Transport {
  let id = 0;
  return async (method, params) => {
    id += 1;
    const res = await fetchImpl(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
    });
    if (!res.ok) throw new Error(`rpc: ${method} HTTP ${res.status}`);
    const body = (await res.json()) as { result?: unknown; error?: { code: number; message: string } };
    if (body.error) throw new Error(`rpc: ${method} error ${body.error.code}: ${body.error.message}`);
    if (!("result" in body)) throw new Error(`rpc: ${method} returned no result`);
    return body.result;
  };
}

/** A hex quantity (0x...) to bigint, refusing anything else. */
export function quantity(v: unknown, what: string): bigint {
  if (typeof v !== "string" || !/^0x[0-9a-fA-F]+$/.test(v)) throw new Error(`rpc: ${what} is not a hex quantity`);
  return BigInt(v);
}

export const toQuantity = (v: bigint): string => "0x" + v.toString(16);
