---
created: 2026-11-30
branch: tok1b/n2-2-supply-dashboard
author: Larry Klosowski
status: draft (TOK1B N2-2, dashboard part; the beta launch waits on the ceremony genesis N2-1)
---
# @citratelabs/supply-dashboard

Circulating supply and release calendar of the TOK1B (1B SALT) genesis: a pure computation
library, a read-only JSON-RPC adapter and a framework-free renderer. The explorer mounts it on one
route (`/supply`, crosswalk X16); the interface is posted in codex/LOG.md as
`TOK1B INTERFACE X16 dashboard`.

## Where every number comes from

| Figure | Source |
|---|---|
| Max supply, bucket amounts, emission table, floor, split, beta release, vesting terms, grant | `src/canonical.json`, a byte copy of `economics/generated/canonical.json` (generated from `economics/salt-economics.toml`; `npm run sync-canonical:check` fails on drift) |
| Bucket balances now | `eth_getBalance(holder, block)` for each holder in the address book |
| Granted stake, member self-stake | `eth_call NodeGrantPool.totalGranted()` / `totalSelfStake()` |
| Burned | `eth_getBalance(Burner)` plus base fees burned, a caller figure through the pinned block from a source covering every DAG block (no height walk: on the GHOSTDAG BlockDAG it misses sibling blocks); without it the read fails closed |
| Beta start, default vest start | block 0 timestamp (`eth_getBlockByNumber 0x0`) |
| Emission clock | median of the last `emission.clock_median_window` block timestamps (labelled derived; the node clock is max(previous, median)) |
| Mainnet T0 | caller input from its governance record; `null` during the beta |

The package source writes no SALT amount; a test fails on any numeric literal in `src/` other
than marked unit declarations, and the supply-scale test divides the scale by 1,000 and checks
that every derived amount scales exactly, with none rounding to zero.

## Definitions

- total supply = max supply (block 0 holds exactly the max; emission debits the pool and never mints) minus burned
- non-circulating = EMISSION_POOL + (NODE_GRANT_POOL balance minus member self-stake) + TEAM_VESTING + TREASURY + RESERVE_A + RESERVE_B + RESERVE_C holder balances. Granted stake stays in NODE_GRANT_POOL and never circulates (INV-G1); member self-stake is the member's SALT and counts as circulating.
- circulating = total supply minus non-circulating
- emission: beta releases flat per month from the beta start until T0 or the maximum beta duration (INV-E7); base emission from T0 by halving epoch on the emission clock (INV-E1..E3); of each base amount the consensus share is paid and the participation share stays unpaid in the pool until its duties exist (INV-E6, owner 2026-11-30 Q16)
- TEAM_VESTING: nothing before the cliff; at the cliff the months accrued since the start vest; then linear per second to the vest end (INV-V1)

## Address book

`loadBook` reads `tok1b-supply-book/1`: `status` (`fixture`, `rehearsal` or `ceremony`), `chainId`,
`genesisHash`, `holders` for the seven neutral bucket ids, and `burner`. Addresses come only from
the book that the genesis builder writes (N1-3) for the rehearsal (N1-6) or the ceremony (N2-1).
None exists yet, so the only book in this package is the test fixture (`test/fixture-book.json`,
visibly fake addresses); the adapter refuses a fixture book unless the caller passes
`allowFixture`, and the page then shows a fixture banner.

## Use

```ts
import { loadEconomics, canonical, loadBook, httpTransport, readSupplySnapshot, readClock,
  buildSupplyView, renderSupplyDashboard, SUPPLY_DASHBOARD_CSS } from "@citratelabs/supply-dashboard";

const econ = loadEconomics(canonical);
const book = loadBook(bookJson, econ);
const rpc = httpTransport(rpcUrl);
const snapshot = await readSupplySnapshot(rpc, book, econ, { baseFeeBurned });
const clock = await readClock(rpc, econ, { blockNumber: snapshot.blockNumber });
const view = buildSupplyView({ econ, book, snapshot, clock, t0: null });
const html = renderSupplyDashboard(view); // every text escaped
```

`npm test` (node --test, no network), `npm run typecheck`, `npm run build` (emits `dist/`).
