---
created: 2026-12-26T22:40:00Z
branch: feat/tok1b-sdk-20261226
author: Codex
status: draft
---

# @citratelabs/chain-config

The typed package embeds the [chain 40204 root book](../../contracts/addresses/40204.json).
Version 0.4.0-rc.1 is a TOK1B release candidate. Build it locally with `npm pack` from this directory. The published 0.3.0 package targets r1007.
Chain ID 40204 has been reused. Verify the RPC's chain ID and block-0 hash before using any address.

## Migration from r1007

The earlier 0.3.0 source snapshot embedded the [archived r1007 book](../../contracts/addresses/r1007/40204.root.json).
The TOK1B snapshot contains the final block-0 contracts, precompiles and holder PQAccounts.
These are breaking changes.

- `raw` and the `./40204.json` subpath reproduce the root book. Import `aaStack` separately.
  It selects EntryPoint, PQAccount, PQAccountFactory, Paymaster and available recovery and
  sender-creation contracts from `contracts`.
- `memberSBTv2` and `membership.MemberSBTv2` identify the current membership contract.
  The retired `memberSBT` and `membershipVault` exports are null. Use the v2 ABI for v2 calls.
- `accounts` maps holder labels such as `producer:0` to PQAccounts. Only contract and
  precompile names resolve through `getAddress`. An unknown or retired name throws.
- A book entry records an address. Runtime availability of a precompile or service
  requires a separate check against the connected node.

## Use

```js
import { chainId, genesisHash, aaStack, memberSBTv2, getAddress } from '@citratelabs/chain-config'

// Pass a JSON-RPC request function that returns the decoded result.
async function addresses(request) {
  const id = await request('eth_chainId', [])
  const genesis = await request('eth_getBlockByNumber', ['0x0', false])
  if (Number(id) !== chainId || genesis?.hash?.toLowerCase() !== genesisHash) {
    throw new Error('Unexpected network')
  }
  return { factory: aaStack.PQAccountFactory, memberSBTv2, verify: getAddress('Mldsa65Verify') }
}
```

## Consumer drift check

```bash
citrate-chain-config check ./addresses.json
citrate-chain-config check ./pins.json --subset --canonical ../citrate-chain/contracts/addresses/40204.json
```

The CLI and `checkDrift(candidate, { subset: true })` compare contract and precompile
pins case-insensitively. Supply a root book, a grouped address map or a flat name-to-address
map. Supplied top-level chain ID, book kind and genesis hash in grouped books must match.
The checker excludes holder accounts. Unknown pins fail. A subset may omit pins and must
include at least one. An explicit canonical file must describe the same TOK1B genesis.
The CLI exits 1 for drift and 2 for invalid input or options.

## Regeneration

From the chain repository root, run the following commands after a network cut.

```bash
node packages/chain-config/scripts/generate.mjs
node packages/chain-config/scripts/generate.mjs --check
npm --prefix packages/chain-config test
```

The generator checks the final TOK1B genesis against `core/consensus/src/tok1b_cut.rs`.
CI and the prepublication hook run the snapshot check and tests. Keep the JSON generated.
