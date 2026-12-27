---
created: 2026-12-26T23:06:25Z
branch: feat/tok1b-sdk-20261226
author: Citrate contributors and Codex
status: active
---

# Citrate CLI

Build the Rust executable with `cargo build --release -p citrate-cli`. The SDK wheel
installs a separate Python command named `citrate`. Examples below assume
`target/release` is on your PATH.

## Check the target network

```bash
citrate-cli --help
citrate-cli --rpc https://rpc.citrate.ai network doctor
citrate-cli --rpc https://rpc.citrate.ai account balance 0x1111111111111111111111111111111111111111
citrate-cli --rpc https://rpc.citrate.ai model list --limit 10
citrate-cli --rpc https://rpc.citrate.ai advanced monitor --count 1 --dag --mempool
citrate-cli devx contract --section aa
citrate-cli devx contract --section precompiles
```

`network doctor` is read-only. It compares `eth_chainId`, block zero and
`citrate_nodeIdentity` with the configured chain ID, the compiled root address
book and the vendored federation contract. Two networks can have chain ID
40204 and different genesis hashes. It checks for deployed code at PQAccount,
PQAccountFactory, EntryPoint and Paymaster via `eth_getCode`. It reports JSON
and exits unsuccessfully for inconsistent identity, missing code or a node
that does not report synced. Code length cannot establish bytecode integrity,
sponsorship availability or transaction success.

Use `network status` to inspect another network. The default RPC is
`http://localhost:8545`. Set `--rpc` or `CITRATE_RPC` to change it.
`devx contract` works offline and prints the full federation artifact,
including schema version, contracts, precompiles and provenance.
`devx predict-address` covers legacy Kernel deployments only.
A TOK1B member address depends on its hybrid signer configuration and salt.

## Migrating commands to TOK1B

| Previous usage | Supported behavior |
|---|---|
| `account send`, `contract deploy`, `contract call` and governance writes | The CLI refuses direct writes on chain 40204 before reading bytecode or loading a key. Use the approved member flow in Core for supported sponsored PQAccount calls. `--allow-foreign-chain` enables local signing only on a different development chain ID. |
| `model list --model-type` | Use `--owner` and `--limit`. Inspect metadata via `model info <id>`. The node lacks a model type filter. |
| `model deploy`, `model update` and `wizard model-deploy` | Node registration and updates require authenticated operator tooling. The retired commands no longer read or upload model data. |
| `model verify` and `advanced model-stats` | The node has no matching proof verification or time-series endpoint. Use `model info <id>` for cumulative usage. |
| `advanced benchmark` and `advanced stress-test` | Use `advanced monitor` for read-only metrics. The old commands counted HTTP responses without proving transaction acceptance. |
| `advanced topology` | Reports local connections from `net_peerInfo` and the node identity. JSON and DOT exports show connected inbound and outbound links. |

Retired commands remain parseable to return a migration error to scripts.
`model inference` is a synchronous preview. It checks the configured network
before reading the input file and sending the input to the selected RPC.
Only use an endpoint trusted to receive that data. JSON and base64-encoded
outputs are both supported.

## Verifying contracts (`citrate-cli contract verify`)

`citrate-cli contract verify` submits source to CitrateScan, the explorer for chain 40204, through
its Etherscan-compatible API (`https://explorer.citrate.ai/api`, actions `verifysourcecode` and
`checkverifystatus`). It does not call the node. The explorer recompiles with the exact solc
release and compares the result with the code on chain. The CLI only submits and reports the
verdict.

Forge: build with full build-info, then point at the file.

```bash
forge build --build-info            # or build_info = true in foundry.toml
citrate-cli contract verify 0xYourContractAddress \
  --build-info out/build-info/<id>.json \
  --contract src/MyContract.sol:MyContract \
  --constructor-args $(cast abi-encode "constructor(uint256,string)" 7 "hello") \
  --watch
```

A plain `forge build` writes a build-info without the compiler input. The CLI refuses that
file and tells you to rebuild with `--build-info`.

Hardhat: pass the contract artifact. The CLI follows the `.dbg.json` next to it to the
build-info, and takes the contract name from the artifact.

```bash
npx hardhat compile
citrate-cli contract verify 0xYourContractAddress \
  --build-info artifacts/contracts/MyContract.sol/MyContract.json --watch
```

Other inputs:

```bash
# A standard JSON input, e.g. from `forge verify-contract --show-standard-json-input`
citrate-cli contract verify 0xYourContractAddress --standard-json input.json \
  --contract src/MyContract.sol:MyContract --compiler v0.8.26+commit.8a97fa7a --watch

# One flattened source file
citrate-cli contract verify 0xYourContractAddress MyContract.sol \
  --compiler v0.8.26+commit.8a97fa7a --optimized --runs 200 --evm-version cancun \
  --library MyLib:0xYourLibraryAddress --watch

# Without --watch the CLI prints the guid. Check it later:
citrate-cli contract verify-status <guid> --watch

# The explorer's verified record for an address (getsourcecode)
citrate-cli contract verify-get 0xYourContractAddress
```

| Flag | Default | Notes |
|---|---|---|
| `--explorer-url` | `https://explorer.citrate.ai/api` | also `CITRATE_EXPLORER_URL` |
| `--api-key` | none | sent as `apikey`; also `CITRATE_EXPLORER_API_KEY`. Verification needs no key |
| `--constructor-args` | none | ABI-encoded hex. Optional: the explorer reads the arguments from the creation transaction |
| `--chain-id` | none | sent as Etherscan v2 `chainid` (e.g. `40204`) on submit and polls; omit it for a local devnet. Also on `verify-status` and `verify-get` |
| `--creation-tx` | none | creation transaction hash, sent as `creationtxhash` |
| `--watch` | off | poll `checkverifystatus` until `Pass - Verified` or `Fail - Unable to verify` |
| `--poll-interval-ms`, `--watch-timeout-secs` | 3000, 300 | polling cadence and deadline |

The CLI sends only the sources the contract's metadata lists, as forge and hardhat-verify do. The
explorer accepts at most 64 files and 2 MiB, with inline content only. A submission the
explorer refuses (`Contract source code already verified`,
`Unable to locate ContractCode at 0x…`) is reported with the explorer's own message. After
`Max rate limit reached` the CLI waits 5 s and retries, up to 3 times.

**Breaking:** `--runtime-bytecode` and `--runtime-bytecode-file` are gone. They only fed the
node method; the explorer recompiles the source itself.

The node's `citrate_verifyContract` RPC method is an operator tool that needs the operator
token. The CLI no longer uses it. `citrate-cli contract verify-list` still lists the records stored
on the node.

### forge and hardhat directly

Standard tools work against the same API. Two details matter on chain 40204:

- **forge:** use `--verifier custom`. With forge 1.5.1, `--verifier etherscan` stops before
  sending anything ("No known Etherscan API URL for chain `40204`"). `custom` speaks the same
  protocol. `--verifier-api-key` must be present, and any value works.

  ```bash
  forge verify-contract --chain 40204 --rpc-url https://rpc.citrate.ai \
    --verifier custom --verifier-url https://explorer.citrate.ai/api --verifier-api-key citrate \
    --watch 0xYourContractAddress src/MyContract.sol:MyContract
  ```

- **hardhat-verify:** give `apiKey` as a per-network object (`apiKey: { citrate: "citrate" }`)
  with a `customChains` entry for chainId 40204 and `apiURL: "https://explorer.citrate.ai/api"`.
  With hardhat-verify 2.1.3 a single string `apiKey` switches it to Etherscan's v2 mode, which
  ignores `customChains` and sends the request to api.etherscan.io. The deprecation warning it
  prints about per-network keys applies to etherscan.io, not to this API.
