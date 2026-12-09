---
created: 2026-10-19T12:00:00Z
branch: ops/genesis-g5-ceremony
author: Larry Klosowski (chain team; DGX session, Claude Opus 5.5)
status: active (draft for rehearsal 1; owner parameters OPEN)
supersedes: scripts/ceremony/REROLL_2026-09-28_RUNBOOK.md
workstream: C2 genesis spec, item G5
---

# Genesis ceremony runbook (betanet = mainnet genesis)

The betanet genesis on 2026-12-01 is the mainnet genesis. Mainnet is the same chain at a later activation height. Everything this runbook creates is permanent unless a later fork changes it.

This runbook covers the cut, the contract ceremony and the governance handover. The tooling it calls lives in [`scripts/genesis/`](.) and is tested offline by [`tests/test_genesis_scripts.sh`](tests/test_genesis_scripts.sh). It replaces [`REROLL_2026-09-28_RUNBOOK.md`](../ceremony/REROLL_2026-09-28_RUNBOOK.md), which still names the pre-r1005 deployer, governance and genesis and must not be followed.

**No key material appears in this runbook, in the scripts, or in their logs.** Signing uses Foundry keystore accounts (`--account`). The scripts refuse `--private-key` and refuse to run when a raw key variable (`PRIVATE_KEY`, `DEPLOYER_PRIVATE_KEY`, …) is set. Key handling follows [`keystore_protocol.md`](../ceremony/keystore_protocol.md).

## 0. Status of what this runbook depends on

"Implemented" means merged code. "Pending" means an open PR. Nothing here is runtime-proven until rehearsal 1.

| Dependency | State | Effect on this runbook |
|---|---|---|
| Genesis contract set: `DeployGenesisGovernance`, `DeployTeamVesting`, `DeployDormantLedgers`, `MultisigProposer`, `CheckDeployedAdmins` covering genesis seats | **Pending chain#320** | `genesis_ceremony.sh` P0 refuses to start until these scripts exist on the branch it runs from |
| Governance hardening: guardian CANCELLER-only on GOVERNANCE, production floors (3-of-≥5 / 48 h, guardian 2-of-≥3), guardian delay < governance delay, 14-day proposal TTL fixed on 40204, refusal of the weak-governance override on the genesis profile | **Pending chain#324** (stacked on #320) | P0 checks the same floors before anything is sent. The on-chain refusal is #324's |
| **The guardian can't cancel its own removal** (owner decision 2026-10-19) | **Pending chain#324** (fix in progress; not on the branch yet) | Until it lands, two compromised guardian keys could veto their own removal. Rehearsal 1 must run with it. §7.3 describes the intended behaviour |
| Final genesis profile (`citrate`), allocations, chain id + genesis hash in the fingerprint | Pending G1 | §6.1 builds the binary from it |
| Initial `blockSubsidy` | `BLOCK_SUBSIDY` is a constant in `contracts/script/DeployValidatorRegistry.s.sol` (today 10 SALT). Changing it is a code change that moves the ValidatorRegistry CREATE2 address | Must be merged **before** rehearsal 1, or the freeze pins the wrong address |
| Ceremony outputs folded into the book; `regenesis.sh` taking GOVERNANCE/GUARDIAN from the genesis output | Follow-up to #320 | `genesis_ceremony.sh` exports them from P1's output itself |

## 1. Dates

| Date | Event | This runbook |
|---|---|---|
| 2026-10-30 | Owner decisions (C2 §2) | Fills §2 |
| 2026-11-06 | Code freeze, audit phase A | #320, #324 and the subsidy value merged |
| 2026-11-13 | **Rehearsal 1**, address book freeze | §5 |
| 2026-11-23 | **Key ceremony** | §3 |
| 2026-11-24 | Rehearsal 2 (with the 0.5.2 RC) | §5 again, with the real holder addresses |
| 2026-12-01 | **Genesis** | §6 |

## 2. Parameters

Values not yet decided are **OPEN**. Nothing in this repo carries allocation amounts or holder identities; those stay in the private genesis spec until the genesis commit is public.

| Parameter | Value | Where it goes |
|---|---|---|
| Chain id | 40204 | `EXPECTED_CHAIN_ID` (default) |
| GOVERNANCE | **3-of-5**, 48 h delay (owner, 2026-10-19) | `GOV_OWNERS` (5 addresses, **OPEN: holders**), `GOV_THRESHOLD=3`, `GOV_MIN_DELAY=172800` |
| GUARDIAN | **2-of-3**, cancel only (owner, 2026-10-19) | `GRD_OWNERS` (3 addresses, **OPEN: holders**), `GRD_THRESHOLD=2`, `GRD_MIN_DELAY` (**OPEN**: ≥ 3600, < 172800; recommendation 3600) |
| Proposal TTL | **14 days, fixed on 40204** | `GOV_PROPOSAL_TTL` / `GRD_PROPOSAL_TTL` = 1209600 (the default; P0 refuses other values on 40204) |
| Holder independence | No address on both councils; the deployer on neither | P0 refuses otherwise. A shared seat needs the owner's written approval and `ALLOW_SHARED_HOLDERS=1` |
| Allocations (treasury, ecosystem, team, faucet, stakers, deployer gas) | **OPEN** (C2 D2) | The genesis profile (G1) |
| Team vesting: holders, amounts, cliff, duration, start | **OPEN** (C2 D2) | `TEAM_VESTING_FILE` under `contracts/genesis/` (gitignored) |
| Faucet cap | **OPEN** (C2 D2/D6) | Genesis allocation to the faucet signer; faucet policy is G4 |
| Membership grantor (the treasury signer that places grants) | Chain team, before P2 | `MEMBERSHIP_GRANTOR` (an address, not the deployer or a governance contract; P2 refuses otherwise). `DeployGenesisMembership` (chain#331) makes it the SBT and vault owner; upgrade authority is the GOVERNANCE timelock |
| Genesis treasury (fee recipient) | **OPEN** (owner): an address that is not the deployer | `TREASURY`; P2 hands it to DeployAll (chain#396 reads it) as the fee recipient of X402Facilitator, ModelMarketplace and ComputeMarketplace; it is a p0 input of P2 in `phase_inputs.json`, so P0 refuses an unset, zero, malformed or deployer value whenever P2 runs (§4.1 C9) |
| Initial `blockSubsidy` | **OPEN** (C2 D8) | `DeployValidatorRegistry.s.sol` constant (see §0) |
| Producer staker addresses (≥ 4, one per operator, generated by the operator) | **OPEN** (C2 D7, operators not yet named) | Genesis allocations; `reset_node.sh --coinbase` |
| Validator activation height | **OPEN** | `reset_node.sh --activation-height` |
| Genesis timestamp, genesis hash | Set and recorded at the cut | `EXPECTED_GENESIS_HASH` |
| 1.0 activation height | Set at 1.0, not at genesis | n/a |

## 3. Roles and keys

- **Deployer.** A fresh keystore account used only for the ceremony. It pays gas, deploys, and hands every role over in the same runs. After P5 reports `DEPLOYER-ADMIN 0` it holds nothing, and it is retired.
- **GOVERNANCE holders (5) and GUARDIAN holders (3).** Hardware wallets, eight distinct people or devices. The key ceremony on 2026-11-23 produces their **public addresses only**; the chain team never sees a private key. The addresses go into `GOV_OWNERS` / `GRD_OWNERS`.
- **Producer operators (≥ 4).** Each generates its own staker key on its own host and gives the chain team a public address (C2 D7). Each node also mints its own `proposer.key` on first start (§6.3).
- **Faucet signer.** A ceremony-held key, funded at genesis with the capped amount (G4 policy).
- The keystore password is typed at forge's prompt or read from a `--password-file` path, which every broadcasting phase gets (P2's `regenesis.sh` and each forge step it runs included). The scripts pass the path and never read, export or print the file; `--password` on the command line, and a `--password-file` that is not a readable file, are refused without echoing the value.
- **Password file.** Create it under `umask 077` in a directory only you can write (for example `umask 077; d=$(mktemp -d); read -rs -p 'keystore password: ' p; printf '%s\n' "$p" >"$d/pw"; unset p`), so it is mode 0600 from the moment it exists. `genesis_ceremony.sh` and `regenesis.sh` refuse a password file that is a symlink, is not a regular file, belongs to another user, has any group or world bit, or sits in a directory another user can write (a sticky directory such as `/tmp` is accepted). Before every signing step they check the file again and stops if it is no longer the same file with the same mode and content. Delete the file and its directory as soon as the ceremony session ends (`rm -f "$d/pw" && rmdir "$d"`).

## 4. Tooling (`scripts/genesis/`)

| Script | Writes? | What it does |
|---|---|---|
| `genesis_ceremony.sh` | Only with `--confirm` | The contract ceremony P0–P7 (with P3L, the library, after P4) with a gate after each phase. Default is an offline dry run. `--simulate` runs against an RPC without broadcasting. `--from Pn` resumes and `--only Pn` runs one phase |
| `keep_check.sh` | No | Address-book freeze gate. `keys` lists book entries, `pin` records code hashes and proxy implementations from a chain, `verify` checks a chain against the pinned list. `--dry-run` needs no RPC |
| `fleet_agree.sh` | No | Every endpoint on the same chain id, the same block-0 hash and the same block hash at a common height, and every endpoint has executed that block and its own block 10 below its head (`citrate_isExecuted`) |
| `reset_node.sh` | Only with `--confirm` | Per-node reset: watchdog off, node stopped, binary swapped (sha256-checked; installed root-owned, mode 0755), data dir **archived** and recreated mode 0700, identity carried, coinbase and registry set. Never starts the node |

Ported from DGX-local tooling of the R2 redeploy (`keep_check.sh`, `sample_height.sh`) and the r1005 reroll (per-node reset, deploy driver). The older `scripts/ops/reroll-orchestrate.sh` and `fleet-surgical-wipe.sh` are not on `main`; this set replaces them for the genesis.

Run the tests: `bash scripts/genesis/tests/test_genesis_scripts.sh` (CI: `.github/workflows/genesis-scripts.yml`).

### 4.1 Ceremony invariants

What a gate's pass guarantees, the code that enforces it, and the tests that prove it (test names as printed by `tests/test_genesis_scripts.sh`; "integration" cases run against a local anvil with the real `CheckDeployedAdmins`). The gates are P0, P5, P6 and P7. P1–P4 are steps, but P1 (`--confirm`), P2 and P4 (`--confirm`) run the same on-chain governance check before they use the councils. Every gate pass therefore means the governance floors (C3, C4) and the no-redeploy rule (C6) hold for the exact contracts and KEEP list recorded in this run's manifest (C2, C5, C6).

| # | Invariant | Enforced by (`genesis_ceremony.sh` unless noted) | Proved by |
|---|-----------|--------------------------------------------------|-----------|
| C1 | Run binding: every `--simulate`/`--confirm` invocation, resumes included, re-proves chain id, block-0 hash and timestamp, deployer, keystore account and mode against `ceremony-run.json` | P0: `manifest_write`, `manifest_check` | "a resume needs the run manifest", "a manifest from another genesis is refused", "a resume with another DEPLOYER_ADDRESS than the manifest is refused", "a simulation's manifest does not serve a --confirm resume" |
| C2 | Governance identity: the four governance contracts every later phase uses are the ones the manifest recorded at their first on-chain verification. A `governance.json` naming others fails, and P0 re-proves the recorded councils on chain on every resume | `load_governance` + `manifest_bind` (key `governance`); P0 calls `load_governance P0 1` once a record exists | "C2: P5 records the verified governance", "C2: the manifest holds the four governance addresses", "C2: a swapped governance.json fails the P0 preflight of a resume", "C2: a swapped governance.json stops P2 before regenesis", "C2: P0 re-proves the recorded governance on chain" |
| C3 | Governance floors on chain: for each council, the multisig's `timelock()` is its timelock and holds `PROPOSER_ROLE` there; `owners()` and `threshold()` equal the P0-validated inputs and are a strict majority; `getMinDelay()` equals the input; on 40204 also ≥ 5 owners / ≥ 3 threshold / ≥ 48 h (GOVERNANCE) and ≥ 3 / ≥ 2 / ≥ 1 h (GUARDIAN); the deployer holds no owner seat and no PROPOSER or DEFAULT_ADMIN role on either timelock; the GUARDIAN delay is shorter than the GOVERNANCE delay | `check_governance_onchain` → `council_onchain`, at P0 (once recorded), P1/P2/P4 (`--confirm`), P5, P6, P7 | "C3: P5 checks the councils on chain", the nine "C3: …" failure cases (2-of-5, other owners, 24 h delay, multisig fronting another timelock, not proposer, deployer proposer, deployer admin, unreadable timelock, guardian delay not shorter), "C3: a rehearsal chain holds the councils to its own inputs", "C3: a rehearsal council matching its inputs passes", "C3: P6 fails a council below its inputs", "C3: P7 fails a council below its inputs"; integration "the real councils pass the on-chain floor check", "a 2-of-5 governance council on chain fails" |
| C4 | No authority override (Codex r6 P1): `VALIDATOR_GOVERNANCE` and `VALIDATOR_SLASHER` are always P1's GOVERNANCE. A preset value that differs (or a conflicting `GOVERNANCE`, `GUARDIAN`, `GOVERNANCE_TIMELOCK`, `GOVERNANCE_MULTISIG`, `GUARDIAN_MULTISIG`) fails before regenesis runs. P5 reads `ValidatorRegistry.governance()` and `slasher()` (must be GOVERNANCE) and `pendingGovernance()` (must be 0) from the chain; on `--confirm` the book must list the registry | `load_governance` (preset check, exports); P5 registry block | "C4: a conflicting VALIDATOR_GOVERNANCE is refused before P2 runs", "C4: a refused P2 runs no regenesis", "C4: a conflicting VALIDATOR_SLASHER is refused", "C4: a conflicting GOVERNANCE preset is refused", "C4: regenesis gets VALIDATOR_GOVERNANCE and VALIDATOR_SLASHER = GOVERNANCE", "C4: P5 fails a registry governed by a stale EOA" (+ other slasher, pending transfer, unreadable, `--confirm` without a registry); integration "the real checker alone passes a registry governed by a stale EOA", "P5 fails a registry governed by a stale EOA", "P5 passes a registry governed by this run's GOVERNANCE" |
| C5 | Handover over the exact outputs: P5 sweeps one merged book; every book names the manifest's deployer; the vesting and dormant-ledger contract maps are the ones the manifest recorded. P3 and P4 record their book (`teamVesting`, `dormantLedgers`) when they write it, after checking that it names the run's deployer (C9) and, on `--confirm`, that every contract in it is a CREATE/CREATE2 in this run's broadcasts of that step since block 0 (P4's `GovernanceTimelock`/`GovernanceMultisig` and `governance` must be the run's recorded governance). A `--confirm` step that writes no book, or whose book fails a check, fails; `--confirm` P5 refuses a book its step did not record | `record_output_book` (P3, P4); P5 merge + `manifest_bind` (keys `teamVesting`, `dormantLedgers`) | "#363: a --confirm P3/P4 records the … book it wrote", "#363: … that writes no book fails", "#363 C9: a P3/P4 book naming another deployer fails", "#363: a P3/P4 book listing a … this run did not deploy fails", "#363: a P3 broadcast from before block 0 is no evidence", "#363: a P4 book naming another governance than the run's fails", "#363: --confirm P5 refuses a vesting/dormant-ledger book P3/P4 did not record" (+ recorded control), "C5: P5 records the vesting output", "C5: P5 refuses a vesting output other than the recorded one", "P5 refuses an output from another deployer", "consistent books naming another deployer than the run's fail P5", "P5 fails a deployer role held in the vesting output" |
| C6 | No redeploy over the exact KEEP list (Codex r6 P2): the list's sha256 is recorded at P0 of a fresh run (or at first use) and any other list fails P0/P6. Each row's `contract_name` is the broadcast's Solidity name at the pinned address (`keys` derives it, `pin` refuses a mismatch); `verify` fails a deployment at a pinned address under another name, and a named row with no in-scope deployment at its pin | `manifest_bind` (key `keepListSha256`); `keep_check.sh`: `broadcast_names`, `pin` name check, scanner `rows_at` / `anchored` | "keys names EduForwarder by its broadcast name, Forwarder", "pin refuses a book-key name the broadcasts never deployed", "pin refuses - where the broadcasts show a deployment", "a Forwarder redeployed elsewhere fails under the EduForwarder alias", "a KEEP row named by the book key fails (pinned address deployed as Forwarder)", "a KEEP row name with no deployment at its pin fails", "a deployment at a - row's pinned address fails", "C6: P6 records the KEEP list", "C6: a resume's P0 refuses another KEEP list", plus the redeploy and scanner-failure cases |
| C7 | Fleet on this run's block 0 | P7 passes the manifest's block-0 hash to `fleet_agree.sh` | "P7 fails a fleet that agrees on another genesis than the run's" |
| C8 | Stack book = generator output (Codex 527c80b): P2 runs `scripts/ops/emit-address-table.sh` (through `regenesis.sh`) in fresh-genesis mode with `EMIT_DEPLOYER` = the manifest's deployer, `EMIT_BROADCAST_SINCE` = its block-0 timestamp and `EMIT_OUTPUT` = `ADDRESS_BOOK`. That mode builds the book from this chain's broadcasts only: no `.env.testnet` pin, nothing carried from the previous book, membership from `DeployGenesisMembership` (`EMIT_MEMBERSHIP_SCRIPT`; SBT, MemberBond, vault implementation and proxy kept apart, root aliases updated). A different preset of `EMIT_DEPLOYER`, `DEPLOYER`, `EMIT_OUTPUT`, `EMIT_BROADCAST_SINCE` or `EMIT_FRESH_GENESIS` fails P2 before anything is sent. After a `--confirm` P2 the ceremony re-runs the generator into a scratch file and requires the identical book, requires the book's deployer, ValidatorRegistry and membership entries to be this run's broadcasts, and records the book (`stackBook`). P5 and P6 sweep only that book on `--confirm`, and check it whenever it is recorded. Every address is in one canonical spelling, lowercase: the generator writes every address lowercase whatever case its input had (an EIP-55 checksummed `DEPLOYER_ADDRESS`, as `cast wallet address` prints it, included), `regenesis.sh` passes the deployer lowercase, and the gate compares the canonical forms of both books | P2 preset check + `verify_stack_book` (canonical compare); `stack_book_bound` at P5/P6; `emit-address-table.sh` (`EMIT_*`), `regenesis.sh` (passes `EMIT_DEPLOYER`, fails on a fresh-genesis generator error) | "C8: regenesis gets the fresh-genesis generator inputs from the run manifest", "C8: a conflicting EMIT_DEPLOYER is refused before P2 runs" (+ `DEPLOYER`, `EMIT_OUTPUT`, `EMIT_BROADCAST_SINCE`, `EMIT_FRESH_GENESIS`, each "runs no regenesis"), "C8: P5 refuses a book other than the recorded stack book", "C8: --confirm P5 needs a stack book recorded by P2"; the "generator: …" cases; integration "fresh genesis e2e (run1/run2): P2 deploys through regenesis.sh and the generator, and the book is verified", "… the book names the run's deployer, membership (impl and proxy), root aliases and governance, nothing stale", "… P5 --confirm passes the real checker over the generated book", "a stale EMIT_DEPLOYER stops P2 before any broadcast", "P5 refuses a book edited after P2", "a new owner and registry move the SBT, the vault and the registry, and the book follows"; canonical spelling: "generator: a checksummed EMIT_DEPLOYER is written lowercase", "… a mixed-case GOVERNANCE/GUARDIAN …", "… the book is the same byte for byte whatever case the inputs had", "… every address in a fresh book is lowercase", "… mixed-case .env.testnet pins are written lowercase", "C8: P2 compares the books in one canonical spelling", integration "fresh genesis e2e (run1)" with a checksummed `DEPLOYER_ADDRESS`, `EMIT_DEPLOYER` and membership owner and upper-case council owners, "… every address in the book is lowercase" |
| C9 | One deployer (Codex 3cc160c): the deploy scripts read the deployer from `CEREMONY_DEPLOYER_ADDRESS` before `DEPLOYER_ADDRESS` and derive constructor arguments from it (the DeployAll fee recipients). P0 refuses a preset `CEREMONY_DEPLOYER_ADDRESS`, `DEPLOYER` or `EMIT_DEPLOYER` that is not `DEPLOYER_ADDRESS` byte for byte (another address, empty, another case or spelling) before anything is sent, and every phase then runs with `CEREMONY_DEPLOYER_ADDRESS` = `DEPLOYER_ADDRESS` (which the manifest binds). `regenesis.sh` run on its own refuses the same mismatch. `ScriptEnv.deployerAddress()` reverts when the two inputs name different addresses or a set input is not a non-zero address. Fee recipients: P2 hands DeployAll `TREASURY` (P0 refuses it unset, zero, malformed or the deployer, whenever P2 runs) and the ceremony never sets a fee recipient itself. After a `--confirm` P2, `X402Facilitator.treasury()`, `ModelMarketplace.treasuryAddress()` and `ComputeMarketplace.treasury()` of the contracts in the verified book are read from the chain and must be `TREASURY`, never the deployer; P5 counts any of them that is the deployer as a DEPLOYER-ADMIN failure. Tripwire: `scripts/ci/deployer_input_override_tripwire.sh` (with `--self-test`) | P0 alias check + export; `check_fee_recipients` in `verify_stack_book`; `regenesis.sh` alias check; `ScriptEnv.deployerAddress()` | "C9: P0 refuses CEREMONY_DEPLOYER_ADDRESS=… before P2 runs" (stale, empty, `0X`, no prefix, leading space; `DEPLOYER=`, `EMIT_DEPLOYER=`; each "runs no regenesis"), "C9: P0 refuses a stale CEREMONY_DEPLOYER_ADDRESS before P1's forge", "C9: a dry run refuses a CEREMONY_DEPLOYER_ADDRESS in another case", controls "an exact CEREMONY_DEPLOYER_ADDRESS is accepted", "regenesis/forge phases get CEREMONY_DEPLOYER_ADDRESS = the run's deployer"; "regenesis: CEREMONY_DEPLOYER_ADDRESS=… is refused" (+ exact control); "C9: … fee recipient other than TREASURY fails P2", "C9: a … fee recipient that is the deployer fails P2" (+ unreadable, + matching control), "C9: a TREASURY that is unset / the deployer / zero / malformed stops P2 at P0" (each "runs no regenesis"), "C9: P2 hands regenesis.sh (DeployAll) TREASURY", "C9: P5 fails DEPLOYER-ADMIN when a fee recipient is the deployer" (+ named, unreadable, control); "ScriptEnv C9: deployer inputs …" (8 cases under real forge); integration "a stale CEREMONY_DEPLOYER_ADDRESS stops P2 before any broadcast" |
| C10 | Every broadcasting phase sends once (P1, P2, P3, P4: `SENDS_ONCE_PHASES`). One guard, `sends_once`, runs before a phase sends anything, and the only command that broadcasts, `run_broadcast` (forge for P1/P3/P4, `regenesis.sh` for P2), refuses a phase the guard has not cleared. On `--simulate`/`--confirm` the guard refuses a phase once the run manifest records its output (`governance`, `stackBook`, `teamVesting`, `dormantLedgers`: "Pn is done"); on `--confirm` also while a broadcast record of any script of that phase exists for this chain since the manifest's block 0. P0's stale-book check calls a book this run accounts for (manifest record or this run's broadcasts) done, and never says to move it aside. P2's membership book (`membership.json`, G9) takes the same test at P0; once P2 has sent, P2's own refusal (naming the record step) speaks instead. A fresh `--confirm` run refuses a `contracts/broadcast/` that already holds records for this chain id. The only way back into P2 after it sent is `--confirm --only P2 --record-stack-book`, into P3/P4 `--confirm --only P3|P4 --record-book`, and into a P3L that sent every library script `--confirm --only P3L --record-book`; each sends nothing. Forge must record into `contracts/broadcast/`: the forge output variables are refused by name in every mode, and on `--confirm` P0 refuses a resolved forge config (`forge config --json`) with another broadcast or cache directory. The P2 one it rebuilds the book from this run's broadcasts, runs the P2 gate against the chain and records the book. After any phase has broadcast, no failure message says to re-run it: a P2 gate failure names the record step, a P2 step failure says not to re-run P2 and names the record step for when every step reached the chain, a P1 gate failure resumes at P2 (which re-verifies P1's governance on chain), and a missing `governance.json` after P1 recorded it says P1 is done | `SENT_PHASE`, `gate_fail`/`step_fail`/`after_broadcast`; `sends_once`, `phase_done`, `phase_sent` (over `phase_scripts`, P2's from `P2_BROADCAST_SCRIPTS`), `run_broadcast`; `stale_books`; the P0 broadcast-directory check; the record step | "C10: an identical P1/P3/P4 retry after a failure past its broadcast is refused" (each "calls no broadcasting forge"), "C10: --only P1/P3/P4 after a recorded … is refused at P0 as done, never 'move it aside'" (+ "sends nothing", + "with its book moved aside … still refused"), "C10: a book this run's P4 broadcasts account for is done at P0", "C10: --only P1 after a good P1 is refused as done", "C10: a fresh --confirm run refuses earlier 40204 broadcast records" (+ other chain / dry-run control); the P2 "recovery: …" cases; controls "a book with no record in this run is still refused as another run's", "a first P1 sends and records its governance", "an earlier chain's broadcast does not block P2", "a gate failure before any broadcast resumes at that phase"; tripwires "C10: no phase sends again over this run's broadcasts" (every phase in `PHASES`; negative control: the guard disabled is caught for P1-P4), "C10: the ceremony runs forge and regenesis.sh only through run_broadcast" (negative control: a direct call is flagged), "C10: P2_BROADCAST_SCRIPTS is every script regenesis.sh broadcasts" (+ negative control); integration "fresh genesis e2e (run2)" and "(run1/run2): P2 is refused once the stack book is recorded" |
| C11 | The library that stays in block 0, handed to GOVERNANCE (owner A-6 and the 2026-10-26 decisions): P3L, after P3 and before P4, runs the forge scripts for every r1005 book entry that P1–P3 do not deploy, except the customer DPF set (`DeployDpf02Rbac` … `DeployDpf17Release`) and `DeployQuorumS6` (it needs Dpf02's TenantHierarchy). They run in the fixed order of `library_book.py` (`DeployComplianceRegistry`, `DeployScopedSBTs`, `DeployFederatedLearning`, `DeployAgentDecisionRegistryV2`, `DeployHupRegistries`), and `LIBRARY_SCRIPTS` must equal it. `DeployAgentDecisionRegistryV2` deploys the agent decision registry alone, so the Hermes features have it from block 0 without the DPF set. Every authority input is this run's GOVERNANCE timelock: `ROOT_GOVERNANCE`, `GOVERNANCE`, `KYC_UPDATER` (no extra KYC updater; the IDP signer is granted by proposal after P5) and `HUP_REGISTRY_ADMIN` (no separate CitAgentTimelock). `EXPECTED_IPFS_V3` is computed in the run from that GOVERNANCE (`projectIpfsV3`); a preset other value is refused. Each script sends once (C10, per script): P3L is in `SENDS_ONCE_PHASES` (record `library`, scripts from `library_book.py`), and before each send `sends_once_script` refuses a recorded library and skips a script with a broadcast from this run, clearing `run_broadcast` for that one send only; so a resume `--from P3L` never re-sends, and a recorded library is done. The library book is built from this run's broadcasts, must hold every expected name and nothing else, and is recorded (`library`). P4 takes PatronageLedger's KYC registry from it (a preset other value, or a book P3L did not record, is refused), and P5 sweeps it. P3L also reads two seats the checker does not: the deployer holds no `KYC_UPDATER_ROLE`, and the HUP registries' `owner()` is GOVERNANCE | P3L, `library_book.py build`, `record_output_book P3L library`, P4 KYC from the library, P5 merge | "library: …" (build, missing, unknown, pre-genesis, order tripwire, no DPF/Quorum S6 wired), "ceremony: the dry-run plan runs P3L between P3 and P4", "ceremony P3L: …" (order, authority inputs, projected EXPECTED_IPFS_V3 and its refusal, no projection fails closed, HUP book, resume skips sent scripts, a failed script resumes at P3L, deployer KYC updater, HUP owner, missing TEE registry sends nothing, a preset HUP timelock owner is refused, P5 refuses an unrecorded or missing library book), "ceremony P4: …" (KYC registry from the library book, preset refused, no library book stops P4, an unrecorded one stops --confirm P4) |

Limits, stated plainly. In `--simulate`, P1 deploys nothing, so P2 and P4 check the manifest record but not the chain; the gates still read the chain. The C3 getters are read after two cross-links (the multisig names the timelock and is its proposer); proving that the multisig is the exact `MultisigProposer` code is #320's `CheckDeployedAdmins` (CREATE2 provenance), which P5 runs once #320 is merged. A row whose contract has no broadcast deployment (a vendored or genesis-allocated contract) keeps `contract_name -` with a warning, so only its code, address and implementation are checked. C8 is not checked in `--simulate`: a simulation broadcasts nothing, so `regenesis.sh` writes no book and P5 reads the existing one (it says so). The integration test runs P2 `--confirm` through the real `regenesis.sh` and generator, with the real `DeployValidatorRegistry` and a stand-in `DeployGenesisMembership` with #331's file name, inputs and broadcast shape (it skips #331's governance provenance checks, which need the real P1 contracts; the r1005 `DeployCoreMembership` is in the project and must not run). The other ceremonies `regenesis.sh` runs (DeployAll, the AA stack, and so on) are skipped there, and a forge shim stands in for the keystore. A fresh-genesis book has no AA pins from `.env.testnet`, so an AA contract (EntryPoint included) is in the book only if this chain's `DeployAA` broadcast created it.

### 4.2 Private-devnet tooling: `rpc_receipt_retry_proxy.py`

A Citrate node can answer null to `eth_getTransactionByHash` and `eth_getTransactionReceipt` for a transaction that has left the mempool but whose block is not stored yet. Forge then gives up on the receipt of a transaction that is mined a moment later, and a ceremony step stops part-way. `forge script --resume` does not recover: it miscounts the nonce. Until the node behaviour changes, rehearsals against a **private local devnet** put this proxy between forge and the node:

```bash
python3 -I scripts/genesis/rpc_receipt_retry_proxy.py --listen 18755 --upstream http://127.0.0.1:8545 &
RPC_URL=http://127.0.0.1:18755 bash scripts/genesis/genesis_ceremony.sh --confirm --account …
```

For those two methods only, a null answer is re-asked for up to 20 s. Everything else passes through byte for byte, and it never invents an answer. It listens on 127.0.0.1 and refuses a non-loopback upstream: it is genesis tooling for a private devnet, never a fleet or public node. Tests: `tests/test_rpc_receipt_retry_proxy.py`. The node behaviour is chain#397.

## 5. Rehearsal (1 on 2026-11-13, 2 on 2026-11-24)

Run the whole of §6 against a rehearsal network built from the release candidate, with rehearsal holder addresses (rehearsal 1) or the real holder addresses (rehearsal 2). In addition:

1. **Dry run** offline with the final inputs: `bash scripts/genesis/genesis_ceremony.sh`. It must print the full plan with no gate failure.
2. **Simulate** against a fork of the rehearsal chain at block 0, or a fresh local node from the release binary: `RPC_URL=http://127.0.0.1:8545 bash scripts/genesis/genesis_ceremony.sh --simulate`.
3. Run §6 for real on the rehearsal network.
4. **Freeze the address book** (rehearsal 1 only):
   ```bash
   ADDRESS_BOOK=contracts/addresses/40204.json BROADCAST_DIR=contracts/broadcast \
     bash scripts/genesis/keep_check.sh keys contracts,aaStack > KEEP_KEYS.tsv
   # mark ERC-1967 proxies "yes" in column 4; review every row, and every WARNING
   # (a row with no broadcast deployment gets contract_name "-": redeploy detection is off for it)
   RPC=<rehearsal rpc> ADDRESS_BOOK=contracts/addresses/40204.json BROADCAST_DIR=contracts/broadcast \
     bash scripts/genesis/keep_check.sh pin KEEP_KEYS.tsv > scripts/genesis/KEEP_LIST.genesis.tsv
   ```
   `contract_name` is the Solidity name the broadcasts recorded at the address, not the book key: the book's `EduForwarder` is the contract `Forwarder` (renamed by `emit-address-table.sh`), and an ERC-1967 proxy row is `ERC1967Proxy`. `keys` writes those names; `pin` refuses a row whose name differs from the broadcasts, and a `-` where they show a deployment.
   Commit `KEEP_LIST.genesis.tsv` in a reviewed PR. Contracts whose constructor takes holder addresses (the P1 governance pair, and every contract governed by it) move when rehearsal holders are replaced by the real ones, so **re-pin at rehearsal 2** with the real holder addresses and review the diff: only those expected entries may change. From this point an address change needs an explicit, reviewed re-pin. Addresses that depend on the deployer nonce (PatronageLedger, plain-CREATE deploys) only match if the genesis replays the exact same transaction sequence; the rehearsal shows which ones do.
5. **Governance drills** (rehearsal only, never on the genesis chain):
   - a GOVERNANCE proposal approved 3-of-5, queued, executed after 48 h (shorten nothing: run it across the rehearsal window, or use a rehearsal-profile delay and record that you did);
   - a GUARDIAN veto of a queued GOVERNANCE operation;
   - a proposal left unexecuted past 14 days reverts `ProposalExpired`;
   - **pending #324:** a GUARDIAN attempt to cancel a GOVERNANCE operation that removes the guardian's own role is refused.
6. Record the evidence (commands, outputs, block numbers) in the C2 sprint's EVIDENCE file.

## 6. Genesis cut (2026-12-01)

Coordinate on the federation tracking issue with the MAC lane. Each step is announced before it runs. Abort criteria are in §8.

### 6.1 Pre-cut gates

- [ ] #320 and #324 merged, including the guardian self-removal guard. The subsidy value merged.
- [ ] G1 merged: the final genesis profile, selected explicitly by `genesis_profile` in the release config; chain id and genesis hash in the consensus fingerprint.
- [ ] Release binary built from `main` at the release tag. Record its sha256; every node checks it (`EXPECTED_BIN_SHA256`).
- [ ] Rehearsal 2 passed end to end; `KEEP_LIST.genesis.tsv` committed.
- [ ] Key ceremony done: 5 + 3 holder addresses, ≥ 4 operator staker addresses, the faucet signer address. All in the genesis profile and the ceremony env.
- [ ] Offline dry run of `genesis_ceremony.sh` with the final env passes.
- [ ] TOK1B genesis only: `TOK1B_MEMBERSHIP_MINT` in `core/consensus/src/tx_size.rs` is set to the block-0 MemberSBTv2 address from the final book (never guessed), and the genesis builder's GenesisCheck runs `tx_size::check_compiled_membership_mint` over the block-0 state it built: the address must have code in block 0. Until it is set only direct 0x0131 calls may carry large (up to 960 KiB) calldata, so every mint through the contract would fail. The constant is consensus source: re-declare `consensus/FINGERPRINT.toml` in the same PR as the TOK1B entry in `tok1b_hardening::TOK1B_HARDENED_GENESES`.
- [ ] TOK1B genesis only: `TOK1B_ENTRY_POINT` in the same file is set to the block-0 ERC-4337 EntryPoint from the final book and checked with `tx_size::check_compiled_entry_point` the same way. A member mints from its hybrid PQAccount (owner round 3 item 1 + round 8 item 5), so the mint arrives as `EntryPoint.handleOps([op])`; until both constants are set no wrapped mint gets the 960 KiB cap and every member mint is refused.

### 6.2 Reset the nodes

On each fleet node, as root, after staging the release binary at `$BIN.new`:

```bash
EXPECTED_BIN_SHA256=<release sha256> bash scripts/genesis/reset_node.sh \
  --coinbase <this operator's staker address> \
  --validator-registry <ValidatorRegistry address from the frozen book> \
  --activation-height <OPEN>            # dry run: prints the plan
# then the same command with --confirm
```

The script aborts before touching the binary or the data dir unless the watchdog timer, the watchdog service and the node all report inactive after the stop. The old data dir is moved to `.citrate.pregenesis-<ts>`, never deleted. `proposer.key` is not carried: each node mints a fresh consensus key on first start. New operator hosts that were never on a previous chain start from their own provisioning instead (producer runbook, C3).

### 6.3 Start the chain

1. Start the first producer **alone**. Read block 0 and record the genesis hash. Compare it to the hash computed from the genesis profile at the release commit. They must match.
   Start it with `--bootstrap` (an empty bootstrap list). A node that has bootstrap nodes never completes initial sync on an empty chain until it hears a peer (chain#489), so the first producer with a bootstrap list waits forever and seals nothing.
2. Start the remaining producers and RPC nodes, one at a time.
3. Each operator copies its node's `proposer.key` **public key** to the chain team for registration. The private key stays on the node.
4. `FLEET_RPCS=<all endpoints> EXPECTED_GENESIS_HASH=<hash> bash scripts/genesis/fleet_agree.sh` must report `FLEET AGREE`.

### 6.4 Contract ceremony

From a clean checkout of the release tag, on the ceremony host, with the ceremony env loaded (no raw keys in it):

```bash
bash scripts/genesis/genesis_ceremony.sh                                  # offline plan
RPC_URL=<loopback rpc> bash scripts/genesis/genesis_ceremony.sh --simulate
RPC_URL=<loopback rpc> bash scripts/genesis/genesis_ceremony.sh --confirm --account <deployer keystore name>
```

| Phase | Does | Gate |
|---|---|---|
| P0 | Inputs, floors, tools, scripts present; chain id, block-0 hash and timestamp, remote-RPC authorization, deployer seat; deployer nonce 0 on a fresh start. A fresh run then writes the run manifest `GENESIS_OUT_DIR/ceremony-run.json` (run id, mode, chain id, block-0 hash and timestamp, deployer address, keystore account name) and refuses to start over an existing one; every resume re-reads it and stops unless chain, block 0, deployer, account and mode all match. Runs on **every** `--simulate`/`--confirm` invocation, including `--from` and `--only` resumes (only the nonce-0 check is skipped on a resume). A fresh run records the KEEP list's sha256; once the manifest records them, a resume also re-checks the KEEP list hash and re-proves the recorded councils on chain (§4.1 C2, C3, C6) | Any failure stops before a transaction. A missing or malformed manifest on a resume is a failure |
| P1 | GOVERNANCE and GUARDIAN: each a TimelockController fronted by a MultisigProposer. The GUARDIAN timelock gets CANCELLER only on GOVERNANCE (pending #324). The deployer renounces in the same run | The deploy script's own postconditions |
| P2 | Runs once (§4.1 C10). The contract stack via `scripts/ops/regenesis.sh --reroll --with-aa --genesis-membership`, with GOVERNANCE, GUARDIAN, VALIDATOR_GOVERNANCE and VALIDATOR_SLASHER set from P1's output. Membership is deployed by chain#331's `DeployGenesisMembership` (GOVERNANCE_TIMELOCK / GOVERNANCE_MULTISIG and `governance.json` from P1, `MEMBERSHIP_GRANTOR`, book `membership.json` in the output directory), never by the r1005 `DeployCoreMembership`; P0 refuses a tree without the script (#331 not merged). A different preset value in the environment stops the phase (§4.1 C4); on `--confirm` the councils are first checked on chain (C3). `regenesis.sh` then writes `ADDRESS_BOOK` with `emit-address-table.sh` in fresh-genesis mode, bound to the manifest's deployer and block 0 (C8) | regenesis exit status; on `--confirm`, the book equals a re-run of the generator, its deployer, ValidatorRegistry and membership entries are this run's broadcasts, and it is recorded in the manifest (C8) |
| P3 | Team vesting wallets from `TEAM_VESTING_FILE` | The deploy script's checks; `team-vesting.json` names the run's deployer, lists only this run's deployments, and is recorded in the manifest (§4.1 C5) |
| P4 | FederatedRoundLedger and PatronageLedger, dormant, admin = GOVERNANCE timelock | The deploy script's governance check; `dormant-ledgers.json` names the run's deployer and governance, lists only this run's deployments, and is recorded in the manifest (§4.1 C5) |
| P5 | `CheckDeployedAdmins` over one merged book, `p5-admin-book.json` in `GENESIS_OUT_DIR`: the address book plus the `contracts` of every P1/P3/P4 output (all three on `--confirm`). Every book (the address book and each output) must name the run manifest's deployer, so stale books that agree on another deployer are refused before the checker runs; the merge also refuses an output with no contracts or a reused name, so the checker sweeps every ceremony contract through the one book it always reads. The report must carry exactly one summary line per class. Before the checker: both councils on chain (§4.1 C3), the outputs bound to the manifest (C5), and `ValidatorRegistry.governance()`/`slasher()` = GOVERNANCE with nothing pending (C4) | **`FACTORY-ADMIN 0` and `DEPLOYER-ADMIN 0`**, councils at the floors, registry governed by GOVERNANCE |
| P6 | Councils on chain (C3); the KEEP list must be the one the manifest recorded (C6). Then `keep_check.sh verify` against `KEEP_LIST.genesis.tsv`, reading every broadcast record of this chain id (`run-latest.json` and every timestamped `run-<ts>.json`) recorded since the manifest's block-0 timestamp; no in-scope record at all, or a `broadcast/multi/` record, fails | Every frozen address has the frozen code; a kept contract deployed anywhere but its pinned address fails; a pinned address deployed under another contract name than its row's, or a named row with no deployment at its pin, fails; a broadcast that cannot be scanned, or a scanner that crashes, fails the gate |
| P7 | Councils on chain (C3); `fleet_agree.sh`, with the run manifest's block-0 hash as the expected genesis | All endpoints are on this run's block 0 and agree on the tip |

The phase outputs (`governance.json`, `team-vesting.json`, `dormant-ledgers.json`) live in one directory, `GENESIS_OUT_DIR` (default `contracts/genesis`; it must be that directory or one below it). A phase that writes one of them refuses to start while the file already exists. If this run has no record of the file, it is an earlier run's or a simulation's output: move it aside. If the run manifest records it, or this run's broadcasts of that phase exist, the phase is done: P0 says so, and the book must stay where it is (moving it aside does not re-open the phase; its guard still refuses). A fresh `--confirm` run also needs a `contracts/broadcast/` with no records for chain 40204 (a clean checkout). Forge must record into that directory, because the sends-once guard reads it there: the ceremony and `regenesis.sh` refuse `FOUNDRY_BROADCAST`, `FOUNDRY_CACHE_PATH`, `FOUNDRY_CACHE`, `FOUNDRY_PROFILE`, `FOUNDRY_CONFIG` and their `DAPP_` forms in any case (`forge_output_check.py` says why each), and on `--confirm` (`regenesis.sh --broadcast`) refuse a config that forge resolves to another broadcast or cache directory, such as one from a global `~/.foundry/foundry.toml`. Unset them, or move that file aside, before the ceremony. The same names in `contracts/.env` or the repo root's `.env` (forge loads both) are refused too. The resolved config is read once, at P0 of each invocation, and trusted for the rest of it: do not edit `foundry.toml`, a profile or `~/.foundry/foundry.toml` while an invocation runs. The checks run with the interpreter in `PY` (the ceremony) and `PYTHON` (`regenesis.sh`), default `python3`: leave both unset, since another interpreter there replaces the checks.

A script that stops part-way (the RPC drops, the node dies) still leaves a forge record, `run-*.json`, listing the transactions it never sent (`"hash": null`) and the unconfirmed ones in `"pending"`, with no receipts. The ceremony counts a script as sent, and a deployment as made, only from a complete record: every transaction has a hash and a receipt with status `0x1`, and nothing is pending. A script with a partial record is neither: every guard, resume (`--from`) and record step (`--record-book`, `--record-stack-book`) refuses it with "<script> stopped part-way" and never sends it again. Stop and escalate (§6.4). Before any book is recorded (P2's stack book, P3, P3L, P4), every address in it must also have code on chain.

A failed phase prints the safe way on. Before a phase has broadcast, that is the exact `--from Pn` to resume with. After it has broadcast, the message never says to re-run it (§4.1 C10):

- **P2 gate failed after the broadcast** (the book does not verify, a fee recipient is wrong, the book cannot be recorded). Fix the cause, then run `--confirm --only P2 --record-stack-book --account <name>`. It sends nothing: it rebuilds the book from this run's broadcasts, runs the P2 gate against the chain and records the book. Then resume with `--from P3`. A plain `--only P2` or `--from P2` is refused while this run's P2 broadcasts exist, and once the book is recorded.
- **P2 step failed** (`regenesis.sh` stopped). Read `contracts/broadcast/` and the chain first. If every step reached the chain (only the book generation failed), use the record step above. If a step is missing on chain, stop and escalate: the ceremony has no partial-P2 resume.
- **P1 gate failed after the broadcast.** Fix the cause, then resume with `--from P2`; P2 and every later gate re-verify P1's governance on chain before using it.
- **P3 or P4 failed after the broadcast** (including its output book not recording). Read `contracts/broadcast/` and the chain first; if the step did not complete, stop and escalate. The phase refuses to start again while this run's broadcasts of it exist, so an identical retry sends nothing. Once the book in `GENESIS_OUT_DIR` is the one the step wrote, run `--confirm --only P3 --record-book --account <name>` (or `P4`). It sends nothing: it runs the phase's book checks (the run's deployer; every contract a deployment in this run's broadcasts of the step; for P4, the run's governance) and records the book. Then resume with `--from P4` (or `P5`). `--confirm` P5 refuses a book its phase did not record.
- **P3L failed after the broadcast.** If a library script stopped part-way, `--confirm --from P3L` sends only the scripts with no broadcast from this run. If every script sent and the library book is built but did not record (P0 then calls P3L done), fix the cause and run `--confirm --only P3L --record-book --account <name>`. It sends nothing: it needs this run's broadcast of every library script, builds the book from them, records it and runs P3L's seat checks. Then resume with `--from P4`.
- **Any other phase that failed after broadcasting part of its transactions** is never re-run blindly: read `contracts/broadcast/` and the chain first. The phase itself refuses to start again while this run's broadcasts of it exist, so an identical retry sends nothing.

### 6.5 Validators and finality

1. Register the ≥ 4 producers into ValidatorRegistry with their stake (C2 D7) before the go/no-go check.
2. The go/no-go needs ≥ 4 producers and finality running (C3).

### 6.6 After the cut

1. Regenerate the address book from the ceremony outputs; diff it against the frozen book (P6 already proved the addresses). Fan out per [`REROLL_FANOUT.md`](../ceremony/REROLL_FANOUT.md).
2. Record the genesis hash, the release sha256 and the ceremony evidence in the genesis spec §4 and the sprint EVIDENCE file.
3. Re-enable the height watchdog on each node once the chain is past the activation height and every node is at the tip.
4. Retire the deployer keystore.

## 7. Governance after the handover

### 7.1 A change

1. A GOVERNANCE holder proposes an operation on the GOVERNANCE MultisigProposer. Two more approve (3-of-5).
2. The multisig schedules it on the GOVERNANCE TimelockController. It waits at least 48 h.
3. The multisig executes it. An approved proposal that isn't executed within **14 days** expires, and re-proposing starts a new id.

### 7.2 A veto

The GUARDIAN 2-of-3 schedules `cancel(id)` on its own timelock and executes it after the guardian delay, which is shorter than the 48 h governance delay, so the veto lands in time. The guardian can only cancel; it can't propose or execute on GOVERNANCE.

### 7.3 Removing the guardian (pending #324)

GOVERNANCE can always replace a compromised or hostile guardian after its 48 h delay. Owner decision 2026-10-19: the guardian's veto covers every GOVERNANCE operation **except** one that revokes or replaces the guardian's own role. Until that guard is merged, this guarantee does not hold, and the genesis must not proceed without it.

## 8. Abort and rollback

Abort, and announce it, if any of these happens:

- the block-0 hash differs from the one computed at the release commit, or `fleet_agree.sh` fails;
- any P0–P7 gate fails and the fix isn't a resumable input correction;
- `DEPLOYER-ADMIN` or `FACTORY-ADMIN` is not 0;
- a frozen address has different code (P6), unless the owner approves a re-pin in writing.

Before the public announcement, the chain can be cut again: every node keeps its archived data dir, and `reset_node.sh` runs again with the same inputs. After the announcement, a fix is a governance operation or a soft fork, not a re-cut.

## 9. Older runbooks

- [`REROLL_2026-09-28_RUNBOOK.md`](../ceremony/REROLL_2026-09-28_RUNBOOK.md): superseded by this runbook.
- [`I64S1_REROLL_RUNBOOK.md`](../ceremony/I64S1_REROLL_RUNBOOK.md), [`CEREMONY_CHECKLIST.md`](../ceremony/CEREMONY_CHECKLIST.md), [`GUIDED_OPERATOR_FLOW.md`](../ceremony/GUIDED_OPERATOR_FLOW.md): historical; read for context only.
