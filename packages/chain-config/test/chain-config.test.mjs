import { test } from 'node:test'
import assert from 'node:assert/strict'
import { copyFileSync, mkdirSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, resolve } from 'node:path'
import {
  chainId, genesisHash, accounts, contracts, aaStack, precompiles, memberSBT, membershipVault,
  flatten, getAddress, checkDrift, raw,
} from '../src/index.mjs'
import * as api from '../src/index.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const embedded = JSON.parse(readFileSync(resolve(here, '../src/addresses.40204.json'), 'utf8'))

const root = resolve(here, '../../../contracts/addresses/40204.json')
const archive = resolve(here, '../../../contracts/addresses/r1007/40204.root.json')

test('exports match the canonical TOK1B root, including the raw subpath', () => {
  assert.deepEqual(embedded, JSON.parse(readFileSync(root, 'utf8')))
  assert.deepEqual(raw, embedded)
  assert.equal(chainId, 40204)
  assert.equal(api.bookKind, 'tok1b')
  assert.equal(genesisHash, '0xe369690404ecbcaeeeca7e9706ee0398e25c8d35e49c9752ff3fa94fdcdff82e')
  assert.deepEqual(contracts, embedded.contracts)
  assert.deepEqual(precompiles, embedded.precompiles)
  assert.deepEqual(accounts, embedded.accounts)
  assert.throws(() => getAddress('producer:0'), /unknown contract/)
})

test('AA and membership projections follow federation schema 2', () => {
  const names = ['EntryPoint', 'PQAccount', 'PQAccountFactory', 'Paymaster',
    'SenderCreator', 'GuardianRecoveryModule', 'GuardianRecoveryModuleV2']
  assert.deepEqual(aaStack, Object.fromEntries(names.map(n => [n, embedded.contracts[n]])))
  assert.equal(memberSBT, null)
  assert.equal(membershipVault, null)
  assert.equal(api.memberSBTv2, embedded.contracts.MemberSBTv2)
  assert.deepEqual(api.membership, {
    CitrateMemberSBT: null, MembershipStakeVault: null,
    MemberSBTv2: embedded.contracts.MemberSBTv2, NodeGrantPool: embedded.contracts.NodeGrantPool,
  })
})

test('the snapshot excludes retired names and inherited properties', () => {
  for (const gone of ['CitrateMemberSBT', 'MembershipStakeVault', 'CitrateWalletFactory',
    'LiquidStakingPool', 'QuorumAnchorRegistry', 'CitAgentTimelock', 'TenantHierarchy',
    'X402Facilitator', 'Bundler', 'toString', '__proto__']) {
    assert.throws(() => getAddress(gone), /unknown contract/)
  }
})

test('flatten covers contracts and precompiles exactly once', () => {
  assert.deepEqual(flatten(), { ...embedded.contracts, ...embedded.precompiles })
  assert.equal(getAddress('Mldsa65Verify'), '0x' + '0123'.padStart(40, '0'))
  assert.equal(getAddress('StarkVerify'), '0x' + '0131'.padStart(40, '0'))
})

test('flatten throws when one name maps to two different addresses', () => {
  const corrupt = {
    contracts: { CitrateMemberSBT: '0x1111111111111111111111111111111111111111' },
    CitrateMemberSBT: '0x2222222222222222222222222222222222222222',
  }
  assert.throws(() => flatten(corrupt), /conflicting addresses for CitrateMemberSBT/)
  const crossSection = {
    contracts: { EntryPoint: '0x1111111111111111111111111111111111111111' },
    aaStack: { EntryPoint: '0x2222222222222222222222222222222222222222' },
  }
  assert.throws(() => flatten(crossSection), /conflicting addresses for EntryPoint/)
})

test('getAddress resolves and throws on unknown', () => {
  assert.equal(getAddress('PQAccountFactory'), embedded.contracts.PQAccountFactory)
  assert.throws(() => getAddress('NoSuchContract'), /unknown contract/)
})

test('checkDrift passes on an identical book', () => {
  assert.equal(checkDrift(raw).ok, true)
  assert.equal(checkDrift(flatten()).ok, true)
})

test('checkDrift flags a mutated address', () => {
  const bad = flatten()
  bad.PQAccountFactory = '0xdeadbeef00000000000000000000000000000000'
  const r = checkDrift(bad)
  assert.equal(r.ok, false)
  assert.equal(r.mismatched.length, 1)
  assert.equal(r.mismatched[0].name, 'PQAccountFactory')
})

test('checkDrift flags a missing address', () => {
  const partial = flatten()
  delete partial.MemberSBTv2
  const r = checkDrift(partial)
  assert.equal(r.ok, false)
  assert.ok(r.missing.includes('MemberSBTv2'))
})

test('checkDrift is checksum/case-insensitive', () => {
  const flat = flatten()
  const upper = Object.fromEntries(Object.entries(flat).map(([k, v]) => [k, v.toUpperCase().replace('0X', '0x')]))
  assert.equal(checkDrift(upper).ok, true)
})

// --- CLI --subset mode (for repos that pin an intentional slice, e.g. radar) ---
import { execFileSync } from 'node:child_process'
import { writeFileSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'

const CLI = resolve(here, '../bin/check.mjs')
const tmp = mkdtempSync(resolve(tmpdir(), 'cc-subset-'))
const runCli = (args) => {
  try { execFileSync('node', [CLI, ...args], { stdio: 'pipe' }); return 0 }
  catch (e) { return e.status ?? 1 }
}

test('CLI --subset passes a partial book whose pinned addresses all match', () => {
  const flat = flatten()
  const partial = { PQAccountFactory: flat.PQAccountFactory, EntryPoint: flat.EntryPoint }
  const p = resolve(tmp, 'partial-ok.json'); writeFileSync(p, JSON.stringify(partial))
  assert.equal(runCli(['check', p, '--subset']), 0)
  // without --subset the same partial file fails (missing the rest of the book)
  assert.equal(runCli(['check', p]), 1)
})

test('CLI --subset still fails on a mismatched pinned address', () => {
  const bad = { PQAccountFactory: '0xdeadbeef00000000000000000000000000000000' }
  const p = resolve(tmp, 'partial-bad.json'); writeFileSync(p, JSON.stringify(bad))
  assert.equal(runCli(['check', p, '--subset']), 1)
})

test('checkDrift checks network identity even when every address matches', () => {
  for (const patch of [{ chainId: 1 }, { genesisHash: '0x00' }, { bookKind: 'r1007' }]) {
    assert.equal(checkDrift({ ...raw, ...patch }).ok, false)
  }
})

test('CLI checks root and refuses the archive with or without explicit canonical input', () => {
  for (const opts of [[], ['--canonical', root]]) {
    assert.equal(runCli(['check', root, ...opts]), 0)
    assert.equal(runCli(['check', archive, ...opts]), 1)
    assert.equal(runCli(['check', archive, '--subset', ...opts]), 1)
  }
  assert.notEqual(runCli(['check', archive, '--canonical', archive]), 0)
})

test('CLI --subset requires at least one current pin and no retired or unknown pins', () => {
  for (const candidate of [{}, { CitrateWallet: '0x1234' }, { ...flatten(), CitrateWallet: '0x1234' },
    { contracts: { EntryPoint: contracts.EntryPoint }, genesisHash: '0x00' }]) {
    const path = resolve(tmp, 'stale.json')
    writeFileSync(path, JSON.stringify(candidate))
    assert.equal(runCli(['check', path, '--subset']), 1)
  }
})

test('generation rejects the archive, a rehearsal, a changed genesis and missing PQ contracts', () => {
  // Reproduce the package layout in isolation so no test writes to a real book.
  const copy = mkdtempSync(resolve(tmp, 'generation-'))
  const script = 'packages/chain-config/scripts/generate.mjs'
  const cut = 'core/consensus/src/tok1b_cut.rs'
  const input = 'contracts/addresses/40204.json'
  const snapshot = 'packages/chain-config/src/addresses.40204.json'
  for (const rel of [script, cut, input, snapshot]) {
    mkdirSync(dirname(resolve(copy, rel)), { recursive: true })
    copyFileSync(resolve(here, '../../..', rel), resolve(copy, rel))
  }
  const check = () => execFileSync(process.execPath, [resolve(copy, script), '--check'], { stdio: 'pipe' })
  check()
  const missing = structuredClone(raw)
  delete missing.contracts.PQAccountFactory
  for (const invalid of [JSON.parse(readFileSync(archive, 'utf8')), { ...raw, placeholder: true },
    { ...raw, genesisHash: '0x' + '00'.repeat(32) }, missing]) {
    // Matching invalid copies must fail even when the snapshot and source are byte-identical.
    for (const rel of [input, snapshot]) {
      writeFileSync(resolve(copy, rel), JSON.stringify(invalid, null, 2) + '\n')
    }
    assert.throws(check, /expected the final TOK1B root book|missing or invalid contracts.PQAccountFactory/)
  }
})
