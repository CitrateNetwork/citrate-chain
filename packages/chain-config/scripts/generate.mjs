#!/usr/bin/env node
// Refresh the package's embedded snapshot from the canonical source of truth,
// citrate-chain/contracts/addresses/40204.json. This is the ONLY thing that
// should ever write src/addresses.40204.json — never hand-edit it.
//
//   node scripts/generate.mjs           # regenerate the embedded snapshot
//   node scripts/generate.mjs --check   # exit 1 if the embedded snapshot has
//                                       # drifted from canonical (CI gate)
//
// Run (or --check) this in citrate-chain CI after every re-roll so the
// published @citratelabs/chain-config can never lag the on-chain book.
import { readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, resolve } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const CANONICAL = resolve(here, '../../../contracts/addresses/40204.json')
const CUT = resolve(here, '../../../core/consensus/src/tok1b_cut.rs')
const EMBEDDED = resolve(here, '../src/addresses.40204.json')

const check = process.argv.includes('--check')

let canonical
try {
  canonical = readFileSync(CANONICAL, 'utf8')
} catch {
  console.error(`[chain-config] canonical source not found at ${CANONICAL}`)
  console.error('[chain-config] run this from within the citrate-chain repo (it reads the sibling 40204.json).')
  process.exit(1)
}
// normalize (parse+stringify) so formatting never causes a false drift
const book = JSON.parse(canonical)
// Match the compiled block-0 bytes, independent of the book and its archived predecessors.
const cut = readFileSync(CUT, 'utf8')
const bytes = /^pub const GENESIS: \[u8; 32\] = \[([^\]]+)\];/m.exec(cut)?.[1]
const hash = bytes?.match(/0x[0-9a-f]{2}/gi)?.map(b => b.slice(2)).join('')
if (book.chainId !== 40204 || book.bookKind !== 'tok1b' || book.placeholder !== false ||
    !/^pub const PLACEHOLDER: bool = false;$/m.test(cut) ||
    !/^pub const CHAIN_ID: u64 = 40204;$/m.test(cut) ||
    hash?.length !== 64 || book.genesisHash !== '0x' + hash.toLowerCase() ||
    'aaStack' in book || 'CitrateMemberSBT' in book || 'MembershipStakeVault' in book) {
  throw new Error('[chain-config] expected the final TOK1B root book matching tok1b_cut.rs')
}
for (const [group, names] of [
  ['contracts', ['EntryPoint', 'PQAccount', 'PQAccountFactory', 'Paymaster', 'MemberSBTv2']],
  ['precompiles', ['Mldsa65Verify', 'StarkVerify']],
  ['accounts', ['producer:0']],
]) {
  const entries = book[group]
  for (const key of new Set([...names, ...Object.keys(entries ?? {})])) {
    if (typeof entries?.[key] !== 'string' || !/^0x(?!0{40}$)[0-9a-fA-F]{40}$/.test(entries[key])) {
      throw new Error(`[chain-config] missing or invalid ${group}.${key}`)
    }
  }
}
const normalized = JSON.stringify(book, null, 2) + '\n'

if (check) {
  let embedded = ''
  try { embedded = readFileSync(EMBEDDED, 'utf8') } catch {}
  if (embedded !== normalized) {
    console.error('[chain-config] DRIFT: embedded snapshot is stale vs canonical 40204.json.')
    console.error('[chain-config] run `node scripts/generate.mjs` and commit the result.')
    process.exit(1)
  }
  console.log('[chain-config] embedded snapshot matches canonical 40204.json ✓')
  process.exit(0)
}

writeFileSync(EMBEDDED, normalized)
console.log(`[chain-config] regenerated ${EMBEDDED} from canonical 40204.json`)
