#!/usr/bin/env node
// Drift gate for consumer repos. Compares a repo's vendored address file against
// canonical @citratelabs/chain-config. Exit 1 on drift so CI fails loudly
// after a re-roll instead of shipping dead addresses.
//
//   citrate-chain-config check <path-to-vendored-json> [--canonical <path>] [--subset]
//
// <path> may be a 40204.json-shaped file, an { "contracts": {...} } file, or a
// flat { "Name": "0x..." } map. With --canonical, compare against that file
// (e.g. the sibling citrate-chain/contracts/addresses/40204.json in an on-disk
// federation checkout) instead of the package's embedded snapshot.
//
// --subset: require at least one matching address. Retired or unknown names still fail.
import { readFileSync } from 'node:fs'
import { checkDrift } from '../src/index.mjs'

const argv = process.argv.slice(2)
const cmd = argv[0]
if (cmd !== 'check') {
  console.error('usage: citrate-chain-config check <path-to-vendored-json> [--canonical <path>] [--subset]')
  process.exit(2)
}
const target = argv[1]
if (!target) { console.error('error: missing <path-to-vendored-json>'); process.exit(2) }

let subset = false
let canonicalPath
for (let i = 2; i < argv.length; ++i) {
  if (argv[i] === '--subset') subset = true
  else if (argv[i] === '--canonical' && !canonicalPath && argv[i + 1] && !argv[i + 1].startsWith('--')) {
    canonicalPath = argv[++i]
  } else {
    console.error(`error: invalid or incomplete option ${argv[i]}`)
    process.exit(2)
  }
}

const read = path => JSON.parse(readFileSync(path, 'utf8'))
let result
try {
  const canonical = canonicalPath ? read(canonicalPath) : undefined
  result = checkDrift(read(target), { canonical, subset })
} catch (error) {
  console.error(error.message)
  process.exit(2)
}

if (result.ok) {
  console.log(`[chain-config] ${target} matches canonical${subset ? ' (subset)' : ''} ✓`)
  process.exit(0)
}
console.error(`[chain-config] DRIFT in ${target}:`)
if (result.extra.length) console.error(`  unknown names: ${result.extra.join(', ')}`)
if (subset && !result.extra.length && !result.mismatched.length) console.error('  no pins supplied')
if (!subset && result.missing.length) console.error(`  missing (${result.missing.length}): ${result.missing.join(', ')}`)
for (const m of result.mismatched) console.error(`  mismatch ${m.name}: vendored ${m.actual} != canonical ${m.expected}`)
console.error('\n[chain-config] re-sync this repo from canonical 40204.json before merging.')
process.exit(1)
