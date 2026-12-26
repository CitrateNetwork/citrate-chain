// @citratelabs/chain-config — canonical Citrate 40204 config.
// Import these instead of vendoring raw addresses. Regenerated from
// citrate-chain/contracts/addresses/40204.json (see scripts/generate.mjs).
import book from './addresses.40204.json' with { type: 'json' }

export const chainId = book.chainId
export const chainName = book.chainName
export const rpcUrl = book.rpcUrl
export const explorerUrl = book.explorerUrl
export const deployer = book.deployer
export const deployedAt = book.deployedAt
/** block-0 hash of the network this book describes: compare with eth_getBlockByNumber(0x0).hash at boot */
export const genesisHash = book.genesisHash

export const bookKind = book.bookKind
export const contracts = book.contracts
export const precompiles = book.precompiles
/** Holder PQAccounts, kept separate from the named contracts in getAddress. */
export const accounts = book.accounts

// The TOK1B root lists these in contracts. Mirror the federation schema 2 projections.
const select = names => Object.fromEntries(
  names.filter(name => Object.hasOwn(contracts, name)).map(name => [name, contracts[name]])
)
export const aaStack = select([
  'EntryPoint', 'PQAccount', 'PQAccountFactory', 'Paymaster', 'SenderCreator',
  'GuardianRecoveryModule', 'GuardianRecoveryModuleV2',
])
export const membership = {
  CitrateMemberSBT: null, MembershipStakeVault: null,
  ...select(['MemberSBTv2', 'NodeGrantPool']),
}
export const memberSBTv2 = contracts.MemberSBTv2
/** The retired membership contracts have different interfaces from MemberSBTv2. */
export const memberSBT = membership.CitrateMemberSBT
export const membershipVault = membership.MembershipStakeVault

/** the whole canonical book, if you need something not surfaced above */
export const raw = book

const norm = (a) => (typeof a === 'string' ? a.toLowerCase() : a)

// Also accept legacy and partial inputs so comparisons report stale or conflicting pins.
export function flatten(src = book) {
  const out = new Map()
  const put = (k, v, section) => {
    if (out.has(k) && norm(out.get(k)) !== norm(v)) {
      throw new Error(`[chain-config] conflicting addresses for ${k}: ${out.get(k)} vs ${v} (${section})`)
    }
    out.set(k, v)
  }
  for (const [k, v] of Object.entries(src.contracts || {})) put(k, v, 'contracts')
  for (const [k, v] of Object.entries(src.aaStack || {})) put(k, v, 'aaStack')
  for (const [k, v] of Object.entries(src.precompiles || {})) put(k, v, 'precompiles')
  if (src.CitrateMemberSBT) put('CitrateMemberSBT', src.CitrateMemberSBT, 'top-level')
  if (src.MembershipStakeVault) put('MembershipStakeVault', src.MembershipStakeVault, 'top-level')
  return Object.fromEntries(out)
}

/** Look up one address by name across all sections. Throws if unknown. */
export function getAddress(name) {
  const flat = flatten()
  if (!Object.hasOwn(flat, name)) throw new Error(`[chain-config] unknown contract: ${name}`)
  return flat[name]
}

/**
 * Compare a candidate address set against canonical. Accepts either a parsed
 * 40204.json-shaped object, an { contracts: {...} } object, or a flat
 * name->address map. Address comparison is case-insensitive (checksum-agnostic).
 * Check identity where supplied. A subset may omit pins but cannot contain unknown names.
 */
export function checkDrift(candidate, { canonical = book, subset = false } = {}) {
  const identity = ['chainId', 'bookKind', 'genesisHash']
  if (!identity.every(k => norm(canonical?.[k]) === norm(book[k])) ||
      canonical.placeholder !== false || !canonical.contracts?.PQAccountFactory ||
      !canonical.precompiles?.Mldsa65Verify) {
    throw new Error('[chain-config] expected the TOK1B root book for this package')
  }
  const expected = flatten(canonical)
  const structured = candidate && (candidate.contracts || candidate.aaStack || candidate.precompiles)
  const actual = structured ? flatten(candidate) : (candidate ?? {})
  const missing = []
  const mismatched = []
  for (const name of identity) {
    if (structured && Object.hasOwn(candidate, name) && norm(candidate[name]) !== norm(canonical[name])) {
      mismatched.push({ name, expected: canonical[name], actual: candidate[name] })
    }
  }
  for (const [name, addr] of Object.entries(expected)) {
    if (!Object.hasOwn(actual, name)) { missing.push(name); continue }
    if (norm(actual[name]) !== norm(addr)) mismatched.push({ name, expected: addr, actual: actual[name] })
  }
  const extra = Object.keys(actual).filter(n => !Object.hasOwn(expected, n))
  const covered = subset ? Object.keys(actual).length > 0 : missing.length === 0
  return { ok: covered && !mismatched.length && !extra.length, missing, mismatched, extra }
}
