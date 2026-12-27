export type Address = string
export type AddressMap = Record<string, Address>

export const chainId: number
export const chainName: string
export const rpcUrl: string
export const explorerUrl: string
export const deployer: Address
export const deployedAt: string
/** block-0 hash of the network this book describes */
export const genesisHash: string

export const bookKind: 'tok1b'
export const contracts: AddressMap
export const aaStack: {
  EntryPoint: Address
  PQAccount: Address
  PQAccountFactory: Address
  Paymaster: Address
  SenderCreator?: Address
  GuardianRecoveryModule?: Address
  GuardianRecoveryModuleV2?: Address
}
export const precompiles: AddressMap
export const membership: {
  MemberSBTv2: Address
  NodeGrantPool?: Address
  CitrateMemberSBT: null
  MembershipStakeVault: null
}
export const memberSBTv2: Address
/** @deprecated The legacy contract is absent on TOK1B. */
export const memberSBT: null
/** @deprecated The legacy vault is absent on TOK1B. */
export const membershipVault: null
/** Holder PQAccounts. Look up these labels separately from getAddress. */
export const accounts: AddressMap

export interface AddressBook {
  chainId: number
  chainName: string
  rpcUrl: string
  explorerUrl: string
  deployer: Address
  deployedAt: string
  genesisHash: string
  contracts: AddressMap
  bookKind: string
  placeholder: boolean
  accounts: AddressMap
  aaStack?: AddressMap
  precompiles: AddressMap
  CitrateMemberSBT?: Address
  MembershipStakeVault?: Address
  [k: string]: unknown
}

export const raw: AddressBook

export function flatten(src?: Partial<AddressBook>): AddressMap
export function getAddress(name: string): Address

export interface DriftResult {
  ok: boolean
  missing: string[]
  mismatched: Array<{ name: string; expected: string | number; actual: unknown }>
  extra: string[]
}

/** Compare a candidate address set against canonical (case-insensitive). */
export function checkDrift(candidate: Partial<AddressBook> | AddressMap,
  options?: { canonical?: AddressBook; subset?: boolean }): DriftResult
