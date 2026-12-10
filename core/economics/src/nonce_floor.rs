// citrate/core/economics/src/nonce_floor.rs
//
// TOK1B GEN-S1 N1-7, INV-S4 (planset 02 §6, D-7; interface X10 in codex/LOG.md):
// cross-genesis replay defence, the nonce half.
//
// The TOK1B genesis keeps chain id 40204. An EIP-155 signature (and a native V2
// signature) binds a transaction to the chain id, not to the genesis, so every
// transaction signed on an earlier 40204 genesis is valid bytes on the new one at the
// same nonce. Block 0 therefore starts every address that signed on an earlier 40204
// genesis at a nonce above anything it signed there:
//
//   nonce_0(A) = max(alloc nonce of A, max over earlier geneses g of n_g(A) + margin)
//
// where n_g(A) is A's account nonce (the NEXT nonce, one above the highest it used) at
// the final head of g, raised to its pending nonce if A had transactions in that node's
// pool at the cut, and margin = GENESIS_NONCE_FLOOR_MARGIN (1,000, for transactions
// signed but never mined). Every code-less account of g is floored, n = 0 included: an
// account that never mined may still hold a signed nonce-0 transaction.
//
// Residual: an address with no state and no pooled transaction on any earlier 40204
// genesis that holds a never-broadcast signed transaction is not floored. Only a chain
// id change removes it; the chain id stays 40204 (D-7). Execution requires `tx.nonce == state nonce` and the mempool
// refuses `tx.nonce < state nonce`, so no admission rule beyond the floor is needed.
//
// Only code-less accounts get a floor: a contract never signs, and a non-zero nonce on
// a contract address would block a later CREATE2 at that address (EIP-684). An EIP-7702
// delegation designator (code 0xef0100 || address) marks an account that still signs,
// so it counts as code-less here (7702 is not enabled on any 40204 chain today).
//
// GenesisCheck (specs/tla/tok1b/GenesisCheck.tla, INV_S4) asks
// NonceFloor[a] >= PriorNonce[a] + NonceMargin with PriorNonce the highest nonce seen.
// Here the prior value is the next nonce (highest seen + 1), so the obligation holds
// with one to spare.
//
// PANIC-S1 G2: on the genesis path, so production code here may not panic.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::string_slice
    )
)]

use crate::genesis::{GenesisAccount, GenesisConfig};
use citrate_execution::types::Address;
use primitive_types::U256;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The snapshot file schema this module reads.
pub const SNAPSHOT_SCHEMA: &str = "tok1b-nonce-floor-snapshot/1";

/// The margin above a prior nonce (salt-economics.toml `[genesis] nonce_floor_margin`).
pub fn default_margin() -> Result<u64, NonceFloorError> {
    u64::try_from(crate::generated::GENESIS_NONCE_FLOOR_MARGIN)
        .map_err(|_| NonceFloorError::MarginOutOfRange)
}

/// The chain whose earlier geneses are floored (salt-economics.toml `[genesis] chain_id`).
pub fn floored_chain_id() -> Result<u64, NonceFloorError> {
    u64::try_from(crate::generated::GENESIS_CHAIN_ID)
        .map_err(|_| NonceFloorError::ChainIdOutOfRange)
}

/// One account at the final head of an earlier genesis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorAccount {
    /// 20-byte address, `0x` + 40 lowercase hex.
    pub address: String,
    /// The account nonce at the head (eth_getTransactionCount): one above the highest used.
    pub nonce: u64,
    /// Whether the account holds code at the head.
    pub has_code: bool,
}

/// The final-head snapshot of one earlier genesis (one JSON file per chain).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorChainSnapshot {
    pub schema: String,
    pub chain_id: u64,
    /// Block-0 hash, `0x` + 64 lowercase hex.
    pub genesis: String,
    pub head_height: u64,
    /// `0x` + 64 lowercase hex.
    pub head_hash: String,
    /// Every account of the prior state (nonce 0 included) and every pooled sender,
    /// strictly ascending by address.
    pub accounts: Vec<PriorAccount>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NonceFloorError {
    #[error("no earlier genesis snapshot given: the floor would be empty")]
    NoSnapshots,
    #[error("the nonce floor margin must be at least 1")]
    ZeroMargin,
    #[error("the nonce floor margin does not fit a u64")]
    MarginOutOfRange,
    #[error("the floored chain id does not fit a u64")]
    ChainIdOutOfRange,
    #[error("snapshot {genesis}: schema {got:?}, expected {SNAPSHOT_SCHEMA:?}")]
    Schema { genesis: String, got: String },
    #[error("snapshot {genesis}: chain id {got}, but only chain {expected} is floored")]
    WrongChain {
        genesis: String,
        expected: u64,
        got: u64,
    },
    #[error("snapshot {0}: the same genesis is given twice")]
    DuplicateGenesis(String),
    #[error("snapshot {genesis}: {field} {value:?} is not 0x + {len} lowercase hex")]
    BadHex {
        genesis: String,
        field: &'static str,
        value: String,
        len: usize,
    },
    #[error("snapshot {genesis}: accounts are not strictly ascending at {address}")]
    Unsorted { genesis: String, address: String },
    #[error("address {0}: prior nonce plus margin overflows")]
    Overflow(String),
    #[error("address {0}: a genesis account with code would get a nonce floor")]
    FlooredContract(String),
    #[error("address {0}: a pending sender is a contract in the snapshot")]
    PendingFromContract(String),
    #[error("genesis config chain id {got}, but the floor is for chain {expected}")]
    ConfigChain { expected: u64, got: u64 },
}

/// One address whose genesis nonce is below its floor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonceFloorViolation {
    pub address: [u8; 20],
    pub floor: u64,
    /// `None` when the genesis config has no account for the address.
    pub got: Option<u64>,
}

fn parse_hex<const N: usize>(
    genesis: &str,
    field: &'static str,
    value: &str,
) -> Result<[u8; N], NonceFloorError> {
    let bad = || NonceFloorError::BadHex {
        genesis: genesis.to_string(),
        field,
        value: value.to_string(),
        len: N.saturating_mul(2),
    };
    let digits = value.strip_prefix("0x").ok_or_else(bad)?;
    if digits.len() != N.saturating_mul(2)
        || !digits
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(bad());
    }
    let bytes = hex::decode(digits).map_err(|_| bad())?;
    <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| bad())
}

/// Contract code, as opposed to none or an EIP-7702 delegation designator
/// (`0xef0100` || 20-byte address), which sits on an account that still signs.
fn is_contract_code(code_hex: &str) -> bool {
    let c = code_hex.to_ascii_lowercase();
    let body = c.strip_prefix("0x").unwrap_or(&c);
    !(body.is_empty() || (body.starts_with("ef0100") && body.len() == 46))
}

fn hex20(a: &[u8; 20]) -> String {
    format!("0x{}", hex::encode(a))
}

/// A snapshot from the output of `state-dump <data-dir>` (node/src/bin/state_dump.rs,
/// format `citrate-state-dump-v1`, run on a STOPPED node of the earlier genesis) plus
/// the head it was taken at, which the operator reads from that node's RPC
/// (`eth_getBlockByNumber(0)` for `genesis`, the head block for `head_*`). Keeps every
/// account, nonce 0 included, with whether it has contract code; balances and storage
/// are not carried. Pooled senders are added with [`with_pending_senders`].
pub fn from_state_dump(
    dump_json: &str,
    chain_id: u64,
    genesis: &str,
    head_height: u64,
    head_hash: &str,
) -> Result<PriorChainSnapshot, NonceFloorError> {
    #[derive(Deserialize)]
    struct Dump {
        format: String,
        accounts: Vec<DumpAccount>,
    }
    #[derive(Deserialize)]
    struct DumpAccount {
        address: String,
        nonce: u64,
        #[serde(default)]
        code: Option<String>,
    }
    let dump: Dump = serde_json::from_str(dump_json).map_err(|e| NonceFloorError::Schema {
        genesis: genesis.to_string(),
        got: format!("state dump does not parse: {e}"),
    })?;
    if dump.format != "citrate-state-dump-v1" {
        return Err(NonceFloorError::Schema {
            genesis: genesis.to_string(),
            got: dump.format,
        });
    }
    let accounts = dump
        .accounts
        .into_iter()
        .map(|a| PriorAccount {
            address: a.address,
            nonce: a.nonce,
            has_code: a.code.is_some_and(|c| is_contract_code(&c)),
        })
        .collect();
    Ok(PriorChainSnapshot {
        schema: SNAPSHOT_SCHEMA.to_string(),
        chain_id,
        genesis: genesis.to_string(),
        head_height,
        head_hash: head_hash.to_string(),
        accounts,
    })
}

/// Merge the senders in the prior node's transaction pool at the cut into `snapshot`
/// (`txpool_content` / the pool's pending set, each sender with its PENDING next nonce).
/// A sender may be absent from state (its first transaction never mined) or have a
/// pending nonce above its state nonce; both raise its floor. The result keeps address
/// order and the larger nonce per address. A pending sender that is a contract in the
/// snapshot is refused (a contract does not sign; the input is wrong).
pub fn with_pending_senders(
    mut snapshot: PriorChainSnapshot,
    pending: Vec<PriorAccount>,
) -> Result<PriorChainSnapshot, NonceFloorError> {
    let g = snapshot.genesis.clone();
    let mut by_addr: BTreeMap<[u8; 20], PriorAccount> = BTreeMap::new();
    for a in snapshot.accounts.drain(..) {
        let addr: [u8; 20] = parse_hex(&g, "address", &a.address)?;
        by_addr.insert(addr, a);
    }
    for p in pending {
        let addr: [u8; 20] = parse_hex(&g, "address", &p.address)?;
        match by_addr.get_mut(&addr) {
            Some(existing) if existing.has_code || p.has_code => {
                return Err(NonceFloorError::PendingFromContract(p.address));
            }
            Some(existing) => existing.nonce = existing.nonce.max(p.nonce),
            None if p.has_code => return Err(NonceFloorError::PendingFromContract(p.address)),
            None => {
                by_addr.insert(addr, p);
            }
        }
    }
    snapshot.accounts = by_addr.into_values().collect();
    Ok(snapshot)
}

/// The floor of every address that signed on an earlier genesis of `chain_id`.
///
/// Refuses: no snapshot, a zero margin, a snapshot of another schema or chain id, the
/// same genesis twice, malformed hex, accounts not strictly ascending, an overflow. The
/// result does not depend on the order of `snapshots`.
pub fn compute_nonce_floors(
    chain_id: u64,
    snapshots: &[PriorChainSnapshot],
    margin: u64,
) -> Result<BTreeMap<[u8; 20], u64>, NonceFloorError> {
    if snapshots.is_empty() {
        return Err(NonceFloorError::NoSnapshots);
    }
    if margin == 0 {
        return Err(NonceFloorError::ZeroMargin);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut floors: BTreeMap<[u8; 20], u64> = BTreeMap::new();
    for s in snapshots {
        let g = s.genesis.as_str();
        if s.schema != SNAPSHOT_SCHEMA {
            return Err(NonceFloorError::Schema {
                genesis: g.to_string(),
                got: s.schema.clone(),
            });
        }
        if s.chain_id != chain_id {
            return Err(NonceFloorError::WrongChain {
                genesis: g.to_string(),
                expected: chain_id,
                got: s.chain_id,
            });
        }
        let genesis: [u8; 32] = parse_hex(g, "genesis", g)?;
        let _head: [u8; 32] = parse_hex(g, "head_hash", &s.head_hash)?;
        if !seen.insert(genesis) {
            return Err(NonceFloorError::DuplicateGenesis(g.to_string()));
        }
        let mut prev: Option<[u8; 20]> = None;
        for a in &s.accounts {
            let addr: [u8; 20] = parse_hex(g, "address", &a.address)?;
            if prev.is_some_and(|p| p >= addr) {
                return Err(NonceFloorError::Unsorted {
                    genesis: g.to_string(),
                    address: a.address.clone(),
                });
            }
            prev = Some(addr);
            if a.has_code {
                continue;
            }
            let floor = a
                .nonce
                .checked_add(margin)
                .ok_or_else(|| NonceFloorError::Overflow(a.address.clone()))?;
            let entry = floors.entry(addr).or_insert(0);
            *entry = (*entry).max(floor);
        }
    }
    Ok(floors)
}

/// Raise every floored address's nonce in `config` to its floor. An address with no
/// genesis account gets a zero-balance, code-less account at its floor, appended in
/// address order (so the result is deterministic). A floored address that holds code
/// in the config (a block-0 system contract) is refused.
pub fn apply_nonce_floors(
    config: &mut GenesisConfig,
    chain_id: u64,
    floors: &BTreeMap<[u8; 20], u64>,
) -> Result<(), NonceFloorError> {
    if config.chain_id != chain_id {
        return Err(NonceFloorError::ConfigChain {
            expected: chain_id,
            got: config.chain_id,
        });
    }
    let mut remaining = floors.clone();
    for account in &mut config.accounts {
        if let Some(floor) = remaining.remove(&account.address.0) {
            if account.code.is_some() {
                return Err(NonceFloorError::FlooredContract(hex20(&account.address.0)));
            }
            account.nonce = account.nonce.max(floor);
        }
    }
    for (addr, floor) in remaining {
        config.accounts.push(GenesisAccount {
            address: Address(addr),
            balance: U256::zero(),
            nonce: floor,
            code: None,
            storage: Vec::new(),
        });
    }
    Ok(())
}

/// Every floored address whose genesis nonce is below its floor (empty = INV-S4's
/// nonce half holds for this config). GenesisCheck on the real values (N1-4) and the
/// genesis builder (N1-1) call this on the final config.
pub fn check_nonce_floors(
    config: &GenesisConfig,
    floors: &BTreeMap<[u8; 20], u64>,
) -> Vec<NonceFloorViolation> {
    let nonces: BTreeMap<[u8; 20], u64> = config
        .accounts
        .iter()
        .map(|a| (a.address.0, a.nonce))
        .collect();
    floors
        .iter()
        .filter_map(|(addr, &floor)| match nonces.get(addr) {
            Some(&n) if n >= floor => None,
            got => Some(NonceFloorViolation {
                address: *addr,
                floor,
                got: got.copied(),
            }),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: u64 = 40204;
    const G1: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
    const G2: &str = "0x2222222222222222222222222222222222222222222222222222222222222222";

    fn addr(b: u8) -> String {
        format!("0x{}", hex::encode([b; 20]))
    }

    fn acct(b: u8, next: u64, has_code: bool) -> PriorAccount {
        PriorAccount {
            address: addr(b),
            nonce: next,
            has_code,
        }
    }

    fn snap(genesis: &str, accounts: Vec<PriorAccount>) -> PriorChainSnapshot {
        PriorChainSnapshot {
            schema: SNAPSHOT_SCHEMA.to_string(),
            chain_id: CHAIN,
            genesis: genesis.to_string(),
            head_height: 100,
            head_hash: G1.to_string(),
            accounts,
        }
    }

    fn config(accounts: Vec<GenesisAccount>) -> GenesisConfig {
        GenesisConfig {
            chain_id: CHAIN,
            accounts,
            ..GenesisConfig::default()
        }
    }

    #[test]
    fn margin_and_chain_come_from_salt_economics_toml() {
        assert_eq!(default_margin(), Ok(1_000));
        assert_eq!(floored_chain_id(), Ok(CHAIN));
    }

    #[test]
    fn floor_is_prior_next_nonce_plus_margin_max_over_chains() {
        let f = compute_nonce_floors(
            CHAIN,
            &[
                snap(G1, vec![acct(0xA1, 8, false), acct(0xA2, 3, false)]),
                snap(G2, vec![acct(0xA1, 2, false), acct(0xA3, 1, false)]),
            ],
            1_000,
        )
        .expect("floors");
        assert_eq!(f.get(&[0xA1; 20]), Some(&1_008), "max over chains");
        assert_eq!(f.get(&[0xA2; 20]), Some(&1_003));
        assert_eq!(f.get(&[0xA3; 20]), Some(&1_001));
        assert_eq!(f.len(), 3);
    }

    #[test]
    fn tla_obligation_holds_for_the_highest_nonce_seen() {
        // GenesisCheck INV_S4: NonceFloor >= PriorNonce + NonceMargin, PriorNonce = the
        // highest nonce used = next nonce - 1.
        let f = compute_nonce_floors(CHAIN, &[snap(G1, vec![acct(0xA1, 8, false)])], 1_000)
            .expect("floors");
        let highest_seen = 8 - 1;
        assert!(f[&[0xA1; 20]] >= highest_seen + 1_000);
        assert!(
            f[&[0xA1; 20]] > 8,
            "above every nonce the address ever used"
        );
    }

    #[test]
    fn contracts_get_no_floor_but_never_mined_accounts_do() {
        // TOK-REV-2 P1 on #531: a code-less account at next nonce 0 may hold a signed
        // but never mined nonce-0 transaction (a dropped first send, a pre-signed
        // deploy), valid bytes on the new 40204 genesis. It is floored at 0 + margin,
        // as GenesisCheckSmall's addr2 (PriorNonce 0 -> NonceFloor 1000).
        let f = compute_nonce_floors(
            CHAIN,
            &[snap(G1, vec![acct(0xA1, 0, false), acct(0xC1, 5, true)])],
            1_000,
        )
        .expect("floors");
        assert_eq!(f, BTreeMap::from([([0xA1; 20], 1_000)]), "{f:?}");
    }

    #[test]
    fn pending_senders_raise_the_floor() {
        // Senders in the prior node's pool at the cut (txpool content), with their
        // pending nonce: an address not in state at all, and one whose pending nonce is
        // above its state nonce.
        let s = snap(G1, vec![acct(0xA1, 3, false), acct(0xC1, 5, true)]);
        let s = with_pending_senders(s, vec![acct(0xA1, 9, false), acct(0xB0, 2, false)])
            .expect("merge");
        assert_eq!(
            s.accounts,
            vec![
                acct(0xA1, 9, false),
                acct(0xB0, 2, false),
                acct(0xC1, 5, true)
            ],
            "merged in address order, max nonce per address"
        );
        let f = compute_nonce_floors(CHAIN, std::slice::from_ref(&s), 1_000).expect("floors");
        assert_eq!(f.get(&[0xA1; 20]), Some(&1_009));
        assert_eq!(f.get(&[0xB0; 20]), Some(&1_002));
        assert!(matches!(
            with_pending_senders(s, vec![acct(0xC1, 1, true)]),
            Err(NonceFloorError::PendingFromContract(_))
        ));
    }

    #[test]
    fn order_of_snapshots_does_not_matter() {
        let a = snap(G1, vec![acct(0xA1, 8, false)]);
        let b = snap(G2, vec![acct(0xA1, 20, false), acct(0xA2, 1, false)]);
        assert_eq!(
            compute_nonce_floors(CHAIN, &[a.clone(), b.clone()], 1_000),
            compute_nonce_floors(CHAIN, &[b, a], 1_000)
        );
    }

    #[test]
    fn refusals() {
        let ok = snap(G1, vec![acct(0xA1, 1, false)]);
        assert_eq!(
            compute_nonce_floors(CHAIN, &[], 1_000),
            Err(NonceFloorError::NoSnapshots)
        );
        assert_eq!(
            compute_nonce_floors(CHAIN, std::slice::from_ref(&ok), 0),
            Err(NonceFloorError::ZeroMargin)
        );
        let mut other = ok.clone();
        other.chain_id = 1;
        assert!(matches!(
            compute_nonce_floors(CHAIN, &[other], 1_000),
            Err(NonceFloorError::WrongChain { got: 1, .. })
        ));
        let mut schema = ok.clone();
        schema.schema = "v0".into();
        assert!(matches!(
            compute_nonce_floors(CHAIN, &[schema], 1_000),
            Err(NonceFloorError::Schema { .. })
        ));
        assert_eq!(
            compute_nonce_floors(CHAIN, &[ok.clone(), ok.clone()], 1_000),
            Err(NonceFloorError::DuplicateGenesis(G1.into()))
        );
        let unsorted = snap(G1, vec![acct(0xA2, 1, false), acct(0xA1, 1, false)]);
        assert!(matches!(
            compute_nonce_floors(CHAIN, &[unsorted], 1_000),
            Err(NonceFloorError::Unsorted { .. })
        ));
        let dup = snap(G1, vec![acct(0xA1, 1, false), acct(0xA1, 2, false)]);
        assert!(matches!(
            compute_nonce_floors(CHAIN, &[dup], 1_000),
            Err(NonceFloorError::Unsorted { .. })
        ));
        let mut upper = ok.clone();
        upper.accounts[0].address = upper.accounts[0].address.to_uppercase().replace("0X", "0x");
        assert!(matches!(
            compute_nonce_floors(CHAIN, &[upper], 1_000),
            Err(NonceFloorError::BadHex {
                field: "address",
                ..
            })
        ));
        let mut short = ok.clone();
        short.genesis = "0x11".into();
        assert!(matches!(
            compute_nonce_floors(CHAIN, &[short], 1_000),
            Err(NonceFloorError::BadHex {
                field: "genesis",
                ..
            })
        ));
        let big = snap(G1, vec![acct(0xA1, u64::MAX - 1, false)]);
        assert!(matches!(
            compute_nonce_floors(CHAIN, &[big], 1_000),
            Err(NonceFloorError::Overflow(_))
        ));
    }

    #[test]
    fn apply_raises_existing_adds_missing_and_refuses_contracts() {
        let floors = BTreeMap::from([
            ([0xA2; 20], 1_003),
            ([0xA1; 20], 1_008),
            ([0xB0; 20], 1_001),
        ]);
        let funded = GenesisAccount {
            address: Address([0xA1; 20]),
            balance: U256::from(5u8),
            nonce: 2,
            code: None,
            storage: vec![],
        };
        let high = GenesisAccount {
            address: Address([0xB0; 20]),
            balance: U256::zero(),
            nonce: 5_000,
            code: None,
            storage: vec![],
        };
        let mut c = config(vec![funded, high]);
        apply_nonce_floors(&mut c, CHAIN, &floors).expect("apply");
        let n: Vec<_> = c
            .accounts
            .iter()
            .map(|a| (a.address.0[0], a.nonce, a.balance))
            .collect();
        assert_eq!(
            n,
            vec![
                (0xA1, 1_008, U256::from(5u8)),
                (0xB0, 5_000, U256::zero()),
                (0xA2, 1_003, U256::zero())
            ],
            "raised, kept when already above, appended in address order"
        );
        assert!(check_nonce_floors(&c, &floors).is_empty());
        assert!(
            c.validate().is_ok(),
            "zero-balance floor accounts keep the config valid"
        );

        // Applying twice changes nothing.
        let before: Vec<_> = c.accounts.iter().map(|a| (a.address.0, a.nonce)).collect();
        apply_nonce_floors(&mut c, CHAIN, &floors).expect("apply again");
        let after: Vec<_> = c.accounts.iter().map(|a| (a.address.0, a.nonce)).collect();
        assert_eq!(before, after);

        let contract = GenesisAccount {
            address: Address([0xA1; 20]),
            balance: U256::zero(),
            nonce: 1,
            code: Some(vec![0x60, 0x00]),
            storage: vec![],
        };
        let mut c2 = config(vec![contract]);
        assert!(matches!(
            apply_nonce_floors(&mut c2, CHAIN, &floors),
            Err(NonceFloorError::FlooredContract(_))
        ));
        let mut c3 = config(vec![]);
        c3.chain_id = 1337;
        assert!(matches!(
            apply_nonce_floors(&mut c3, CHAIN, &floors),
            Err(NonceFloorError::ConfigChain { got: 1337, .. })
        ));
    }

    #[test]
    fn check_reports_low_and_missing() {
        let floors = BTreeMap::from([([0xA1; 20], 1_008), ([0xA2; 20], 1_003)]);
        let low = GenesisAccount {
            address: Address([0xA1; 20]),
            balance: U256::zero(),
            nonce: 1_007,
            code: None,
            storage: vec![],
        };
        let v = check_nonce_floors(&config(vec![low]), &floors);
        assert_eq!(
            v,
            vec![
                NonceFloorViolation {
                    address: [0xA1; 20],
                    floor: 1_008,
                    got: Some(1_007)
                },
                NonceFloorViolation {
                    address: [0xA2; 20],
                    floor: 1_003,
                    got: None
                },
            ]
        );
    }

    #[test]
    fn snapshot_from_a_state_dump() {
        let dump = r#"{"format":"citrate-state-dump-v1","stateRoot":"0x00","accounts":[
            {"address":"0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1","balance":"0x5","nonce":8,"storage":{}},
            {"address":"0xb2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2","balance":"0x5","nonce":0,"storage":{}},
            {"address":"0xc3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3","balance":"0x0","nonce":3,"code":"0x6000","storage":{}}]}"#;
        let s = from_state_dump(dump, CHAIN, G1, 100, G2).expect("parses");
        assert_eq!(
            s.accounts,
            vec![
                acct(0xA1, 8, false),
                acct(0xB2, 0, false),
                acct(0xC3, 3, true)
            ],
            "every account kept (nonce 0 too), code as a flag"
        );
        let f = compute_nonce_floors(CHAIN, &[s], 1_000).expect("floors");
        assert_eq!(
            f,
            BTreeMap::from([([0xA1; 20], 1_008), ([0xB2; 20], 1_000)])
        );
        assert!(matches!(
            from_state_dump(r#"{"format":"other","accounts":[]}"#, CHAIN, G1, 1, G2),
            Err(NonceFloorError::Schema { .. })
        ));
        assert!(from_state_dump("not json", CHAIN, G1, 1, G2).is_err());
    }

    #[test]
    fn a_7702_delegated_eoa_is_a_signer_not_a_contract() {
        // TOK-REV-2 P3: an EIP-7702 delegation designator (0xef0100 || address) is
        // code on an account that still signs. Not enabled on any 40204 chain today
        // (tx_auth knows types 0, 1, 2 only); if it ever is, such accounts are floored.
        let dump = r#"{"format":"citrate-state-dump-v1","accounts":[
            {"address":"0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1","nonce":4,
             "code":"0xef0100b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"}]}"#;
        let s = from_state_dump(dump, CHAIN, G1, 1, G2).expect("parses");
        assert_eq!(s.accounts, vec![acct(0xA1, 4, false)]);
    }

    #[test]
    fn snapshot_json_round_trips() {
        let s = snap(G1, vec![acct(0xA1, 8, false)]);
        let json = serde_json::to_string(&s).expect("ser");
        let back: PriorChainSnapshot = serde_json::from_str(&json).expect("de");
        assert_eq!(back, s);
    }
}
