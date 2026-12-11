//! TOK1B emission profile of a genesis (ECON-S1 E1-1; crosswalk X4).
//!
//! The TOK1B time-based emission rule (`citrate_economics::tok1b_emission`) replaces the
//! legacy reward path ONLY on a genesis listed in [`TOK1B_EMISSION_PROFILES`], keyed by
//! (chain id, block-0 hash) like [`crate::hardening::GENESIS_ACTIVATIONS`] and
//! [`crate::genesis_params::GENESIS_CHAIN_PARAMS`], because r1005, r1006, r1007 and the
//! TOK1B genesis all run chain id 40204. A genesis without an entry (every release genesis
//! that exists today) keeps its reward rule exactly: the table is consulted by nothing else,
//! and no existing table, fingerprint rendering or schedule changes.
//!
//! The TOK1B genesis entry is added by GEN-S1 (N1-1, the block-0 builder) with the block-0
//! hash, the EMISSION_POOL holder address and the beta start; mainnet T0 is set by a later
//! release at mainnet activation. Until then this table is empty.
//!
//! Data source of every field: the compiled table [`TOK1B_EMISSION_PROFILES`] in this file.

/// The compiled emission inputs of one TOK1B genesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tok1bEmissionProfile {
    /// The account holding the EMISSION_POOL bucket at block 0. Emission debits it and never
    /// mints (INV-S1).
    pub emission_pool_holder: [u8; 20],
    /// Beta start (the genesis timestamp): the flat beta release counts from here (INV-E7).
    pub beta_start_secs: u64,
    /// Mainnet T0, `None` until mainnet activation; no halving-schedule emission before it
    /// (INV-E2).
    pub mainnet_t0_secs: Option<u64>,
    /// Number of selected-chain producer timestamps whose median is the emission clock.
    /// Odd and at least 1.
    pub clock_window: u32,
    /// The block-0 ValidatorRegistryV2 (owner decision 2026-12-10, D1): the settlement pays a
    /// proposer's share only to the owner of the operator token its validator key is bound to
    /// there, and counts the beta cap (INV-E9) against that owner. Never zero: the policy is
    /// always on with the profile.
    pub validator_registry_v2: [u8; 20],
}

/// Why a profile is unusable. A node refuses to start on a genesis whose profile fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileError {
    /// The pool holder is the zero address.
    ZeroPoolHolder,
    /// The clock window is zero or even.
    BadClockWindow(u32),
    /// T0 is before the beta start.
    T0BeforeBetaStart,
    /// The ValidatorRegistryV2 is the zero address (the D1 payee policy would be off).
    ZeroValidatorRegistry,
}

impl std::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroPoolHolder => write!(f, "TOK1B emission pool holder is the zero address"),
            Self::BadClockWindow(n) => {
                write!(f, "TOK1B emission clock window {n} (need odd, >= 1)")
            }
            Self::T0BeforeBetaStart => write!(f, "TOK1B mainnet T0 is before the beta start"),
            Self::ZeroValidatorRegistry => {
                write!(f, "TOK1B validator registry (V2) is the zero address")
            }
        }
    }
}

impl std::error::Error for ProfileError {}

impl Tok1bEmissionProfile {
    /// Check the profile's own consistency.
    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.emission_pool_holder == [0u8; 20] {
            return Err(ProfileError::ZeroPoolHolder);
        }
        if self.validator_registry_v2 == [0u8; 20] {
            return Err(ProfileError::ZeroValidatorRegistry);
        }
        if self.clock_window.checked_rem(2) != Some(1) {
            return Err(ProfileError::BadClockWindow(self.clock_window));
        }
        if let Some(t0) = self.mainnet_t0_secs {
            if t0 < self.beta_start_secs {
                return Err(ProfileError::T0BeforeBetaStart);
            }
        }
        Ok(())
    }

    /// The stable `name=value` rendering, for the TOK1B genesis's consensus fingerprint
    /// (bound by GEN-S1 with the TOK1B genesis entry).
    pub fn render(&self) -> String {
        format!(
            "emission_pool_holder=0x{},beta_start_secs={},mainnet_t0_secs={},clock_window={},\
             validator_registry_v2=0x{}",
            hex::encode(self.emission_pool_holder),
            self.beta_start_secs,
            self.mainnet_t0_secs
                .map(|t| t.to_string())
                .unwrap_or_else(|| "unset".into()),
            self.clock_window,
            hex::encode(self.validator_registry_v2)
        )
    }
}

/// TOK1B emission profiles compiled into this release, keyed by (chain id, block-0 hash): the
/// network cut's genesis ([`crate::tok1b_cut`]). Beta start = the genesis timestamp; mainnet T0
/// unset (a later release sets it at mainnet activation); the clock window is
/// [`TOK1B_EMISSION_CLOCK_WINDOW`]; the D1 payee registry is the block-0 ValidatorRegistryV2.
pub const TOK1B_EMISSION_PROFILES: &[(u64, [u8; 32], Tok1bEmissionProfile)] = &[(
    crate::tok1b_cut::CHAIN_ID,
    crate::tok1b_cut::GENESIS,
    Tok1bEmissionProfile {
        emission_pool_holder: crate::tok1b_cut::EMISSION_POOL_HOLDER,
        beta_start_secs: crate::tok1b_cut::GENESIS_TIMESTAMP,
        mainnet_t0_secs: None,
        clock_window: TOK1B_EMISSION_CLOCK_WINDOW,
        validator_registry_v2: crate::tok1b_cut::VALIDATOR_REGISTRY_V2,
    },
)];

/// The emission clock median window of the compiled profile: salt-economics.toml
/// `clock_median_window` (citrate-economics `generated::EMISSION_CLOCK_MEDIAN_WINDOW`, which
/// `tok1b_emission` requires at rule resolution and a cut test compares).
pub const TOK1B_EMISSION_CLOCK_WINDOW: u32 = 11;

/// The TOK1B emission profile for a node on `chain_id` whose block 0 is `genesis`, or `None`
/// (every other genesis, including r1005..r1007: the legacy reward rule applies).
pub fn emission_profile_for_genesis(
    chain_id: u64,
    genesis: &[u8; 32],
) -> Option<Tok1bEmissionProfile> {
    TOK1B_EMISSION_PROFILES
        .iter()
        .find(|(c, g, _)| *c == chain_id && g == genesis)
        .map(|(_, _, p)| *p)
}

/// Whether the TOK1B emission rule governs a node on `chain_id` with block 0 `genesis`.
/// No genesis loaded, or a genesis without a profile: `false` (never on by default).
pub fn tok1b_emission_active(chain_id: u64, genesis: Option<&[u8; 32]>) -> bool {
    genesis.is_some_and(|g| emission_profile_for_genesis(chain_id, g).is_some())
}

/// Why a node build's compiled emission-profile row does not match the genesis book (the
/// network-cut check, lead decision 2026-12-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileRowError {
    /// No row for this (chain id, genesis): the emission rule and the D1 payee policy are off.
    Missing,
    /// More than one row for this genesis.
    Duplicate,
    /// The row fails its own check.
    Invalid(ProfileError),
    /// The row's ValidatorRegistryV2 is not the book's: the D1 payee policy reads another
    /// contract.
    RegistryNotBook { row: [u8; 20], book: [u8; 20] },
    /// The row's emission pool holder is not the book's emission account.
    PoolNotBook { row: [u8; 20], book: [u8; 20] },
}

impl std::fmt::Display for ProfileRowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => write!(f, "TOK1B_EMISSION_PROFILES has no row for this genesis"),
            Self::Duplicate => {
                write!(
                    f,
                    "TOK1B_EMISSION_PROFILES lists this genesis more than once"
                )
            }
            Self::Invalid(e) => write!(f, "TOK1B_EMISSION_PROFILES row: {e}"),
            Self::RegistryNotBook { row, book } => write!(
                f,
                "TOK1B_EMISSION_PROFILES row validator_registry_v2 0x{} is not the book's \
                 ValidatorRegistryV2 0x{}",
                hex::encode(row),
                hex::encode(book)
            ),
            Self::PoolNotBook { row, book } => write!(
                f,
                "TOK1B_EMISSION_PROFILES row emission_pool_holder 0x{} is not the book's \
                 emission account 0x{}",
                hex::encode(row),
                hex::encode(book)
            ),
        }
    }
}

impl std::error::Error for ProfileRowError {}

/// Network-cut check over `rows` (a node build's [`TOK1B_EMISSION_PROFILES`]): exactly one
/// valid row for (`chain_id`, `genesis`), naming the book's ValidatorRegistryV2 (the D1 payee
/// policy, owner decision 2026-12-10) and the book's emission account. Returns the row.
pub fn check_emission_profile_rows(
    rows: &[(u64, [u8; 32], Tok1bEmissionProfile)],
    chain_id: u64,
    genesis: &[u8; 32],
    book_validator_registry: [u8; 20],
    book_emission_account: [u8; 20],
) -> Result<Tok1bEmissionProfile, ProfileRowError> {
    let mut found = rows
        .iter()
        .filter(|(c, g, _)| *c == chain_id && g == genesis)
        .map(|(_, _, p)| *p);
    let row = found.next().ok_or(ProfileRowError::Missing)?;
    if found.next().is_some() {
        return Err(ProfileRowError::Duplicate);
    }
    row.validate().map_err(ProfileRowError::Invalid)?;
    if row.validator_registry_v2 != book_validator_registry {
        return Err(ProfileRowError::RegistryNotBook {
            row: row.validator_registry_v2,
            book: book_validator_registry,
        });
    }
    if row.emission_pool_holder != book_emission_account {
        return Err(ProfileRowError::PoolNotBook {
            row: row.emission_pool_holder,
            book: book_emission_account,
        });
    }
    Ok(row)
}

/// [`check_emission_profile_rows`] over this build's compiled [`TOK1B_EMISSION_PROFILES`].
pub fn check_compiled_emission_profile(
    chain_id: u64,
    genesis: &[u8; 32],
    book_validator_registry: [u8; 20],
    book_emission_account: [u8; 20],
) -> Result<Tok1bEmissionProfile, ProfileRowError> {
    check_emission_profile_rows(
        TOK1B_EMISSION_PROFILES,
        chain_id,
        genesis,
        book_validator_registry,
        book_emission_account,
    )
}
