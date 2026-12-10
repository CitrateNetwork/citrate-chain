//! TOK1B ECON-S1 E1-1: the profile gate. The time-based emission path is active only on a
//! genesis with a compiled TOK1B emission profile (crosswalk X4, added by GEN-S1 with the
//! TOK1B genesis). Every release genesis that exists today (r1005 testnet_beta, team_testnet,
//! r1006, r1007, mainnet) has none, so a node on any of them keeps its reward rule exactly.

use citrate_consensus::hardening::{R1006_GENESIS, R1007_GENESIS, RELEASE_GENESIS};
use citrate_consensus::tok1b_profile::{
    emission_profile_for_genesis, tok1b_emission_active, TOK1B_EMISSION_PROFILES,
};

/// The block-0 hashes of every network that exists at this PR (hardening.rs RELEASE_GENESIS:
/// testnet_beta, team_testnet, r1006, r1007, mainnet). A TOK1B profile may never name one.
fn live_geneses() -> Vec<[u8; 32]> {
    let mut v = vec![R1006_GENESIS, R1007_GENESIS];
    for h in [
        "1dcfc4909dd9fdcb0f03c823d627e4b2032cc86bef5fc4561030d6c64b9775f1",
        "90044175c36a6491309d769bd0fa684afbf7b90b64136446db8e2e6ff0927553",
        "ba93d716ab8b005f1d7e61d369a65fc1d6a358d6a479e11b640815c74388ab01",
    ] {
        let b = hex::decode(h).expect("hex");
        v.push(b.try_into().expect("32 bytes"));
    }
    v
}

#[test]
fn no_live_genesis_has_a_tok1b_emission_profile() {
    for g in live_geneses() {
        assert!(
            RELEASE_GENESIS.contains(&(40204, g)),
            "pinned release genesis"
        );
    }
    for (chain, genesis) in RELEASE_GENESIS
        .iter()
        .filter(|(_, g)| live_geneses().contains(g))
    {
        assert_eq!(
            emission_profile_for_genesis(*chain, genesis),
            None,
            "release genesis 0x{} must keep its reward rule",
            hex::encode(genesis)
        );
        assert!(!tok1b_emission_active(*chain, Some(genesis)));
    }
    // An unknown genesis and a node with no genesis loaded: inactive (never a default on).
    assert!(!tok1b_emission_active(40204, Some(&[0x42; 32])));
    assert!(!tok1b_emission_active(40204, None));
    assert!(!tok1b_emission_active(1337, None));
}

#[test]
fn a_tok1b_profile_never_shares_a_genesis_with_a_live_release() {
    for (chain, genesis, profile) in TOK1B_EMISSION_PROFILES {
        // Never on a genesis a live network runs today.
        assert!(!live_geneses().contains(genesis));
        assert!(profile.validate().is_ok(), "{profile:?}");
        assert_eq!(
            emission_profile_for_genesis(*chain, genesis),
            Some(*profile)
        );
        assert!(tok1b_emission_active(*chain, Some(genesis)));
        assert_eq!(
            emission_profile_for_genesis(chain.wrapping_add(1), genesis),
            None,
            "keyed by chain id and block 0 together"
        );
    }
}

#[test]
fn a_profile_is_validated_before_use() {
    use citrate_consensus::tok1b_profile::{ProfileError, Tok1bEmissionProfile};
    let ok = Tok1bEmissionProfile {
        emission_pool_holder: [0x50; 20],
        beta_start_secs: 1_900_000_000,
        mainnet_t0_secs: None,
        clock_window: 11,
        validator_registry_v2: [0x5A; 20],
    };
    assert_eq!(ok.validate(), Ok(()));
    // D1 (owner decision 2026-12-10): the reward policy is the registry's operator owner and is
    // always on with the profile; a profile without the registry is refused.
    assert_eq!(
        Tok1bEmissionProfile {
            validator_registry_v2: [0; 20],
            ..ok
        }
        .validate(),
        Err(ProfileError::ZeroValidatorRegistry)
    );
    assert_eq!(
        Tok1bEmissionProfile {
            emission_pool_holder: [0; 20],
            ..ok
        }
        .validate(),
        Err(ProfileError::ZeroPoolHolder)
    );
    assert_eq!(
        Tok1bEmissionProfile {
            clock_window: 10,
            ..ok
        }
        .validate(),
        Err(ProfileError::BadClockWindow(10))
    );
    assert_eq!(
        Tok1bEmissionProfile {
            clock_window: 0,
            ..ok
        }
        .validate(),
        Err(ProfileError::BadClockWindow(0))
    );
    assert_eq!(
        Tok1bEmissionProfile {
            mainnet_t0_secs: Some(ok.beta_start_secs - 1),
            ..ok
        }
        .validate(),
        Err(ProfileError::T0BeforeBetaStart)
    );
    assert_eq!(
        Tok1bEmissionProfile {
            mainnet_t0_secs: Some(ok.beta_start_secs),
            ..ok
        }
        .validate(),
        Ok(())
    );
}

/// D1 enablement at the network cut (lead decision 2026-12-10, GENESIS-BUILDER): a node build
/// is refused unless its compiled emission-profile row for the genesis exists exactly once, is
/// valid, names the book's ValidatorRegistryV2 (the D1 payee policy) and the book's emission
/// account. `check_compiled_tables` (GENESIS combined) calls this with the book values.
#[test]
fn the_cut_refuses_a_profile_row_that_does_not_name_the_book_registry() {
    use citrate_consensus::tok1b_profile::{
        check_emission_profile_rows, ProfileError, ProfileRowError, Tok1bEmissionProfile,
    };
    const CHAIN: u64 = 40204;
    const G: [u8; 32] = [0x6E; 32];
    const V2: [u8; 20] = [0x5A; 20];
    const POOL: [u8; 20] = [0x50; 20];
    let row = Tok1bEmissionProfile {
        emission_pool_holder: POOL,
        beta_start_secs: 1_900_000_000,
        mainnet_t0_secs: None,
        clock_window: 11,
        validator_registry_v2: V2,
    };
    let ok = [(CHAIN, G, row)];
    assert_eq!(
        check_emission_profile_rows(&ok, CHAIN, &G, V2, POOL),
        Ok(row)
    );
    assert_eq!(
        check_emission_profile_rows(&[], CHAIN, &G, V2, POOL),
        Err(ProfileRowError::Missing)
    );
    assert_eq!(
        check_emission_profile_rows(&[(CHAIN, [0x6F; 32], row)], CHAIN, &G, V2, POOL),
        Err(ProfileRowError::Missing),
        "another genesis's row does not count"
    );
    assert_eq!(
        check_emission_profile_rows(&[(CHAIN, G, row), (CHAIN, G, row)], CHAIN, &G, V2, POOL),
        Err(ProfileRowError::Duplicate)
    );
    let other_v2 = Tok1bEmissionProfile {
        validator_registry_v2: [0x5B; 20],
        ..row
    };
    assert_eq!(
        check_emission_profile_rows(&[(CHAIN, G, other_v2)], CHAIN, &G, V2, POOL),
        Err(ProfileRowError::RegistryNotBook {
            row: [0x5B; 20],
            book: V2
        })
    );
    let zero_v2 = Tok1bEmissionProfile {
        validator_registry_v2: [0; 20],
        ..row
    };
    assert_eq!(
        check_emission_profile_rows(&[(CHAIN, G, zero_v2)], CHAIN, &G, V2, POOL),
        Err(ProfileRowError::Invalid(
            ProfileError::ZeroValidatorRegistry
        ))
    );
    assert_eq!(
        check_emission_profile_rows(&[(CHAIN, G, row)], CHAIN, &G, V2, [0x51; 20]),
        Err(ProfileRowError::PoolNotBook {
            row: POOL,
            book: [0x51; 20]
        })
    );
    let msg = ProfileRowError::RegistryNotBook {
        row: [0x5B; 20],
        book: V2,
    }
    .to_string();
    assert!(
        msg.contains("validator_registry_v2") && msg.contains(&hex::encode(V2)),
        "{msg}"
    );
}
