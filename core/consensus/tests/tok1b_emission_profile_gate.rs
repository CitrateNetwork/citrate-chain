//! TOK1B ECON-S1 E1-1: the profile gate. The time-based emission path is active only on a
//! genesis with a compiled TOK1B emission profile (crosswalk X4, added by GEN-S1 with the
//! TOK1B genesis). Every release genesis that exists today (r1005 testnet_beta, team_testnet,
//! r1006, r1007, mainnet) has none, so a node on any of them keeps its reward rule exactly.

use citrate_consensus::hardening::{
    genesis_activations, R1006_GENESIS, R1007_GENESIS, RELEASE_GENESIS,
};
use citrate_consensus::tok1b_profile::{
    emission_profile_for_genesis, tok1b_emission_active, TOK1B_EMISSION_PROFILES,
};

#[test]
fn no_live_genesis_has_a_tok1b_emission_profile() {
    for (chain, genesis) in RELEASE_GENESIS {
        assert_eq!(
            emission_profile_for_genesis(*chain, genesis),
            None,
            "release genesis 0x{} must keep its reward rule",
            hex::encode(genesis)
        );
        assert!(!tok1b_emission_active(*chain, Some(genesis)));
    }
    for g in [R1006_GENESIS, R1007_GENESIS] {
        assert_eq!(emission_profile_for_genesis(40204, &g), None);
        assert!(!tok1b_emission_active(40204, Some(&g)));
    }
    // An unknown genesis and a node with no genesis loaded: inactive (never a default on).
    assert!(!tok1b_emission_active(40204, Some(&[0x42; 32])));
    assert!(!tok1b_emission_active(40204, None));
    assert!(!tok1b_emission_active(1337, None));
}

#[test]
fn a_tok1b_profile_never_shares_a_genesis_with_a_live_release() {
    for (chain, genesis, profile) in TOK1B_EMISSION_PROFILES {
        assert!(
            !RELEASE_GENESIS.contains(&(*chain, *genesis)) || genesis_activations(genesis).is_none(),
            "a TOK1B profile on an existing release genesis"
        );
        assert_ne!(*genesis, R1006_GENESIS);
        assert_ne!(*genesis, R1007_GENESIS);
        assert!(profile.validate().is_ok(), "{profile:?}");
        assert_eq!(emission_profile_for_genesis(*chain, genesis), Some(*profile));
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
    };
    assert_eq!(ok.validate(), Ok(()));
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
