//! B21 member API (src/member.rs): the seed map, the tree, the codecs and the prove wrapper that
//! Citrate Core and the attestor tree service call. Run in release (B-proven proofs).

use citrate_stark::member::{self, Limbs, MemberProveError, Secret, tree};
use citrate_stark::membership;

fn secret(b: u8) -> Secret {
    Secret::from_seed(&[b; 32])
}

#[test]
fn seed_map_is_canonical_deterministic_and_seed_separated() {
    let a = secret(1).commitment();
    assert_eq!(a, secret(1).commitment());
    assert_ne!(a, secret(2).commitment());
    assert!(a.iter().all(|&l| l < 0x7f00_0001));
    // The commitment is the AIR's leaf hash of the secret limbs, and the nullifier the AIR's
    // nullifier: one statement, no second definition.
    let scope = [3u32; 11];
    assert_ne!(
        secret(1).nullifier(&scope),
        secret(1).nullifier(&[4u32; 11])
    );
    assert_eq!(format!("{:?}", secret(1)), "Secret(redacted)");
}

#[test]
fn tree_paths_give_the_tree_root_and_the_empty_tree_is_the_zero_chain() {
    let leaves: Vec<Limbs> = (0..7u8).map(|i| secret(10 + i).commitment()).collect();
    let root = tree::root(&leaves).expect("root");
    for (i, l) in leaves.iter().enumerate() {
        let p = tree::path(&leaves, i).expect("path");
        assert_eq!(member::root_from_path(l, &p), root, "leaf {i}");
    }
    assert!(tree::path(&leaves, 7).is_none());
    assert_eq!(tree::root(&[]), Some(tree::zeros()[member::DEPTH]));
    // A revoked leaf (zeroed) changes the root.
    let mut revoked = leaves.clone();
    revoked[3] = [0; 12];
    assert_ne!(tree::root(&revoked), Some(root));
}

#[test]
fn codecs_round_trip_and_refuse_non_canonical_limbs() {
    let d = secret(20).commitment();
    assert_eq!(
        member::digest_from_bytes(&member::digest_to_bytes(&d)),
        Some(d)
    );
    let mut bad = member::digest_to_bytes(&d);
    bad[44..].copy_from_slice(&0x7f00_0001u32.to_be_bytes());
    assert_eq!(member::digest_from_bytes(&bad), None);
    // The on-chain key is keccak256 of the 48 wire bytes.
    let mut h = tiny_keccak::Keccak::v256();
    use tiny_keccak::Hasher;
    h.update(&member::digest_to_bytes(&d));
    let mut want = [0u8; 32];
    h.finalize(&mut want);
    assert_eq!(member::digest_key(&d), want);
    assert_ne!(
        member::digest_key(&d),
        member::digest_key(&secret(21).commitment())
    );
    // Top bits in 30-bit limbs: all-ones gives 2^30 - 1 per limb, a single top bit gives 2^29.
    assert_eq!(
        member::message_from_bytes32(&[0xff; 32]),
        [(1 << 30) - 1; 8]
    );
    let mut top = [0u8; 32];
    top[0] = 0x80;
    assert_eq!(member::scope_from_bytes32(&top)[0], 1 << 29);
    assert_eq!(member::scope_from_bytes32(&top)[1..], [0u32; 10]);
    // The scope codec reads all 256 bits: the last bit lands in limb 8, limbs 9 and 10 are 0.
    let mut last = [0u8; 32];
    last[31] = 1;
    let sl = member::scope_from_bytes32(&last);
    assert_eq!(sl[8], 1 << 14);
    assert_eq!((sl[9], sl[10]), (0, 0));
    assert_eq!(member::scope_from_bytes32(&[0xff; 32])[8], 0xffff << 14);
}

/// PQB-22: the seed is absorbed in a caller-owned Keccak state that is all zero afterwards,
/// and the result is plain Keccak-256.
#[test]
fn seed_keccak_matches_keccak256_and_leaves_its_state_zero() {
    use tiny_keccak::Hasher;
    let parts: [&[u8]; 3] = [
        b"CITRATE/MEMBER_SECRET/v1",
        &[0xab; 32],
        &7u32.to_be_bytes(),
    ];
    let mut state = [0xdead_beef_u64; 25];
    let got = member::keccak256_in(&mut state, &parts);
    assert!(state.iter().all(|&w| w == 0), "state not wiped");
    let mut h = tiny_keccak::Keccak::v256();
    for p in parts {
        h.update(p);
    }
    let mut want = [0u8; 32];
    h.finalize(&mut want);
    assert_eq!(got, want);
    // Empty input and a 135-byte input (the largest single block).
    for len in [0usize, 1, 55, 135] {
        let m = vec![0x5a; len];
        let mut h = tiny_keccak::Keccak::v256();
        h.update(&m);
        let mut want = [0u8; 32];
        h.finalize(&mut want);
        assert_eq!(member::keccak256_in(&mut state, &[&m]), want, "len {len}");
        assert!(state.iter().all(|&w| w == 0));
    }
}

fn fixture(member_seed: u8) -> (Vec<Limbs>, usize) {
    let mut leaves: Vec<Limbs> = (0..4u8).map(|i| secret(40 + i).commitment()).collect();
    leaves.insert(1, secret(member_seed).commitment());
    (leaves, 1)
}

#[test]
fn prove_checks_the_root_first_and_returns_a_proof_0x0131_accepts() {
    let (leaves, i) = fixture(30);
    let root = tree::root(&leaves).expect("root");
    let path = tree::path(&leaves, i).expect("path");
    let scope = member::scope_from_bytes32(&[0x5c; 32]);
    let msg = member::message_from_bytes32(&[0x3a; 32]);
    // Another secret on the member's path, and a wrong root, are refused before proving.
    assert_eq!(
        member::prove(&secret(31), &path, &root, &scope, &msg).err(),
        Some(MemberProveError::RootMismatch)
    );
    let mut wrong = root;
    wrong[0] ^= 1;
    assert_eq!(
        member::prove(&secret(30), &path, &wrong, &scope, &msg).err(),
        Some(MemberProveError::RootMismatch)
    );
    let (st, proof) = member::prove(&secret(30), &path, &root, &scope, &msg).expect("prove");
    assert!(proof.len() <= member::MAX_PROOF_BYTES);
    let input = member::precompile_input(&st, &proof);
    assert_eq!(&input[..4], &2u32.to_be_bytes());
    member::verify_precompile_input(&input).expect("0x0131 input verifies");
    assert_eq!(
        st.to_u32s()[membership::PV_NULL..membership::PV_SCOPE],
        secret(30).nullifier(&scope)
    );
    // A changed message, a flipped proof byte or another AIR id are rejected.
    let mut other = st.clone();
    use p3_field::{PrimeCharacteristicRing, PrimeField32};
    let m0 = other.message[0].as_canonical_u32();
    other.message[0] = citrate_stark::poseidon2::F::from_u32(m0 ^ 1);
    assert!(membership::verify(&other, &proof).is_err());
    let mut t = input.clone();
    let mid = 4 + 4 * membership::NUM_PV + proof.len() / 2;
    t[mid] ^= 1;
    assert!(member::verify_precompile_input(&t).is_err());
    // Another AIR id, including the retired id 1, is refused.
    for id in [1u8, 3] {
        let mut air = input.clone();
        air[3] = id;
        assert!(
            member::verify_precompile_input(&air).is_err(),
            "air id {id}"
        );
    }
}

const GOLDEN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/core_proof_v2.bin"
);

/// The statement of the cross-repo golden: seed 0x0c x 32, member at index 2 of a 5-leaf tree
/// (other leaves from seeds 100..=103), scope 0x5c x 32, message 0x3a x 32.
fn golden_statement() -> (Secret, member::MerklePath, Limbs) {
    let mut leaves: Vec<Limbs> = (0..4u8)
        .map(|i| Secret::from_seed(&[100 + i; 32]).commitment())
        .collect();
    leaves.insert(2, Secret::from_seed(&[0x0c; 32]).commitment());
    let root = tree::root(&leaves).expect("root");
    (
        Secret::from_seed(&[0x0c; 32]),
        tree::path(&leaves, 2).expect("path"),
        root,
    )
}

/// Writes tests/vectors/core_proof_v2.bin (run with `--ignored` and
/// CITRATE_STARK_WRITE_GOLDEN=1). Citrate Core's in-app prover (`write_core_golden`) must
/// produce an input that verifies the same way; the 0x0131 precompile test reads the file.
#[test]
#[ignore = "writes the golden file; run explicitly"]
fn write_core_golden_v2() {
    if std::env::var("CITRATE_STARK_WRITE_GOLDEN").is_err() {
        return;
    }
    let (s, path, root) = golden_statement();
    let (st, proof) = member::prove(
        &s,
        &path,
        &root,
        &member::scope_from_bytes32(&[0x5c; 32]),
        &member::message_from_bytes32(&[0x3a; 32]),
    )
    .expect("prove");
    std::fs::write(GOLDEN, member::precompile_input(&st, &proof)).expect("write");
}

/// Cross-repo golden (B21): a 0x0131 input for the statement above. The chain side must accept
/// it; the 0x0131 precompile test reads the same file.
#[test]
fn core_made_proof_verifies_on_the_chain_side() {
    let input = std::fs::read(GOLDEN).expect("tests/vectors/core_proof_v2.bin");
    member::verify_precompile_input(&input).expect("the golden proof verifies");
    // It is the proof of exactly that statement.
    let (s, _, root) = golden_statement();
    let limb = |i: usize| {
        u32::from_be_bytes([
            input[4 + 4 * i],
            input[5 + 4 * i],
            input[6 + 4 * i],
            input[7 + 4 * i],
        ])
    };
    use membership::{PV_MSG, PV_NULL, PV_ROOT, PV_SCOPE};
    assert_eq!(
        core::array::from_fn::<u32, 12, _>(|i| limb(PV_ROOT + i)),
        root
    );
    let scope = member::scope_from_bytes32(&[0x5c; 32]);
    assert_eq!(
        core::array::from_fn::<u32, 11, _>(|i| limb(PV_SCOPE + i)),
        scope
    );
    assert_eq!(
        core::array::from_fn::<u32, 12, _>(|i| limb(PV_NULL + i)),
        s.nullifier(&scope)
    );
    assert_eq!(
        core::array::from_fn::<u32, 8, _>(|i| limb(PV_MSG + i)),
        member::message_from_bytes32(&[0x3a; 32])
    );
}
