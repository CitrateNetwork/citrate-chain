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
    let scope = [3u32; 7];
    assert_ne!(secret(1).nullifier(&scope), secret(1).nullifier(&[4u32; 7]));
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
    revoked[3] = [0; 8];
    assert_ne!(tree::root(&revoked), Some(root));
}

#[test]
fn codecs_round_trip_and_refuse_non_canonical_limbs() {
    let d = secret(20).commitment();
    assert_eq!(
        member::digest_from_bytes32(&member::digest_to_bytes32(&d)),
        Some(d)
    );
    let mut bad = member::digest_to_bytes32(&d);
    bad[..4].copy_from_slice(&0x7f00_0001u32.to_be_bytes());
    assert_eq!(member::digest_from_bytes32(&bad), None);
    // Top bits in 30-bit limbs: all-ones gives 2^30 - 1 per limb, a single top bit gives 2^29.
    assert_eq!(
        member::message_from_bytes32(&[0xff; 32]),
        [(1 << 30) - 1; 8]
    );
    let mut top = [0u8; 32];
    top[0] = 0x80;
    assert_eq!(member::scope_from_bytes32(&top)[0], 1 << 29);
    assert_eq!(member::scope_from_bytes32(&top)[1..], [0u32; 6]);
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
    assert_eq!(&input[..4], &1u32.to_be_bytes());
    member::verify_precompile_input(&input).expect("0x0131 input verifies");
    assert_eq!(st.to_u32s()[8..16], secret(30).nullifier(&scope));
    // A changed message, a flipped proof byte or another AIR id are rejected.
    let mut other = st.clone();
    use p3_field::{PrimeCharacteristicRing, PrimeField32};
    let m0 = other.message[0].as_canonical_u32();
    other.message[0] = citrate_stark::poseidon2::F::from_u32(m0 ^ 1);
    assert!(membership::verify(&other, &proof).is_err());
    let mut t = input.clone();
    let mid = 4 + 124 + proof.len() / 2;
    t[mid] ^= 1;
    assert!(member::verify_precompile_input(&t).is_err());
    let mut air = input;
    air[3] = 2;
    assert!(member::verify_precompile_input(&air).is_err());
}

/// Cross-repo golden (B21): a 0x0131 input made by Citrate Core's in-app prover
/// (citrate-core crates/citrate-membership-prover, `write_core_golden`: seed 0x0c x 32, member at
/// index 2 of a 5-leaf tree, scope 0x5c x 32, message 0x3a x 32). The chain side must accept it;
/// the 0x0131 precompile test reads the same file.
#[test]
fn core_made_proof_verifies_on_the_chain_side() {
    let input = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/core_proof_v1.bin"
    ))
    .expect("tests/vectors/core_proof_v1.bin");
    member::verify_precompile_input(&input).expect("the core-made proof verifies");
    // It is the proof of exactly that statement.
    let mut leaves: Vec<Limbs> = (0..4u8)
        .map(|i| Secret::from_seed(&[100 + i; 32]).commitment())
        .collect();
    leaves.insert(2, Secret::from_seed(&[0x0c; 32]).commitment());
    let root = tree::root(&leaves).expect("root");
    let limb = |i: usize| {
        u32::from_be_bytes([
            input[4 + 4 * i],
            input[5 + 4 * i],
            input[6 + 4 * i],
            input[7 + 4 * i],
        ])
    };
    assert_eq!(core::array::from_fn::<u32, 8, _>(limb), root);
    let scope = member::scope_from_bytes32(&[0x5c; 32]);
    assert_eq!(
        core::array::from_fn::<u32, 8, _>(|i| limb(8 + i)),
        Secret::from_seed(&[0x0c; 32]).nullifier(&scope)
    );
    assert_eq!(
        core::array::from_fn::<u32, 8, _>(|i| limb(23 + i)),
        member::message_from_bytes32(&[0x3a; 32])
    );
}
