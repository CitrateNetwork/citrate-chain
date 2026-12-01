//! BIP32 test vectors 1-4 against the libsecp256k1 ladder in `keys.rs`.
//!
//! Source: <https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#test-vectors>
//! (the same strings bip32 0.5.3 pins in its own `tests/bip32_vectors.rs`).
//! For every chain we derive the leaf with `derive_secp256k1_path` (one
//! level at a time, wiping each extended key) and compare its scalar with
//! the private key decoded from the published `xprv`. Each level's scalar
//! depends on every parent's chain code, so a wrong chain code anywhere on
//! the path also fails here.
//!
//! Test vector 5 lists malformed serialized keys (bad version, depth,
//! checksum, out-of-range scalar). wallet-core never parses a serialized
//! extended key, so that vector has nothing to exercise here; the
//! out-of-range scalar case is covered by `secp::tests::invalid_scalars_are_rejected`.

use super::{derive_secp256k1_path, wipe_xprv, XPrvSecp};
use core::str::FromStr;

/// One published chain: (derivation path, expected `xprv`).
type Chain = (&'static str, &'static str);

/// (vector name, seed hex, chains).
const VECTORS: &[(&str, &str, &[Chain])] = &[
    (
        "TV1",
        "000102030405060708090a0b0c0d0e0f",
        &[
            (
                "m",
                "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
            ),
            (
                "m/0'",
                "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
            ),
            (
                "m/0'/1",
                "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
            ),
            (
                "m/0'/1/2'",
                "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",
            ),
            (
                "m/0'/1/2'/2",
                "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334",
            ),
            (
                "m/0'/1/2'/2/1000000000",
                "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
            ),
        ],
    ),
    (
        "TV2",
        "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
        &[
            (
                "m",
                "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",
            ),
            (
                "m/0",
                "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt",
            ),
            (
                "m/0/2147483647'",
                "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9",
            ),
            (
                "m/0/2147483647'/1",
                "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef",
            ),
            (
                "m/0/2147483647'/1/2147483646'",
                "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
            ),
            (
                "m/0/2147483647'/1/2147483646'/2",
                "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j",
            ),
        ],
    ),
    (
        "TV3",
        "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be",
        &[
            (
                "m",
                "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6",
            ),
            (
                "m/0'",
                "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L",
            ),
        ],
    ),
    (
        "TV4",
        "3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678",
        &[
            (
                "m",
                "xprv9s21ZrQH143K48vGoLGRPxgo2JNkJ3J3fqkirQC2zVdk5Dgd5w14S7fRDyHH4dWNHUgkvsvNDCkvAwcSHNAQwhwgNMgZhLtQC63zxwhQmRv",
            ),
            (
                "m/0'",
                "xprv9vB7xEWwNp9kh1wQRfCCQMnZUEG21LpbR9NPCNN1dwhiZkjjeGRnaALmPXCX7SgjFTiCTT6bXes17boXtjq3xLpcDjzEuGLQBM5ohqkao9G",
            ),
            (
                "m/0'/1'",
                "xprv9xJocDuwtYCMNAo3Zw76WENQeAS6WGXQ55RCy7tDJ8oALr4FWkuVoHJeHVAcAqiZLE7Je3vZJHxspZdFHfnBEjHqU5hG1Jaj32dVoS6XLT1",
            ),
        ],
    ),
];

fn leaf_scalar(seed: &[u8], path: &str) -> [u8; 32] {
    let path = bip32::DerivationPath::from_str(path).expect("path");
    let key = derive_secp256k1_path(seed, &path).expect("derive");
    *key.secret_bytes()
}

#[test]
fn bip32_test_vectors_1_to_4() {
    let mut checked = 0usize;
    for (name, seed_hex, chains) in VECTORS {
        let seed = hex::decode(seed_hex).expect("seed hex");
        for (path, xprv) in *chains {
            let expected = XPrvSecp::from_str(xprv).expect("published xprv decodes");
            assert_eq!(
                leaf_scalar(&seed, path),
                expected.private_key().secret_bytes(),
                "{name} {path}"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 17, "every published chain of TV1-TV4 is checked");
}

#[test]
fn stepped_ladder_matches_bip32_derive_from_path() {
    // Same backend, two drivers: our per-level loop with wipes and bip32's
    // own fold. Random seeds and mixed hardened/normal paths.
    use rand::RngCore;
    let paths = [
        "m",
        "m/0",
        "m/44'/60'/0'/0/0",
        "m/44'/60'/0'/0/7",
        "m/1/2'/3/2147483647'",
    ];
    for _ in 0..32 {
        let mut seed = [0u8; 64];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        for p in paths {
            let path = bip32::DerivationPath::from_str(p).expect("path");
            let reference = XPrvSecp::derive_from_path(seed, &path).expect("bip32");
            assert_eq!(
                leaf_scalar(&seed, p),
                reference.private_key().secret_bytes(),
                "{p}"
            );
        }
    }
}

#[test]
fn wipe_xprv_clears_scalar_and_chain_code() {
    let seed = [7u8; 32];
    let mut xprv = XPrvSecp::new(seed).expect("master");
    assert_ne!(xprv.attrs().chain_code, [0u8; 32]);
    wipe_xprv(&mut xprv);
    assert_eq!(xprv.private_key().secret_bytes(), [0u8; 32]);
    assert_eq!(xprv.attrs().chain_code, [0u8; 32]);
    assert_eq!(xprv.attrs().depth, 0);
}
