//! SHA3-384 byte hasher for the Fiat-Shamir challenger.

use p3_symmetric::CryptographicHasher;
use tiny_keccak::Hasher;

/// SHA3-384 (FIPS 202). 384-bit output so the transcript's collision term (192 bits)
/// matches the Merkle commitments'.
#[derive(Copy, Clone, Debug, Default)]
pub struct Sha3_384Hash;

impl CryptographicHasher<u8, [u8; 48]> for Sha3_384Hash {
    fn hash_iter<I>(&self, input: I) -> [u8; 48]
    where
        I: IntoIterator<Item = u8>,
    {
        let mut h = tiny_keccak::Sha3::v384();
        let mut buf = [0u8; 256];
        let mut n = 0;
        for b in input {
            buf[n] = b;
            n += 1;
            if n == buf.len() {
                h.update(&buf);
                n = 0;
            }
        }
        h.update(&buf[..n]);
        let mut out = [0u8; 48];
        h.finalize(&mut out);
        out
    }

    fn hash_iter_slices<'a, I>(&self, input: I) -> [u8; 48]
    where
        I: IntoIterator<Item = &'a [u8]>,
    {
        let mut h = tiny_keccak::Sha3::v384();
        for s in input {
            h.update(s);
        }
        let mut out = [0u8; 48];
        h.finalize(&mut out);
        out
    }
}
