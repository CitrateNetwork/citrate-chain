//! The member-facing API of AIR_MEMBERSHIP_V2 (B21): what Citrate Core's in-app prover and the
//! attestor tree service (citrate-identity, ADR M4) call, so that the statement, the tree and the
//! wire encodings exist once, here, next to the AIR and the verifier 0x0131 runs.
//!
//! - [`Secret`]: the member secret, derived from a 32-byte seed by one canonical map
//!   ([`Secret::from_seed`]), wiped on drop, never cloned, never printed.
//! - [`tree`]: the attestor's member tree: binary, depth [`DEPTH`], leaves in registry index
//!   order, a revoked or unused leaf is the zero digest, node = `H_NODE(left, right)` (the
//!   AIR's capacity-tagged Poseidon2-24 sponge, 12-limb digests).
//! - Codecs: a digest travels as 48 bytes (12 x u32 big-endian, each limb < p,
//!   [`digest_to_bytes`]) and is keyed on chain by `keccak256` of those 48 bytes
//!   ([`digest_key`]; a 12-limb digest does not fit one 256-bit word). A contract's 32-byte
//!   message maps to 8 limbs by its top 240 bits, and a 32-byte scope to 11 limbs by all 256
//!   bits, both in 30-bit limbs ([`message_from_bytes32`], [`scope_from_bytes32`]).
//! - [`prove`]: refuses before any proving work unless the secret and path give the expected
//!   root, proves at the pinned parameters, and returns only a proof that passed [`verify`].
//! - [`precompile_input`]: the exact 0x0131 input, `air_id (u32 BE) || 43 limbs (u32 BE) || proof`.
//!
//! Wiping boundary: this crate forbids `unsafe`, so the witness copies made here are overwritten
//! with zeros and passed through `black_box` (a best-effort wipe the optimizer is told it cannot
//! see through); the seed-derived limbs in [`Secret`] are wiped with `zeroize`, and the Keccak
//! state that absorbs the seed in [`Secret::from_seed`] is a local array wiped after use (PQB-22),
//! not a library hasher that keeps the seed in an unwiped struct. The trace, LDE and
//! quotient buffers inside Plonky3's prover are freed without a wipe and are outside this
//! guarantee, as are stack temporaries in field arithmetic. The prover is not constant time.

use core::hint::black_box;

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use tiny_keccak::{Hasher, Keccak};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Digest bytes on the wire: 12 limbs x 4 bytes.
pub const DIGEST_BYTES: usize = 4 * DIGEST;

use crate::membership::{self, DIGEST, MSG_LIMBS, NUM_PV, SCOPE_LIMBS, Statement, Witness};
use crate::params::AirId;
use crate::poseidon2::F;

pub use crate::membership::{DEPTH, MAX_PROOF_BYTES, VerifyError, verify};

/// A digest as canonical u32 limbs.
pub type Limbs = [u32; DIGEST];
pub type ScopeLimbs = [u32; SCOPE_LIMBS];
pub type MessageLimbs = [u32; MSG_LIMBS];

const SEED_DOMAIN: &[u8] = b"CITRATE/MEMBER_SECRET/v1";

fn p() -> u32 {
    F::ORDER_U32
}

fn canonical(x: &[u32]) -> bool {
    x.iter().all(|&v| v < p())
}

fn to_f<const N: usize>(x: &[u32; N]) -> [F; N] {
    core::array::from_fn(|i| F::from_u32(x[i]))
}

fn to_u32<const N: usize>(x: &[F; N]) -> [u32; N] {
    core::array::from_fn(|i| x[i].as_canonical_u32())
}

fn wipe_f(xs: &mut [F]) {
    for x in xs.iter_mut() {
        *x = F::ZERO;
    }
    black_box(xs);
}

/// Keccak-256 (the original padding, as Ethereum) of the concatenation of `parts`, which must
/// total less than one rate block (136 bytes), computed in the caller's `state` and leaving it
/// all zero. Used where the input is secret (PQB-22): the whole sponge lives in `state`, so
/// the caller wipes it by owning it (a `Zeroizing` buffer), unlike a library hasher whose
/// state outlives the call unwiped.
pub fn keccak256_in(state: &mut [u64; 25], parts: &[&[u8]]) -> [u8; 32] {
    const RATE_BYTES: usize = 136;
    let total: usize = parts.iter().map(|p| p.len()).sum();
    assert!(total < RATE_BYTES, "keccak256_in: one block only");
    state.zeroize();
    fn xor_byte(state: &mut [u64; 25], at: usize, b: u8) {
        state[at / 8] ^= u64::from(b) << (8 * (at % 8));
    }
    let mut pos = 0;
    for p in parts {
        for &b in p.iter() {
            xor_byte(state, pos, b);
            pos += 1;
        }
    }
    xor_byte(state, pos, 0x01);
    xor_byte(state, RATE_BYTES - 1, 0x80);
    tiny_keccak::keccakf(state);
    let mut out = [0u8; 32];
    for (i, lane) in state.iter().take(4).enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&lane.to_le_bytes());
    }
    state.zeroize();
    black_box(state);
    out
}

/// The member secret: 12 limbs, each < p.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Secret {
    limbs: Limbs,
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret(redacted)")
    }
}

impl Secret {
    /// The canonical map from a 32-byte seed: limbs are drawn from the stream
    /// `keccak256(SEED_DOMAIN || seed || ctr as u32 BE)`, 4 bytes at a time big-endian, top bit
    /// cleared, kept when below p (rejection sampling, acceptance about 0.992 per draw), so every
    /// limb is uniform in [0, p).
    pub fn from_seed(seed: &[u8; 32]) -> Secret {
        let mut limbs = [0u32; DIGEST];
        let mut filled = 0;
        let mut ctr: u32 = 0;
        let mut state = Zeroizing::new([0u64; 25]);
        while filled < DIGEST {
            let block = Zeroizing::new(keccak256_in(
                &mut state,
                &[SEED_DOMAIN, seed, &ctr.to_be_bytes()],
            ));
            for c in block.chunks_exact(4) {
                if filled == DIGEST {
                    break;
                }
                let w = Zeroizing::new(u32::from_be_bytes([c[0], c[1], c[2], c[3]]) & 0x7fff_ffff);
                if *w < p() {
                    limbs[filled] = *w;
                    filled += 1;
                }
            }
            ctr += 1;
        }
        Secret { limbs }
    }

    /// The identity commitment the attestor registers (a tree leaf).
    pub fn commitment(&self) -> Limbs {
        let mut s = to_f(&self.limbs);
        let out = to_u32(&membership::leaf_hash(&s));
        wipe_f(&mut s);
        out
    }

    /// The nullifier for `scope`.
    pub fn nullifier(&self, scope: &ScopeLimbs) -> Limbs {
        let mut s = to_f(&self.limbs);
        let out = to_u32(&membership::nullifier(&s, &to_f(scope)));
        wipe_f(&mut s);
        out
    }
}

/// A leaf's path to the root: siblings bottom-up and the leaf index (bit i set = the node on
/// level i is a right child).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct MerklePath {
    pub siblings: [Limbs; DEPTH],
    pub index: u32,
}

impl core::fmt::Debug for MerklePath {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MerklePath(redacted)")
    }
}

impl MerklePath {
    fn dirs(&self) -> [bool; DEPTH] {
        core::array::from_fn(|i| (self.index >> i) & 1 == 1)
    }
}

/// `H_NODE(left, right)`, the AIR's node hash.
pub fn node(left: &Limbs, right: &Limbs) -> Limbs {
    to_u32(&membership::node_hash(&to_f(left), &to_f(right)))
}

/// The root that `leaf` and `path` give.
pub fn root_from_path(leaf: &Limbs, path: &MerklePath) -> Limbs {
    let dirs = path.dirs();
    let mut cur = *leaf;
    for (i, sib) in path.siblings.iter().enumerate() {
        cur = if dirs[i] {
            node(sib, &cur)
        } else {
            node(&cur, sib)
        };
    }
    cur
}

/// The attestor's member tree.
pub mod tree {
    use super::{DEPTH, Limbs, MerklePath, node};

    /// Empty-subtree roots: `zeros()[0]` is the empty leaf, `zeros()[DEPTH]` the empty root.
    pub fn zeros() -> [Limbs; DEPTH + 1] {
        let mut z = [[0u32; super::DIGEST]; DEPTH + 1];
        for i in 0..DEPTH {
            z[i + 1] = node(&z[i], &z[i]);
        }
        z
    }

    fn levels(leaves: &[Limbs]) -> Option<Vec<Vec<Limbs>>> {
        if leaves.len() > (1usize << DEPTH) {
            return None;
        }
        let z = zeros();
        let mut out = vec![leaves.to_vec()];
        for (d, zd) in z.iter().take(DEPTH).enumerate() {
            let next: Vec<Limbs> = out[d]
                .chunks(2)
                .map(|c| node(&c[0], c.get(1).unwrap_or(zd)))
                .collect();
            out.push(next);
        }
        Some(out)
    }

    /// The root over `leaves` (index order); `None` when there are more than 2^DEPTH.
    pub fn root(leaves: &[Limbs]) -> Option<Limbs> {
        let l = levels(leaves)?;
        Some(l[DEPTH].first().copied().unwrap_or(zeros()[DEPTH]))
    }

    /// The path of leaf `index`; `None` when it is out of range.
    pub fn path(leaves: &[Limbs], index: usize) -> Option<MerklePath> {
        if index >= leaves.len() {
            return None;
        }
        let l = levels(leaves)?;
        let z = zeros();
        let siblings =
            core::array::from_fn(|d| l[d].get((index >> d) ^ 1).copied().unwrap_or(z[d]));
        Some(MerklePath {
            siblings,
            index: index as u32,
        })
    }
}

/// A digest on the wire: 12 x u32 big-endian (48 bytes).
pub fn digest_to_bytes(d: &Limbs) -> [u8; DIGEST_BYTES] {
    let mut out = [0u8; DIGEST_BYTES];
    for (i, w) in d.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

/// The inverse of [`digest_to_bytes`]; `None` when a limb is not canonical.
pub fn digest_from_bytes(b: &[u8; DIGEST_BYTES]) -> Option<Limbs> {
    let d: Limbs = core::array::from_fn(|i| {
        u32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]])
    });
    canonical(&d).then_some(d)
}

/// The on-chain key of a digest (attestor-registry roots, used nullifiers):
/// `keccak256(digest_to_bytes(d))`. Injective on canonical digests up to keccak collisions.
pub fn digest_key(d: &Limbs) -> [u8; 32] {
    let mut h = Keccak::v256();
    h.update(&digest_to_bytes(d));
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// 30-bit limbs of a 256-bit big-endian value, most significant first; bits past 256 read
/// as zero.
fn limbs30<const N: usize>(b: &[u8; 32]) -> [u32; N] {
    core::array::from_fn(|i| {
        let mut v: u32 = 0;
        for k in 0..30 {
            let bit = 30 * i + k;
            let x = if bit < 256 {
                (b[bit / 8] >> (7 - bit % 8)) & 1
            } else {
                0
            };
            v = (v << 1) | u32::from(x);
        }
        v
    })
}

/// A contract's 32-byte message as 8 limbs: its top 240 bits, 30 bits per limb (each < 2^30 < p).
pub fn message_from_bytes32(b: &[u8; 32]) -> MessageLimbs {
    limbs30::<MSG_LIMBS>(b)
}

/// A contract's 32-byte scope as 11 limbs: all 256 bits, 30 bits per limb, zero-padded
/// (limb 8 holds the last 16 bits shifted up by 14; limbs 9 and 10 are zero). Injective.
pub fn scope_from_bytes32(b: &[u8; 32]) -> ScopeLimbs {
    limbs30::<SCOPE_LIMBS>(b)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberProveError {
    /// The secret and path do not give the expected root (wrong secret, wrong path, stale tree),
    /// or an input limb is not canonical. Checked before any proving work.
    RootMismatch,
    /// The prover failed.
    Prove(membership::ProveError),
    /// The finished proof did not pass [`verify`] (never returned).
    SelfCheck(VerifyError),
}

impl core::fmt::Display for MemberProveError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::RootMismatch => f.write_str(
                "the identity is not in this tree (wrong secret, wrong path or a stale tree)",
            ),
            Self::Prove(e) => write!(f, "the prover failed ({e:?})"),
            Self::SelfCheck(e) => write!(f, "the new proof did not pass its own check ({e:?})"),
        }
    }
}

impl std::error::Error for MemberProveError {}

/// Prove membership at the pinned parameters (OS randomness for the hiding masks, the current
/// rayon pool when the `parallel` feature is on). Returns the statement and the proof bytes.
pub fn prove(
    secret: &Secret,
    path: &MerklePath,
    expected_root: &Limbs,
    scope: &ScopeLimbs,
    message: &MessageLimbs,
) -> Result<(Statement, Vec<u8>), MemberProveError> {
    if !canonical(expected_root) || !canonical(scope) || !canonical(message) {
        return Err(MemberProveError::RootMismatch);
    }
    if root_from_path(&secret.commitment(), path) != *expected_root {
        return Err(MemberProveError::RootMismatch);
    }
    let mut w = Witness {
        s: to_f(&secret.limbs),
        sibs: core::array::from_fn(|i| to_f(&path.siblings[i])),
        dirs: path.dirs(),
    };
    let st = Statement::for_witness(&w, to_f(scope), to_f(message));
    let out = membership::prove(&w, &st);
    wipe_f(&mut w.s);
    for sib in w.sibs.iter_mut() {
        wipe_f(sib);
    }
    w.dirs = black_box([false; DEPTH]);
    black_box(&w);
    let proof = out.map_err(MemberProveError::Prove)?;
    verify(&st, &proof).map_err(MemberProveError::SelfCheck)?;
    Ok((st, proof))
}

/// The 0x0131 input for a membership proof: `air_id (u32 BE) || 43 limbs (u32 BE) || proof`.
pub fn precompile_input(st: &Statement, proof: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 4 * NUM_PV + proof.len());
    out.extend_from_slice(&(AirId::MembershipV2 as u32).to_be_bytes());
    for w in st.to_u32s() {
        out.extend_from_slice(&w.to_be_bytes());
    }
    out.extend_from_slice(proof);
    out
}

/// Decode a 0x0131 membership input and verify it: the same steps the precompile takes.
pub fn verify_precompile_input(input: &[u8]) -> Result<(), VerifyError> {
    let head = 4 + 4 * NUM_PV;
    if input.len() < head || input[..4] != (AirId::MembershipV2 as u32).to_be_bytes() {
        return Err(VerifyError::Malformed);
    }
    let limbs: Vec<u32> = input[4..head]
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let st = Statement::from_u32s(&limbs).ok_or(VerifyError::Malformed)?;
    verify(&st, &input[head..])
}
