#!/usr/bin/env python3
# ---
# created: 2026-11-30
# branch: feat/tok1b-c2-6-consensus-fuzz
# author: Larry Klosowski
# status: active
# ---
"""Write the committed seed corpus for the TOK1B C2-6 fuzz targets.

Deterministic: running it twice writes the same bytes. Op layout of
fuzz_checkpoint_inbound is documented in that target's header.
"""
import hashlib
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent

# Height selector indices into HEIGHTS = [2, 4, 6, 8, 10, 3, 400, u64::MAX].
H2, H4, H6, NONBOUNDARY, FAR, MAXH = 0, 1, 2, 5, 6, 7
F_SIBLING, F_CORRUPT, F_EPOCH, F_CHAIN, F_GENESIS, F_STATE, F_SWAP = (1 << i for i in range(7))


def bury(h, signed=False, sibling=False):
    return bytes([(4 if signed else 0) | (8 if sibling else 0), h, 0])


def tip(t):
    return bytes([1, t, 0])


def vote(signer, h, flags=0):
    return bytes([2, signer | (h << 3), flags])


def replay(i):
    return bytes([2, 6, i])


INBOUND = {
    "quorum_after_proposal": bury(H2, signed=True) + vote(1, H2) + vote(2, H2),
    "early_votes_then_proposal": vote(1, H4) + vote(2, H4) + vote(3, H4) + bury(H4),
    "sibling_conflict": bury(H2, signed=True) + bury(H2, sibling=True)
    + vote(1, H2, F_SIBLING) + vote(2, H2, F_SIBLING) + vote(1, H2) + vote(3, H2),
    "forged_votes": bury(H6) + vote(1, H6, F_CORRUPT) + vote(2, H6, F_CHAIN)
    + vote(3, H6, F_GENESIS) + vote(1, H6, F_SWAP) + vote(4, H6) + vote(5, H6)
    + vote(2, H6, F_EPOCH) + vote(3, H6, F_STATE) + vote(1, H6) + vote(2, H6) + vote(3, H6),
    "replays_and_horizon": vote(1, H2) + replay(0) + replay(0) + vote(1, FAR)
    + vote(2, NONBOUNDARY) + vote(3, MAXH) + tip(200) + bury(MAXH) + bury(H2) + vote(2, H2),
    # Regression (found by the first bounded run, a harness misclassification):
    # a boundary height past the DAG is a legal early vote once the tip is near.
    "early_vote_beyond_dag": vote(2, FAR) + tip(255) + replay(0),
    "early_bad_binding": vote(1, H4, F_EPOCH) + vote(2, H4, F_STATE) + vote(3, H4)
    + bury(H4, signed=True) + vote(1, H4) + vote(2, H4),
}


def ecvrf_seed(tag, alpha, bit):
    secret = hashlib.sha256(b"citrate-c2-6-ecvrf-seed:" + tag).digest()
    return secret + bytes([len(alpha)]) + alpha + bit.to_bytes(2, "little")


ECVRF = {
    "empty_alpha_flip_pk": ecvrf_seed(b"a", b"", 3),
    "alpha_flip_gamma": ecvrf_seed(b"b", b"citrate-beacon-epoch-1", 33 * 8 + 1),
    "alpha_flip_c": ecvrf_seed(b"c", bytes(range(32)), 66 * 8),
    "alpha_flip_s": ecvrf_seed(b"d", b"\x00" * 64, 113 * 8 + 7),
}


def write(target, seeds):
    d = ROOT / target
    d.mkdir(parents=True, exist_ok=True)
    for name, data in seeds.items():
        (d / f"seed_{name}").write_bytes(data)


write("fuzz_checkpoint_inbound", INBOUND)
write("fuzz_ecvrf_soundness", ECVRF)
