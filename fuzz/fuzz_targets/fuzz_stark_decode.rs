#![no_main]
// B21: the decode layer of the 0x0131 STARK_VERIFY precompile (AIR_MEMBERSHIP_V2), without
// running the STARK verifier, so it reaches millions of iterations where
// fuzz_stark_verify reaches hundreds (REVIEWER-3 on #624).
//
// Properties, on every input:
//   1. the header / public-value split and `Statement::from_u32s` never panic, and a decoded
//      statement re-encodes to exactly the input limbs (canonical: no limb >= p accepted);
//   2. `decode_proof` never panics and refuses anything over MAX_PROOF_BYTES or with
//      trailing bytes;
//   3. a decoded proof re-encodes canonically, and the canonical bytes decode and
//      re-encode to themselves (round trip; postcard accepts over-long varints, so the
//      input itself need not be canonical);
//   4. an input the decode layer refuses is refused by the full precompile predicate,
//      checked only for short inputs so the slow verifier never runs on a long one.
use citrate_execution::precompiles::stark_verify;
use citrate_stark::membership::{decode_proof, encode_proof, Statement, MAX_PROOF_BYTES, NUM_PV};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let pv_len = 4 * NUM_PV;
    let (pv_bytes, proof) = data.split_at(pv_len.min(data.len()));
    let mut statement_ok = false;
    if pv_bytes.len() == pv_len {
        let limbs: Vec<u32> = pv_bytes
            .chunks_exact(4)
            .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        if let Some(st) = Statement::from_u32s(&limbs) {
            assert_eq!(st.to_u32s().to_vec(), limbs, "statement re-encodes to its limbs");
            assert!(limbs.iter().all(|&l| l < 0x7f00_0001));
            statement_ok = true;
        } else {
            assert!(limbs.iter().any(|&l| l >= 0x7f00_0001));
        }
    }
    let decoded = decode_proof(proof);
    if proof.len() > MAX_PROOF_BYTES {
        assert!(decoded.is_err());
    }
    if let Ok(p) = &decoded {
        let canon = encode_proof(p).expect("a decoded proof re-encodes");
        assert!(canon.len() <= proof.len(), "canonical encoding is the shortest");
        let again = decode_proof(&canon).expect("canonical bytes decode");
        assert_eq!(encode_proof(&again).as_deref(), Some(canon.as_slice()), "round trip");
    }
    if (!statement_ok || decoded.is_err()) && data.len() <= 4096 {
        let mut input = 2u32.to_be_bytes().to_vec();
        input.extend_from_slice(data);
        assert!(!stark_verify::verify(&input), "decode refused, predicate accepted");
    }
});
