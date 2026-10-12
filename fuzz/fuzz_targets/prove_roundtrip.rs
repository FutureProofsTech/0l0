#![no_main]
//! Structure-aware prover fuzzer (Phase 2.4a): builds witnesses from the
//! input bytes (sometimes valid ternary, sometimes mutated), runs the full
//! prove→verify pipeline on the DEPLOYMENT path (ctx-bound + hedged), and
//! asserts the contract: no panics; valid relation ⇒ verify accepts;
//! invalid ⇒ prove refuses or verify rejects.
//! Panics/hangs are the only bugs; rejections are expected outcomes.
use libfuzzer_sys::fuzz_target;
use sq_pq::commit::{derive_matrix, Commitment, MatrixA};
use sq_pq::params::{M_COLS, N_ROWS, Q};
use sq_pq::prover::{check_relation, prove_ctx_hedged, sample_witness_for};
use sq_pq::ring::Poly;

const FUZZ_CTX: &[u8] = b"prove-roundtrip-fuzz-v1";

fn splitmix(s: &mut u64) -> u64 {
    *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z: u64 = *s;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 64 {
        return;
    }
    let mut s: u64 = 0;
    for (i, b) in data.iter().take(8).enumerate() {
        s |= (*b as u64) << (8 * i);
    }
    if s == 0 {
        s = 0x1234_5678;
    }
    let mut seed32 = |tag: u8| {
        let mut out: [u8; 32] = [tag; 32];
        for b in &mut out {
            s = splitmix(&mut s);
            *b ^= (s & 0xFF) as u8;
        }
        out
    };
    let aseed: [u8; 32] = seed32(0xA1);
    let wseed: [u8; 32] = seed32(0xB2);
    let sseed: [u8; 32] = seed32(0xC3);
    let eseed: [u8; 32] = seed32(0xE5);
    let Ok(a): Result<MatrixA, _> = derive_matrix(&aseed) else {
        return;
    };
    let (mut w, y, t): ([Poly; M_COLS], Commitment, u32) = sample_witness_for(&a, &wseed);
    // Mutate the witness into ternary/valid, ternary/invalid-y, or
    // non-ternary classes (deterministic from input bytes).
    let mode: u64 = splitmix(&mut s) % 4;
    let mut ymut: Commitment = y;
    if mode == 1 {
        // Break the linear equation (wrong y).
        let r: usize = (splitmix(&mut s) % N_ROWS as u64) as usize;
        let k: usize = (splitmix(&mut s) % 64) as usize;
        ymut[r][k] = (ymut[r][k] + 1) % Q;
    } else if mode == 2 {
        // Break ternary (norm smuggle attempt).
        let c: usize = (splitmix(&mut s) % M_COLS as u64) as usize;
        let k: usize = (splitmix(&mut s) % 64) as usize;
        w[c][k] = 2;
    } else if mode == 3 {
        // Randomize a coefficient fully (may or may not stay valid).
        let c: usize = (splitmix(&mut s) % M_COLS as u64) as usize;
        let k: usize = (splitmix(&mut s) % 64) as usize;
        w[c][k] = (splitmix(&mut s) % u64::from(Q)) as u32;
    }
    match prove_ctx_hedged(&a, &w, &ymut, t, &sseed, FUZZ_CTX, &eseed) {
        Ok(p) => {
            // Prover accepted: the relation MUST hold and verify MUST pass.
            assert!(
                check_relation(&a, &w, &ymut, t),
                "prover accepted unsatisfied relation"
            );
            assert!(
                sq_pq::verifier::verify_ctx(&a, &ymut, t, &p, FUZZ_CTX).is_ok(),
                "honest proof must verify"
            );
        }
        Err(_) => {
            // Rejection is always acceptable (exhaustion, refusal, or
            // all-zero entropy from degenerate fuzzer bytes).
        }
    }
});
