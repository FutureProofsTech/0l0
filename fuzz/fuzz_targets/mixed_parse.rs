#![no_main]
use libfuzzer_sys::fuzz_target;
use sq_pq::mixed::{
    verify_mixed_in, verify_mixed_out, ChainMat34, MixedMatsIn, MixedMatsOut, MixedProofIn,
    MixedProofOut, MixedStmtIn, MixedStmtOut, M_IN_BYTES, M_OUT_BYTES,
};
use sq_pq::ring::NCOEFFS;
use std::sync::OnceLock;

fn submat34(seed: &[u8; 32]) -> ChainMat34 {
    let full = sq_pq::commit::derive_matrix(seed).expect("matrix");
    let mut out: ChainMat34 = [[[0; NCOEFFS]; 4]; 3];
    for (r, row) in out.iter_mut().enumerate() {
        for (c, poly) in row.iter_mut().enumerate() {
            *poly = full[r][c];
        }
    }
    out
}

fn mats() -> &'static (MixedMatsIn, MixedMatsOut) {
    static M: OnceLock<(MixedMatsIn, MixedMatsOut)> = OnceLock::new();
    M.get_or_init(|| {
        let a_v = sq_pq::commit::derive_matrix(&[11; 32]).expect("matrix");
        let a_m = sq_pq::commit::derive_matrix(&[12; 32]).expect("matrix");
        let a_pk = sq_pq::commit::derive_matrix(&[13; 32]).expect("matrix");
        let a_p = submat34(&[14; 32]);
        let a_n = submat34(&[15; 32]);
        (
            MixedMatsIn {
                a_v,
                a_m,
                a_pk,
                a_p,
                a_n,
            },
            MixedMatsOut { a_v, a_m, a_pk },
        )
    })
}

fn dummy_in() -> MixedStmtIn {
    MixedStmtIn {
        cv: [[1; NCOEFFS]; 9],
        cm: [[2; NCOEFFS]; 9],
        pk: [[3; NCOEFFS]; 3],
        n: [[4; NCOEFFS]; 3],
    }
}

fn dummy_out() -> MixedStmtOut {
    MixedStmtOut {
        cv: [[1; NCOEFFS]; 9],
        cm: [[2; NCOEFFS]; 9],
        recipient: [[3; NCOEFFS]; 3],
    }
}

fuzz_target!(|data: &[u8]| {
    // Must never panic: parse errors and verification failures are
    // both acceptable outcomes; only panics/hangs are bugs. Statements
    // are fixed dummies (rejected at the equations); the fuzzer owns
    // only the proof bytes.
    let (mi, mo) = mats();
    if data.len() == M_IN_BYTES {
        let mut raw: [u8; M_IN_BYTES] = [0; M_IN_BYTES];
        raw.copy_from_slice(data);
        if let Ok(p) = MixedProofIn::from_slice(&raw) {
            let _ = verify_mixed_in(mi, &dummy_in(), &p, None);
        }
    } else if data.len() == M_OUT_BYTES {
        let mut raw: [u8; M_OUT_BYTES] = [0; M_OUT_BYTES];
        raw.copy_from_slice(data);
        if let Ok(p) = MixedProofOut::from_slice(&raw) {
            let _ = verify_mixed_out(mo, &dummy_out(), &p, None);
        }
    }
});
