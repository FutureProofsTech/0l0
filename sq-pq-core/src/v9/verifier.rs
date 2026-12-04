// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! v9 MLWE verifier: recompute `t1' = A·z_w + z_e − c·y`, check its
//! digest and canonical response bounds.

use crate::error::{Error, Result};
use crate::hash::hash;
use crate::params_v9::{PROOF_VERSION_V9, Z_W_BYTES_V9};
use crate::v9::commit::{add_noise, commit_precomputed, twisted_ntt_matrix, Commitment, MatrixA};
use crate::v9::proof::{digest_of, salt_of, unpack_block, Proof, ZE_OFF, ZW_OFF};
use crate::v9::prover::{flat_commitment, flat_matrix, round_challenge, Publics};
use crate::v9::ring::{poly_mul_sparse, sub_mod, Poly, NCOEFFS};

/// Verify a v9 proof against `(a, y, t, ctx)`.
///
/// # Errors
/// * [`Error::MalformedEncoding`] on version/packing/range failure.
/// * [`Error::VerificationFailed`] on digest or equation mismatch.
/// * [`Error::TranscriptError`] if `ctx.len() > 2048`.
#[allow(clippy::large_stack_arrays)]
#[inline]
pub fn verify(a: &MatrixA, y: &Commitment, t: u32, proof: &Proof, ctx: &[u8]) -> Result<()> {
    if proof.version != PROOF_VERSION_V9 {
        return Err(Error::MalformedEncoding);
    }
    if ctx.len() > 2048 {
        return Err(Error::TranscriptError);
    }
    let digest: [u8; 32] = digest_of(&proof.body);
    let salt: [u8; 32] = salt_of(&proof.body);
    let zw = unpack_block::<20>(&proof.body[ZW_OFF..ZW_OFF + Z_W_BYTES_V9])?;
    let ze = unpack_block::<20>(&proof.body[ZE_OFF..ZE_OFF + Z_W_BYTES_V9])?;
    let antt = twisted_ntt_matrix(a);
    let pubs: Publics = Publics {
        a_digest: hash(&flat_matrix(a)),
        y_digest: hash(&flat_commitment(y)),
    };
    let c_seed: [u8; 32] =
        round_challenge(&pubs, t, &salt, &digest, ctx).map_err(|_| Error::VerificationFailed)?;
    let c: Poly = crate::v9::ring::expand_challenge(&c_seed);
    let az: Commitment = commit_precomputed(&antt, &zw);
    let az_e: Commitment = add_noise(&az, &ze);
    let mut t1p: Commitment = [[0; NCOEFFS]; crate::v9::commit::N];
    for ((row, az_row), y_row) in t1p.iter_mut().zip(az_e.iter()).zip(y.iter()) {
        let cy: Poly = poly_mul_sparse(&c, y_row);
        for (dst, (a, b)) in row.iter_mut().zip(az_row.iter().zip(cy.iter())) {
            *dst = sub_mod(*a, *b);
        }
    }
    if hash(&flat_commitment(&t1p)) != digest {
        return Err(Error::VerificationFailed);
    }
    // `unpack_block` already enforced `‖z‖∞ ≤ RESP` for both blocks.
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::float_arithmetic,
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    clippy::alloc_instead_of_core,
    clippy::many_single_char_names
)]
#[allow(clippy::missing_panics_doc)]
mod tests {
    use super::verify;
    use crate::params_v9::PROOF_BYTES_V9;
    use crate::v9::commit::{derive_matrix, MatrixA};
    use crate::v9::proof::Proof;
    use crate::v9::prover::{prove, sample_witness_for};

    const CTX: &[u8] = b"v9-test-ctx";
    const ENTROPY: [u8; 32] = [0x9A; 32];

    fn setup() -> (
        MatrixA,
        [crate::v9::ring::Poly; 20],
        [crate::v9::ring::Poly; 20],
        crate::v9::commit::Commitment,
        u32,
    ) {
        let a = derive_matrix(&[11; 32]).expect("matrix");
        let (w, e, y, t) = sample_witness_for(&a, &[22; 32]);
        (a, w, e, y, t)
    }

    fn make(
        a: &MatrixA,
        w: &[crate::v9::ring::Poly; 20],
        e: &[crate::v9::ring::Poly; 20],
        y: &crate::v9::commit::Commitment,
        t: u32,
    ) -> Proof {
        let mut made: Option<Proof> = None;
        for i in 0..100u32 {
            let mut salt: [u8; 32] = [0x5C; 32];
            salt[..4].copy_from_slice(&i.to_le_bytes());
            if let Ok(p) = prove(a, w, e, y, t, &salt, CTX, &ENTROPY) {
                made = Some(p);
                break;
            }
        }
        made.expect("working salt")
    }

    #[test]
    fn v9_roundtrip_and_negatives() {
        let (a, w, e, y, t) = setup();
        let p = make(&a, &w, &e, &y, t);
        assert_eq!(p.to_bytes().len(), PROOF_BYTES_V9);
        verify(&a, &y, t, &p, CTX).expect("roundtrip");
        // Wrong statement fields reject.
        let mut y2 = y;
        y2[0][0] = (y2[0][0] + 1) % crate::v9::ring::Q;
        assert!(verify(&a, &y2, t, &p, CTX).is_err());
        assert!(verify(&a, &y, t ^ 1, &p, CTX).is_err());
        assert!(verify(&a, &y, t, &p, b"other-ctx").is_err());
        // Version downgrade fails at parse.
        let mut raw = p.to_bytes();
        raw[0] = 8;
        assert!(Proof::from_bytes(&raw).is_err());
        // Tamper each region.
        for pos in [0usize, 5, 31, 32, 2000, 4031, 4032, 6000, 8063] {
            if pos == 0 {
                continue;
            }
            let mut bad = p;
            bad.body[pos] ^= 1;
            assert!(verify(&a, &y, t, &bad, CTX).is_err(), "tamper {pos}");
        }
    }

    #[test]
    fn v9_zero_entropy_refused_and_bad_witness_refused() {
        let (a, mut w, e, y, t) = setup();
        let salt: [u8; 32] = [7; 32];
        assert_eq!(
            prove(&a, &w, &e, &y, t, &salt, CTX, &[0; 32]),
            Err(crate::error::Error::EntropyRequired)
        );
        w[0][0] = 2;
        assert_eq!(
            prove(&a, &w, &e, &y, t, &salt, CTX, &ENTROPY),
            Err(crate::error::Error::UnsatisfiedRelation)
        );
        // Out-of-range noise refused.
        let (a2, w2, mut e2, y2, t2) = setup();
        e2[0][0] = 6;
        assert_eq!(
            prove(&a2, &w2, &e2, &y2, t2, &salt, CTX, &ENTROPY),
            Err(crate::error::Error::UnsatisfiedRelation)
        );
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::large_stack_arrays
)]
mod edge_tests {
    use super::*;
    use crate::error::Error;

    fn zero_inputs() -> (MatrixA, Commitment, u32, Proof) {
        (
            [[[0; NCOEFFS]; crate::v9::commit::M]; crate::v9::commit::N],
            [[0; NCOEFFS]; crate::v9::commit::N],
            0,
            Proof {
                version: 0,
                body: [0; crate::params_v9::PROOF_BYTES_V9 - 1],
            },
        )
    }

    #[test]
    fn rejects_version_and_oversize_ctx() {
        let (a, y, t, mut proof) = zero_inputs();
        assert_eq!(
            verify(&a, &y, t, &proof, b""),
            Err(Error::MalformedEncoding)
        );
        proof.version = PROOF_VERSION_V9;
        assert_eq!(
            verify(&a, &y, t, &proof, &[0u8; 2049]),
            Err(Error::TranscriptError)
        );
    }
}
