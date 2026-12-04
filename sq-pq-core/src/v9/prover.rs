// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! v9 MLWE prover: proves knowledge of `(w, e)` with `A·w + e = y`,
//! `w` ternary, `e ∈ [-5,5]`, `⟨w,w⟩ = t`.
//!
//! Masks `r_w, r_e ∈ [-2^24, 2^24]`; mask base is hedged over the full
//! statement plus caller entropy (all-zero entropy refused).

use crate::error::{Error, Result};
use crate::hash::{hash, xof_into};
use crate::params_v9::{
    BETA_V9, B_NORM_V9, MASK_BOUND_V9, M_COLS_V9, NOISE_ETA_V9, N_ROWS_V9, PROOF_VERSION_V9, Q_V9,
    RESP_BOUND_V9, Z_W_BYTES_V9,
};
use crate::transcript::Transcript;
use crate::v9::commit::{
    add_noise, commit_precomputed, twisted_ntt_matrix, Commitment, MatrixA, M, N,
};
use crate::v9::proof::{pack_block, salt_of, ResponseBlock, ZE_OFF, ZW_OFF};
use crate::v9::ring::{add_mod, centered, poly_mul_sparse, Poly, NCOEFFS, Q};

const TAG_PROJ: u8 = 0x50;
const TAG_WITNESS: u8 = 0x77;
const SAMPLING_RETRIES: u8 = 8;
const MASK_LEN: usize = M_COLS_V9 * NCOEFFS;

/// Public transcript material (hoisted per call).
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Publics {
    /// `H(flat A)`.
    pub a_digest: [u8; 32],
    /// `H(flat y)`.
    pub y_digest: [u8; 32],
}

/// Flat LE32 encoding of a commitment (20 polys).
#[must_use]
#[inline]
pub fn flat_commitment(y: &Commitment) -> [u8; N * NCOEFFS * 4] {
    let mut out: [u8; N * NCOEFFS * 4] = [0; N * NCOEFFS * 4];
    for (r, poly) in y.iter().enumerate() {
        for (k, c) in poly.iter().enumerate() {
            let o: usize = r * NCOEFFS * 4 + k * 4;
            if let Some(slot) = out.get_mut(o..o + 4) {
                slot.copy_from_slice(&c.to_le_bytes());
            }
        }
    }
    out
}

/// Centered inner product mod `q` (witness packing scalar).
#[must_use]
#[inline]
pub fn inner_prod(w: &[Poly; M]) -> u32 {
    let mut acc: i128 = 0;
    for poly in w {
        for c in poly {
            let v: i128 = i128::from(centered(*c));
            acc += v * v;
        }
    }
    let q: i128 = i128::from(Q);
    let mut r: i128 = acc % q;
    if r < 0 {
        r += q;
    }
    u32::try_from(r).unwrap_or(0)
}

/// Check the v9 relation `A·w + e = y`, `w` ternary, `e ∈ [-5,5]`,
/// `‖w‖₂ ≤ B_NORM`, `⟨w,w⟩ = t`.
#[must_use]
#[inline]
#[allow(clippy::many_single_char_names)]
pub fn check_relation(a: &MatrixA, w: &[Poly; M], e: &[Poly; N], y: &Commitment, t: u32) -> bool {
    let aw: Commitment = crate::v9::commit::commit(a, w);
    let got: Commitment = add_noise(&aw, e);
    if got != *y {
        return false;
    }
    let mut sum_sq: u64 = 0;
    for poly in w {
        for c in poly {
            let v: i64 = centered(*c);
            if v < -i64::from(BETA_V9) || v > i64::from(BETA_V9) {
                return false;
            }
            sum_sq += u64::try_from(v * v).unwrap_or(0);
        }
    }
    for poly in e {
        for c in poly {
            let v: i64 = centered(*c);
            if v < -i64::from(NOISE_ETA_V9) || v > i64::from(NOISE_ETA_V9) {
                return false;
            }
        }
    }
    let b2: u64 = u64::from(B_NORM_V9) * u64::from(B_NORM_V9);
    sum_sq <= b2 && u32::try_from(sum_sq).unwrap_or(u32::MAX) == t % Q_V9
}

fn params_block() -> [u8; 40] {
    let mut p: [u8; 40] = [0; 40];
    p[0..8].copy_from_slice(
        &u64::try_from(crate::params_v9::D_V9)
            .unwrap_or(0)
            .to_le_bytes(),
    );
    p[8..12].copy_from_slice(&Q_V9.to_le_bytes());
    p[12..16].copy_from_slice(&BETA_V9.to_le_bytes());
    p[16..20].copy_from_slice(&B_NORM_V9.to_le_bytes());
    p[20..24].copy_from_slice(&NOISE_ETA_V9.to_le_bytes());
    p[24..28].copy_from_slice(&MASK_BOUND_V9.to_le_bytes());
    p[28..32].copy_from_slice(&RESP_BOUND_V9.to_le_bytes());
    p[32] = PROOF_VERSION_V9;
    p[33] = u8::try_from(N_ROWS_V9).unwrap_or(0);
    p[34] = u8::try_from(M_COLS_V9).unwrap_or(0);
    p
}

/// v9 round challenge (single round).
pub(crate) fn round_challenge(
    pubs: &Publics,
    t: u32,
    salt: &[u8; 32],
    t1d: &[u8; 32],
    ctx: &[u8],
) -> Result<[u8; 32]> {
    let mut tr: Transcript = Transcript::new(b"sq-pq/v9/R*-mlwe");
    tr.absorb(b"params", &params_block())?;
    tr.absorb(b"A", &pubs.a_digest)?;
    tr.absorb(b"y", &pubs.y_digest)?;
    tr.absorb(b"t", &t.to_le_bytes())?;
    tr.absorb(b"ctx", ctx)?;
    tr.absorb(b"salt", salt)?;
    tr.absorb(b"t1", t1d)?;
    tr.challenge32(TAG_PROJ)
}

/// Hedged mask base: full statement + entropy (zero entropy refused).
fn hedge_digest(
    w: &[Poly; M],
    e: &[Poly; N],
    pubs: &Publics,
    t: u32,
    ctx: &[u8],
    salt: &[u8; 32],
    entropy: &[u8; 32],
) -> Result<[u8; 32]> {
    if entropy == &[0; 32] {
        return Err(Error::EntropyRequired);
    }
    let mut input: [u8; 12 + 2 * MASK_LEN * 4 + 32 * 5 + 4] = [0; 10416];
    input
        .get_mut(..12)
        .ok_or(Error::InvalidParams)?
        .copy_from_slice(b"0l0-hedge-v9");
    let mut pos: usize = 12;
    for poly in w.iter().chain(e.iter()) {
        for c in poly {
            input
                .get_mut(pos..pos + 4)
                .ok_or(Error::InvalidParams)?
                .copy_from_slice(&c.to_le_bytes());
            pos += 4;
        }
    }
    input
        .get_mut(pos..pos + 32)
        .ok_or(Error::InvalidParams)?
        .copy_from_slice(&pubs.a_digest);
    pos += 32;
    input
        .get_mut(pos..pos + 32)
        .ok_or(Error::InvalidParams)?
        .copy_from_slice(&pubs.y_digest);
    pos += 32;
    input
        .get_mut(pos..pos + 4)
        .ok_or(Error::InvalidParams)?
        .copy_from_slice(&t.to_le_bytes());
    pos += 4;
    let cdig: [u8; 32] = hash(ctx);
    input
        .get_mut(pos..pos + 32)
        .ok_or(Error::InvalidParams)?
        .copy_from_slice(&cdig);
    pos += 32;
    input
        .get_mut(pos..pos + 32)
        .ok_or(Error::InvalidParams)?
        .copy_from_slice(salt);
    pos += 32;
    input
        .get_mut(pos..pos + 32)
        .ok_or(Error::InvalidParams)?
        .copy_from_slice(entropy);
    let end: usize = pos + 32;
    let data = input.get(..end).ok_or(Error::InvalidParams)?;
    Ok(hash(data))
}

/// Sample `NN` uniform polynomials with coefficients in `[-bound, bound]`.
///
/// # Errors
/// * [`Error::InvalidParams`] if `NN > 256` or `bound` is too large.
///
/// # Panics
/// Never in practice: the fixed 34/512-byte streams are bounds-checked by
/// construction.
#[inline]
pub fn sample_masks<const NN: usize>(seed: &[u8; 32], bound: u32) -> Result<[[u32; NCOEFFS]; NN]> {
    if bound > (u32::MAX - 1) / 2 {
        return Err(Error::InvalidParams);
    }
    let range: u32 = 2 * bound + 1;
    let rej: u64 = (u64::from(u32::MAX) / u64::from(range)) * u64::from(range);
    let mut out: [[u32; NCOEFFS]; NN] = [[0; NCOEFFS]; NN];
    for (idx, poly) in out.iter_mut().enumerate() {
        let mut input: [u8; 34] = [0; 34];
        input[..32].copy_from_slice(seed);
        input[32] = u8::try_from(idx).map_err(|_| Error::InvalidParams)?;
        input[33] = 0;
        let mut stream: [u8; 512] = [0; 512];
        xof_into(&input, crate::transcript::TAG_BLIND, &mut stream)?;
        let mut cursor: usize = 0;
        for dst in poly.iter_mut() {
            loop {
                let b: [u8; 4] = stream
                    .get(cursor..cursor + 4)
                    .ok_or(Error::SamplingExhausted)?
                    .try_into()
                    .map_err(|_| Error::SamplingExhausted)?;
                cursor += 4;
                let v: u32 = u32::from_le_bytes(b);
                if u64::from(v) < rej {
                    let r: i64 = i64::from(v % range) - i64::from(bound);
                    *dst = if r < 0 {
                        Q - u32::try_from(-r).unwrap_or(0)
                    } else {
                        u32::try_from(r).unwrap_or(0)
                    };
                    break;
                }
            }
        }
    }
    Ok(out)
}

/// Prove the v9 relation.
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if the relation does not hold.
/// * [`Error::SamplingExhausted`] if all rejection attempts fail.
/// * [`Error::EntropyRequired`] if `entropy` is all zeros.
/// * [`Error::TranscriptError`] if `ctx.len() > 2048`.
#[allow(clippy::large_stack_arrays)]
#[allow(clippy::too_many_arguments)] // public API mirrors the relation
#[allow(clippy::many_single_char_names)]
#[inline]
pub fn prove(
    a: &MatrixA,
    w: &[Poly; M],
    e: &[Poly; N],
    y: &Commitment,
    t: u32,
    salt: &[u8; 32],
    ctx: &[u8],
    entropy: &[u8; 32],
) -> Result<crate::v9::proof::Proof> {
    if !check_relation(a, w, e, y, t) {
        return Err(Error::UnsatisfiedRelation);
    }
    if ctx.len() > 2048 {
        return Err(Error::TranscriptError);
    }
    let antt = twisted_ntt_matrix(a);
    let pubs: Publics = Publics {
        a_digest: hash(&flat_matrix(a)),
        y_digest: hash(&flat_commitment(y)),
    };
    let mask_base: [u8; 32] = hedge_digest(w, e, &pubs, t, ctx, salt, entropy)?;
    let mut attempt: u8 = 0;
    while attempt < SAMPLING_RETRIES {
        let mut seed_in: [u8; 34] = [0; 34];
        seed_in[..32].copy_from_slice(&mask_base);
        seed_in[32] = attempt;
        seed_in[33] = 0;
        let seed: [u8; 32] = hash(&seed_in);
        let rw: [Poly; M] = sample_masks::<M>(&seed, MASK_BOUND_V9)?;
        let re: [Poly; N] = sample_masks::<N>(&seed, MASK_BOUND_V9)?;
        let t1: Commitment = add_noise(&commit_precomputed(&antt, &rw), &re);
        let t1d: [u8; 32] = hash(&flat_commitment(&t1));
        let c_seed: [u8; 32] = round_challenge(&pubs, t, salt, &t1d, ctx)?;
        let c: Poly = crate::v9::ring::expand_challenge(&c_seed);
        let mut zw: ResponseBlock = [[0; NCOEFFS]; M];
        for (dst, (rp, wp)) in zw.iter_mut().zip(rw.iter().zip(w.iter())) {
            let cw: Poly = poly_mul_sparse(&c, wp);
            for (d, (a, b)) in dst.iter_mut().zip(rp.iter().zip(cw.iter())) {
                *d = add_mod(*a, *b);
            }
        }
        let mut ze: ResponseBlock = [[0; NCOEFFS]; N];
        for (dst, (rp, ep)) in ze.iter_mut().zip(re.iter().zip(e.iter())) {
            let ce: Poly = poly_mul_sparse(&c, ep);
            for (d, (a, b)) in dst.iter_mut().zip(rp.iter().zip(ce.iter())) {
                *d = add_mod(*a, *b);
            }
        }
        if !responses_ok(&zw) || !responses_ok(&ze) {
            attempt += 1;
            continue;
        }
        let mut body: [u8; crate::params_v9::PROOF_BYTES_V9 - 1] =
            [0; crate::params_v9::PROOF_BYTES_V9 - 1];
        body.get_mut(..32)
            .ok_or(Error::InvalidParams)?
            .copy_from_slice(&t1d);
        pack_block::<M>(
            &zw,
            body.get_mut(ZW_OFF..ZW_OFF + Z_W_BYTES_V9)
                .ok_or(Error::InvalidParams)?,
        )?;
        pack_block::<N>(
            &ze,
            body.get_mut(ZE_OFF..ZE_OFF + Z_W_BYTES_V9)
                .ok_or(Error::InvalidParams)?,
        )?;
        body.get_mut(crate::v9::proof::SALT_OFF..crate::v9::proof::SALT_OFF + 32)
            .ok_or(Error::InvalidParams)?
            .copy_from_slice(salt);
        return Ok(crate::v9::proof::Proof {
            version: PROOF_VERSION_V9,
            body,
        });
    }
    Err(Error::SamplingExhausted)
}

fn responses_ok(z: &ResponseBlock) -> bool {
    let bound: i64 = i64::from(RESP_BOUND_V9);
    let mut bad: u64 = 0;
    for poly in z {
        for c in poly {
            let v: i64 = centered(*c);
            bad |= u64::from(v < -bound) | u64::from(v > bound);
        }
    }
    bad == 0
}

/// Flat encoding of `A` (for the transcript digest).
#[allow(clippy::large_stack_arrays)]
#[must_use]
#[inline]
pub fn flat_matrix(a: &MatrixA) -> [u8; N * M * NCOEFFS * 4] {
    let mut out: [u8; N * M * NCOEFFS * 4] = [0; N * M * NCOEFFS * 4];
    for (r, row) in a.iter().enumerate() {
        for (c, poly) in row.iter().enumerate() {
            for (k, v) in poly.iter().enumerate() {
                let o: usize = (r * M + c) * NCOEFFS * 4 + k * 4;
                if let Some(slot) = out.get_mut(o..o + 4) {
                    slot.copy_from_slice(&v.to_le_bytes());
                }
            }
        }
    }
    out
}

/// Deterministic witness sampler for tests/benches: ternary `w`, noise
/// `e`, `y = A·w + e`, `t = ⟨w,w⟩`.
///
/// # Panics
/// Panics only if the fixed XOF streams fail (unreachable sizes).
#[must_use]
#[allow(clippy::large_stack_arrays)]
#[allow(clippy::many_single_char_names)]
#[inline]
pub fn sample_witness_for(a: &MatrixA, seed: &[u8; 32]) -> ([Poly; M], [Poly; N], Commitment, u32) {
    let mut input: [u8; 34] = [0; 34];
    input[..32].copy_from_slice(seed);
    input[32] = 1;
    let mut stream: [u8; 2048] = [0; 2048];
    if xof_into(&input, TAG_WITNESS, &mut stream).is_err() {
        return ([[0; NCOEFFS]; M], [[0; NCOEFFS]; N], [[0; NCOEFFS]; N], 0);
    }
    let mut w: [Poly; M] = [[0; NCOEFFS]; M];
    let mut pos: usize = 0;
    for poly in &mut w {
        for c in poly.iter_mut() {
            *c = match stream.get(pos % stream.len()).copied().unwrap_or(0) % 3 {
                0 => 0,
                1 => 1,
                _ => Q - 1,
            };
            pos += 1;
        }
    }
    let mut e: [Poly; N] = [[0; NCOEFFS]; N];
    for (idx, poly) in e.iter_mut().enumerate() {
        *poly = crate::v9::commit::sample_noise(seed, u8::try_from(idx % 256).unwrap_or(0));
    }
    let y: Commitment = add_noise(&crate::v9::commit::commit(a, &w), &e);
    let t: u32 = inner_prod(&w);
    (w, e, y, t)
}

/// Salt extraction helper for tests (re-exported).
#[must_use]
#[inline]
pub fn proof_salt(p: &crate::v9::proof::Proof) -> [u8; 32] {
    salt_of(&p.body)
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::many_single_char_names,
    clippy::large_stack_arrays
)]
mod edge_tests {
    use super::*;

    #[test]
    fn mask_bound_is_checked() {
        assert_eq!(
            sample_masks::<2>(&[1; 32], u32::MAX),
            Err(Error::InvalidParams)
        );
    }

    #[test]
    fn relation_gate_rejects_bad_bounds() {
        let a = crate::v9::commit::derive_matrix(&[3; 32]).expect("matrix");
        let (w, e, y, t) = sample_witness_for(&a, &[4; 32]);
        assert!(check_relation(&a, &w, &e, &y, t));
        let mut bad_w = w;
        bad_w[0][0] = 2;
        assert!(!check_relation(&a, &bad_w, &e, &y, t));
        let mut bad_e = e;
        bad_e[0][0] = 6;
        assert!(!check_relation(&a, &w, &bad_e, &y, t));
        assert!(!check_relation(&a, &w, &e, &y, t.wrapping_add(1)));
    }

    #[test]
    fn response_gate_rejects_out_of_range() {
        let mut z: ResponseBlock = [[0; NCOEFFS]; N];
        assert!(responses_ok(&z));
        z[0][0] = (RESP_BOUND_V9 + 1) % Q;
        assert!(!responses_ok(&z));
    }

    #[test]
    fn prove_rejects_oversize_context_and_returns_salt() {
        let a = crate::v9::commit::derive_matrix(&[5; 32]).expect("matrix");
        let (w, e, y, t) = sample_witness_for(&a, &[6; 32]);
        assert_eq!(
            prove(&a, &w, &e, &y, t, &[7; 32], &[0u8; 2049], &[8; 32]),
            Err(Error::TranscriptError)
        );
        // Successful proof, then salt extraction is stable.
        let p = prove(&a, &w, &e, &y, t, &[7; 32], b"ctx", &[8; 32]).expect("proof");
        let s1 = proof_salt(&p);
        let s2 = proof_salt(&p);
        assert_eq!(s1, s2);
    }
}
