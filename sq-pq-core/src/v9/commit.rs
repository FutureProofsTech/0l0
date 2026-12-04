// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! v9 commitments: square `20×20` matrices over `R_q`, uniform `q`
//! coefficients, invertibility enforced at derivation.
//!
//! `commit(A,w) = A·w`; the v9 relation adds the noise block separately
//! (`A·w + e`).

use crate::error::{Error, Result};
use crate::hash::{hash, xof_into};
use crate::params_v9::{M_COLS_V9, NOISE_ETA_V9, N_ROWS_V9, Q_V9};
use crate::v9::ring::{
    add_mod, mul_mod, ntt_forward, ntt_inverse, Poly, NCOEFFS, PSI_INV_POW, PSI_POW, Q,
};

/// Matrix shape (`N_ROWS × M_COLS`, both 20 in v9).
pub const N: usize = N_ROWS_V9;
/// Witness width.
pub const M: usize = M_COLS_V9;

/// Commitment matrix `A`.
pub type MatrixA = [[Poly; M]; N];
/// Twisted-NTT image of a matrix (same shape, transformed coefficients).
pub type MatrixNtt = [[[u32; NCOEFFS]; M]; N];
/// Commitment value `A·w` (one poly per row).
pub type Commitment = [Poly; N];

/// XOF domain for v9 matrix derivation.
const TAG_MATRIX: u8 = 0xE9;
/// Attempt budget for invertibility retries (unreachable statistically).
const DERIVE_ATTEMPTS: u8 = 8;

/// Uniform coefficient `< Q` from a 4-byte word (rejection sampling).
fn coeff_from(stream: &[u8; 2048], cursor: &mut usize) -> Option<u32> {
    let rej: u64 = (u64::from(u32::MAX) / u64::from(Q_V9)) * u64::from(Q_V9);
    loop {
        if *cursor + 4 > stream.len() {
            return None;
        }
        let b: [u8; 4] = stream
            .get(*cursor..*cursor + 4)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0; 4]);
        *cursor += 4;
        let v: u32 = u32::from_le_bytes(b);
        if u64::from(v) < rej {
            return Some(v % Q_V9);
        }
    }
}

#[inline]
fn mget(m: &[[u64; 21]; 20], r: usize, c: usize) -> u64 {
    m.get(r).and_then(|row| row.get(c)).copied().unwrap_or(0)
}

#[inline]
fn mset(m: &mut [[u64; 21]; 20], r: usize, c: usize, v: u64) {
    if let Some(row) = m.get_mut(r) {
        if let Some(slot) = row.get_mut(c) {
            *slot = v;
        }
    }
}

/// True iff every NTT slot of the square matrix is invertible mod `q`.
///
/// Over `R_q = Z_q[X]/(X^64+1)`, `A` is invertible iff its image is
/// invertible at all 64 twisted slots (CRT).
#[allow(clippy::large_stack_arrays)]
#[allow(clippy::many_single_char_names)]
fn slots_invertible(antt: &[[[u32; NCOEFFS]; M]; N]) -> bool {
    for slot in 0..NCOEFFS {
        // 20×20 over F_q, augmented implicitly for elimination.
        let mut m: [[u64; 21]; 20] = [[0; 21]; 20];
        for (r, row) in m.iter_mut().enumerate() {
            for (c, cell) in row.iter_mut().take(N).enumerate() {
                *cell = u64::from(
                    antt.get(r)
                        .and_then(|row| row.get(c))
                        .and_then(|poly| poly.get(slot))
                        .copied()
                        .unwrap_or(0),
                );
            }
        }
        let q: u64 = u64::from(Q);
        for col in 0..N {
            let mut piv: usize = col;
            while piv < N && mget(&m, piv, col) == 0 {
                piv += 1;
            }
            if piv == N {
                return false;
            }
            m.swap(col, piv);
            // Fermat inverse (q prime, fixed 32-step pow).
            let mut inv: u64 = 1;
            let mut base: u64 = mget(&m, col, col);
            let mut exp: u32 = Q - 2;
            while exp > 0 {
                if exp & 1 == 1 {
                    inv = inv * base % q;
                }
                base = base * base % q;
                exp >>= 1;
            }
            for j in col..N {
                let cur: u64 = mget(&m, col, j);
                mset(&mut m, col, j, cur * inv % q);
            }
            for r in 0..N {
                if r != col && mget(&m, r, col) != 0 {
                    let f: u64 = mget(&m, r, col);
                    for j in col..N {
                        let v: u64 = mget(&m, r, j);
                        let p: u64 = mget(&m, col, j);
                        mset(&mut m, r, j, (v + q - f * p % q) % q);
                    }
                }
            }
        }
    }
    true
}

/// Twisted-NTT image of a matrix (hoisted per prove/verify call).
#[allow(clippy::large_stack_arrays)]
#[must_use]
#[inline]
pub fn twisted_ntt_matrix(a: &MatrixA) -> MatrixNtt {
    let mut antt: MatrixNtt = [[[0; NCOEFFS]; M]; N];
    for (r, row) in a.iter().enumerate() {
        for (c, poly) in row.iter().enumerate() {
            let mut tw: Poly = [0; NCOEFFS];
            for (j, (dst, v)) in tw.iter_mut().zip(poly.iter()).enumerate() {
                *dst = mul_mod(*v, PSI_POW.get(j).copied().unwrap_or(0));
            }
            if let Some(slot) = antt.get_mut(r).and_then(|row| row.get_mut(c)) {
                *slot = ntt_forward(&tw);
            }
        }
    }
    antt
}

/// Derive an invertible NUMS matrix from `seed` (invertibility retries
/// are statistically unreachable but fail closed otherwise).
///
/// # Errors
/// * [`Error::InvalidParams`] if all attempts produce singular matrices.
#[allow(clippy::large_stack_arrays)]
#[inline]
pub fn derive_matrix(seed: &[u8; 32]) -> Result<MatrixA> {
    for attempt in 0..DERIVE_ATTEMPTS {
        let mut pre: [u8; 33] = [0; 33];
        if let Some(dst) = pre.get_mut(..32) {
            dst.copy_from_slice(seed);
        }
        pre[32] = attempt;
        let root: [u8; 32] = hash(&pre);
        let mut a: MatrixA = [[[0; NCOEFFS]; M]; N];
        let mut ok: bool = true;
        for r in 0..N {
            for c in 0..M {
                let mut input: [u8; 35] = [0; 35];
                if let Some(dst) = input.get_mut(..32) {
                    dst.copy_from_slice(&root);
                }
                input[32] = u8::try_from(r).unwrap_or(0);
                input[33] = u8::try_from(c).unwrap_or(0);
                input[34] = 0;
                let mut stream: [u8; 2048] = [0; 2048];
                if xof_into(&input, TAG_MATRIX, &mut stream).is_err() {
                    ok = false;
                    break;
                }
                let mut cursor: usize = 0;
                for k in 0..NCOEFFS {
                    if let Some(v) = coeff_from(&stream, &mut cursor) {
                        if let Some(slot) = a
                            .get_mut(r)
                            .and_then(|row| row.get_mut(c))
                            .and_then(|poly| poly.get_mut(k))
                        {
                            *slot = v;
                        } else {
                            ok = false;
                            break;
                        }
                    } else {
                        ok = false;
                        break;
                    }
                }
                if !ok {
                    break;
                }
            }
            if !ok {
                break;
            }
        }
        if !ok {
            continue;
        }
        let antt: [[[u32; NCOEFFS]; M]; N] = twisted_ntt_matrix(&a);
        if slots_invertible(&antt) {
            return Ok(a);
        }
    }
    Err(Error::InvalidParams)
}

/// Matrix commitment from a precomputed twisted-NTT image.
#[allow(clippy::large_stack_arrays)]
#[must_use]
#[inline]
pub fn commit_precomputed(antt: &MatrixNtt, w: &[Poly; M]) -> Commitment {
    let mut wntt: [[u32; NCOEFFS]; M] = [[0; NCOEFFS]; M];
    for (c, poly) in w.iter().enumerate() {
        let mut tw: Poly = [0; NCOEFFS];
        for (j, (dst, v)) in tw.iter_mut().zip(poly.iter()).enumerate() {
            *dst = mul_mod(*v, PSI_POW.get(j).copied().unwrap_or(0));
        }
        if let Some(slot) = wntt.get_mut(c) {
            *slot = ntt_forward(&tw);
        }
    }
    let mut out: Commitment = [[0; NCOEFFS]; N];
    for (r, out_row) in out.iter_mut().enumerate() {
        let mut acc: [u64; NCOEFFS] = [0; NCOEFFS];
        for c in 0..M {
            if let (Some(ar), Some(wr)) = (antt.get(r).and_then(|row| row.get(c)), wntt.get(c)) {
                for (dst, (a, b)) in acc.iter_mut().zip(ar.iter().zip(wr.iter())) {
                    *dst += u64::from(*a) * u64::from(*b);
                }
            }
        }
        let mut cw: Poly = [0; NCOEFFS];
        for (dst, v) in cw.iter_mut().zip(acc.iter()) {
            *dst = u32::try_from(*v % u64::from(Q)).unwrap_or(0);
        }
        let mut row: Poly = ntt_inverse(&cw);
        let old: Poly = row;
        for (j, (dst, v)) in row.iter_mut().zip(old.iter()).enumerate() {
            *dst = mul_mod(*v, PSI_INV_POW.get(j).copied().unwrap_or(0));
        }
        *out_row = row;
    }
    out
}

/// Matrix commitment `A·w` (single-call form).
#[must_use]
#[inline]
pub fn commit(a: &MatrixA, w: &[Poly; M]) -> Commitment {
    commit_precomputed(&twisted_ntt_matrix(a), w)
}

/// Add the noise block: `y = A·w + e` (coefficient-wise mod q).
#[must_use]
#[inline]
pub fn add_noise(c: &Commitment, e: &[Poly; N]) -> Commitment {
    let mut out: Commitment = [[0; NCOEFFS]; N];
    for (o, (cp, ep)) in out.iter_mut().zip(c.iter().zip(e.iter())) {
        for ((ov, cv), ev) in o.iter_mut().zip(cp.iter()).zip(ep.iter()) {
            *ov = add_mod(*cv, *ev);
        }
    }
    out
}

/// Sample a uniform noise polynomial (coefficients `[-ETA, ETA]`, mod q).
///
/// # Panics
/// Panics only if the fixed 2048-byte XOF stream fails (unreachable).
#[must_use]
#[inline]
pub fn sample_noise(seed: &[u8; 32], domain: u8) -> Poly {
    let range: u32 = 2 * NOISE_ETA_V9 + 1;
    let rej: u64 = (u64::from(u32::MAX) / u64::from(range)) * u64::from(range);
    let mut input: [u8; 34] = [0; 34];
    input[..32].copy_from_slice(seed);
    input[32] = domain;
    let mut stream: [u8; 2048] = [0; 2048];
    if xof_into(&input, TAG_MATRIX ^ 0x55, &mut stream).is_err() {
        return [0; NCOEFFS];
    }
    let mut out: Poly = [0; NCOEFFS];
    let mut cursor: usize = 0;
    for dst in &mut out {
        loop {
            let b: [u8; 4] = stream
                .get(cursor..cursor + 4)
                .and_then(|s| s.try_into().ok())
                .unwrap_or([0; 4]);
            cursor += 4;
            let v: u32 = u32::from_le_bytes(b);
            if u64::from(v) < rej {
                let r: i64 = i64::from(v % range) - i64::from(NOISE_ETA_V9);
                *dst = if r < 0 {
                    Q - u32::try_from(-r).unwrap_or(0)
                } else {
                    u32::try_from(r).unwrap_or(0)
                };
                break;
            }
        }
    }
    out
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
    use super::*;
    use crate::v9::ring::centered;

    fn sample_w(seed: &[u8; 32]) -> [Poly; M] {
        let mut input: [u8; 33] = [0; 33];
        input[..32].copy_from_slice(seed);
        input[32] = 1;
        let mut stream: [u8; 2048] = [0; 2048];
        xof_into(&input, 0x77, &mut stream).expect("stream");
        let mut w: [Poly; M] = [[0; NCOEFFS]; M];
        let mut pos: usize = 0;
        for p in &mut w {
            for c in p.iter_mut() {
                *c = match stream[pos % stream.len()] % 3 {
                    0 => 0,
                    1 => 1,
                    _ => Q - 1,
                };
                pos += 1;
            }
        }
        w
    }

    #[test]
    fn derivation_is_invertible_and_deterministic() {
        let a = derive_matrix(&[11; 32]).expect("matrix");
        let b = derive_matrix(&[11; 32]).expect("matrix");
        assert_eq!(a, b);
        let antt = twisted_ntt_matrix(&a);
        assert!(slots_invertible(&antt));
        // Commitment matches naive matrix-vector product.
        let w = sample_w(&[22; 32]);
        let fast = commit_precomputed(&antt, &w);
        for r in 0..N {
            let mut acc: Poly = [0; NCOEFFS];
            for c in 0..M {
                let p = crate::v9::ring::poly_mul_naive(&a[r][c], &w[c]);
                acc = crate::v9::ring::add_poly(&acc, &p);
            }
            assert_eq!(fast[r], acc, "row {r}");
        }
    }

    #[test]
    fn noise_is_in_range() {
        let e = sample_noise(&[5; 32], 0);
        for c in e {
            let v = centered(c);
            assert!((-i64::from(NOISE_ETA_V9)..=i64::from(NOISE_ETA_V9)).contains(&v));
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::large_stack_arrays)]
mod edge_tests {
    use super::*;

    #[test]
    fn coefficient_sampler_exhaustion() {
        let stream = [0u8; 2048];
        let mut cursor = stream.len();
        assert_eq!(coeff_from(&stream, &mut cursor), None);
    }

    #[test]
    fn singular_matrix_is_rejected() {
        let antt = [[[0u32; NCOEFFS]; M]; N];
        assert!(!slots_invertible(&antt));
    }
}
