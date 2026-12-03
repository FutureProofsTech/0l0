// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE.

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
        let b: [u8; 4] = [
            stream[*cursor],
            stream[*cursor + 1],
            stream[*cursor + 2],
            stream[*cursor + 3],
        ];
        *cursor += 4;
        let v: u32 = u32::from_le_bytes(b);
        if u64::from(v) < rej {
            return Some(v % Q_V9);
        }
    }
}

/// True iff every NTT slot of the square matrix is invertible mod `q`.
///
/// Over `R_q = Z_q[X]/(X^64+1)`, `A` is invertible iff its image is
/// invertible at all 64 twisted slots (CRT).
#[allow(clippy::large_stack_arrays)]
fn slots_invertible(antt: &[[[u32; NCOEFFS]; M]; N]) -> bool {
    for slot in 0..NCOEFFS {
        // 20×20 over F_q, augmented implicitly for elimination.
        let mut m: [[u64; 21]; 20] = [[0; 21]; 20];
        for r in 0..N {
            for c in 0..N {
                m[r][c] = u64::from(antt[r][c][slot]);
            }
        }
        let q: u64 = u64::from(Q);
        for col in 0..N {
            let mut piv: usize = col;
            while piv < N && m[piv][col] == 0 {
                piv += 1;
            }
            if piv == N {
                return false;
            }
            m.swap(col, piv);
            // Fermat inverse (q prime, fixed 32-step pow).
            let mut inv: u64 = 1;
            let mut base: u64 = m[col][col];
            let mut exp: u32 = Q - 2;
            while exp > 0 {
                if exp & 1 == 1 {
                    inv = inv * base % q;
                }
                base = base * base % q;
                exp >>= 1;
            }
            for j in col..N {
                m[col][j] = m[col][j] * inv % q;
            }
            for r in 0..N {
                if r != col && m[r][col] != 0 {
                    let f: u64 = m[r][col];
                    for j in col..N {
                        m[r][j] = (m[r][j] + q - f * m[col][j] % q) % q;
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
            for (j, v) in poly.iter().enumerate() {
                tw[j] = mul_mod(*v, PSI_POW[j]);
            }
            antt[r][c] = ntt_forward(&tw);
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
        pre[..32].copy_from_slice(seed);
        pre[32] = attempt;
        let root: [u8; 32] = hash(&pre);
        let mut a: MatrixA = [[[0; NCOEFFS]; M]; N];
        let mut ok: bool = true;
        for r in 0..N {
            for c in 0..M {
                let mut input: [u8; 35] = [0; 35];
                input[..32].copy_from_slice(&root);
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
                        a[r][c][k] = v;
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
        for (j, v) in poly.iter().enumerate() {
            tw[j] = mul_mod(*v, PSI_POW[j]);
        }
        wntt[c] = ntt_forward(&tw);
    }
    let mut out: Commitment = [[0; NCOEFFS]; N];
    for r in 0..N {
        let mut acc: [u64; NCOEFFS] = [0; NCOEFFS];
        for c in 0..M {
            for j in 0..NCOEFFS {
                acc[j] += u64::from(antt[r][c][j]) * u64::from(wntt[c][j]);
            }
        }
        let mut cw: Poly = [0; NCOEFFS];
        for (j, v) in acc.iter().enumerate() {
            cw[j] = u32::try_from(*v % u64::from(Q)).unwrap_or(0);
        }
        let mut row: Poly = ntt_inverse(&cw);
        for (j, v) in row.iter_mut().enumerate() {
            *v = mul_mod(*v, PSI_INV_POW[j]);
        }
        out[r] = row;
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
            let b: [u8; 4] = [
                stream[cursor],
                stream[cursor + 1],
                stream[cursor + 2],
                stream[cursor + 3],
            ];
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
