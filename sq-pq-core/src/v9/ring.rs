// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE.

//! Ring arithmetic for v9: `R_q = Z_q[X]/(X^64+1)`, `q = 33,553,537`.
//!
//! Independent of v8's ring (different modulus/roots); NTT size 64,
//! primitive 128th root `PSI` with `PSI^2 = W64`.

use crate::params_v9::{D_V9, Q_V9};

/// Number of coefficients per polynomial.
pub const NCOEFFS: usize = D_V9;
/// Modulus alias.
pub const Q: u32 = Q_V9;

/// Primitive 64th root: `7^((q-1)/64)` (verified order 64).
pub const W64: u32 = 19_484_183;
/// `W64^{-1}`.
pub const W64_INV: u32 = 25_875_322;
/// Primitive 128th root with `PSI^2 = W64`.
pub const PSI128: u32 = 11_087_927;
/// `PSI128^{-1}`.
pub const PSI_INV: u32 = 2_680_406;
/// `64^{-1} mod q`.
pub const N_INV64: u32 = 33_029_263;

/// Polynomial in coefficient form (all values `< Q`).
pub type Poly = [u32; NCOEFFS];

/// Modular addition.
#[inline]
#[must_use]
pub const fn add_mod(a: u32, b: u32) -> u32 {
    let s: u32 = a + b;
    if s >= Q {
        s - Q
    } else {
        s
    }
}

/// Modular subtraction.
#[inline]
#[must_use]
pub const fn sub_mod(a: u32, b: u32) -> u32 {
    if a >= b {
        a - b
    } else {
        a + Q - b
    }
}

/// Modular multiplication (`u64` intermediate).
#[inline]
#[must_use]
pub const fn mul_mod(a: u32, b: u32) -> u32 {
    (((a as u64) * (b as u64)) % (Q as u64)) as u32
}

/// Coefficient-wise addition.
#[must_use]
pub fn add_poly(a: &Poly, b: &Poly) -> Poly {
    let mut out: Poly = [0; NCOEFFS];
    for i in 0..NCOEFFS {
        out[i] = add_mod(a[i], b[i]);
    }
    out
}

/// Centered representative in `[-(Q-1)/2, (Q-1)/2]`.
#[inline]
#[must_use]
pub const fn centered(c: u32) -> i64 {
    if c <= Q / 2 {
        c as i64
    } else {
        c as i64 - Q as i64
    }
}

/// Powers `PSI^j` at compile time.
pub const PSI_POW: [u32; NCOEFFS] = {
    let mut t: [u32; NCOEFFS] = [0; NCOEFFS];
    let mut p: u32 = 1;
    let mut i: usize = 0;
    while i < NCOEFFS {
        t[i] = p;
        p = mul_mod(p, PSI128);
        i += 1;
    }
    t
};

/// Powers `PSI^{-j}` at compile time.
pub const PSI_INV_POW: [u32; NCOEFFS] = {
    let mut t: [u32; NCOEFFS] = [0; NCOEFFS];
    let mut p: u32 = 1;
    let mut i: usize = 0;
    while i < NCOEFFS {
        t[i] = p;
        p = mul_mod(p, PSI_INV);
        i += 1;
    }
    t
};

/// 6-bit reversal.
#[must_use]
pub const fn bitrev6(x: usize) -> usize {
    let mut r: usize = 0;
    let mut b: usize = x & 63;
    let mut i: usize = 0;
    while i < 6 {
        r = (r << 1) | (b & 1);
        b >>= 1;
        i += 1;
    }
    r
}

/// Iterative radix-2 cyclic NTT core (size 64).
#[must_use]
pub fn ntt_core(a: &Poly, root: u32) -> Poly {
    let mut t: Poly = [0; NCOEFFS];
    for i in 0..NCOEFFS {
        t[i] = a[bitrev6(i)];
    }
    let mut len: usize = 1;
    while len < NCOEFFS {
        let e: usize = NCOEFFS / (2 * len);
        let mut wlen: u32 = 1;
        for _ in 0..e {
            wlen = mul_mod(wlen, root);
        }
        let mut i: usize = 0;
        while i < NCOEFFS {
            let mut w: u32 = 1;
            for j in 0..len {
                let u: u32 = t[i + j];
                let v: u32 = mul_mod(t[i + j + len], w);
                t[i + j] = add_mod(u, v);
                t[i + j + len] = sub_mod(u, v);
                w = mul_mod(w, wlen);
            }
            i += 2 * len;
        }
        len *= 2;
    }
    t
}

/// Forward NTT (cyclic).
#[must_use]
pub fn ntt_forward(a: &Poly) -> Poly {
    ntt_core(a, W64)
}

/// Inverse NTT (scaled by `64^{-1}`).
#[must_use]
pub fn ntt_inverse(a: &Poly) -> Poly {
    let mut t: Poly = ntt_core(a, W64_INV);
    for c in &mut t {
        *c = mul_mod(*c, N_INV64);
    }
    t
}

/// Twist + NTT (negacyclic transform).
#[must_use]
pub fn twist_ntt(p: &Poly) -> Poly {
    let mut tw: Poly = [0; NCOEFFS];
    for (j, v) in p.iter().enumerate() {
        tw[j] = mul_mod(*v, PSI_POW[j]);
    }
    ntt_forward(&tw)
}

/// Schoolbook negacyclic product (ground truth).
#[must_use]
pub fn poly_mul_naive(a: &Poly, b: &Poly) -> Poly {
    let mut acc: [i128; NCOEFFS] = [0; NCOEFFS];
    for i in 0..NCOEFFS {
        for j in 0..NCOEFFS {
            let p: i128 = i128::from(a[i]) * i128::from(b[j]);
            let k: usize = i + j;
            if k < NCOEFFS {
                acc[k] += p;
            } else {
                acc[k - NCOEFFS] -= p;
            }
        }
    }
    let mut out: Poly = [0; NCOEFFS];
    let q: i128 = i128::from(Q);
    for (o, v) in out.iter_mut().zip(acc.iter()) {
        let mut r: i128 = *v % q;
        if r < 0 {
            r += q;
        }
        *o = r as u32;
    }
    out
}

/// Negacyclic product via NTT.
#[must_use]
pub fn poly_mul_nwc(a: &Poly, b: &Poly) -> Poly {
    let at: Poly = twist_ntt(a);
    let bt: Poly = twist_ntt(b);
    let mut cp: Poly = [0; NCOEFFS];
    for j in 0..NCOEFFS {
        cp[j] = mul_mod(at[j], bt[j]);
    }
    let inv: Poly = ntt_inverse(&cp);
    let mut out: Poly = [0; NCOEFFS];
    for j in 0..NCOEFFS {
        out[j] = mul_mod(inv[j], PSI_INV_POW[j]);
    }
    out
}

/// Product with a precomputed twisted NTT of `c` (sparse challenges:
/// signed rotation sums; falls back to NTT for non-sparse inputs).
#[must_use]
pub fn poly_mul_pre(c_ntt: &Poly, b: &Poly) -> Poly {
    let bt: Poly = twist_ntt(b);
    let mut cp: Poly = [0; NCOEFFS];
    for j in 0..NCOEFFS {
        cp[j] = mul_mod(c_ntt[j], bt[j]);
    }
    let inv: Poly = ntt_inverse(&cp);
    let mut out: Poly = [0; NCOEFFS];
    for j in 0..NCOEFFS {
        out[j] = mul_mod(inv[j], PSI_INV_POW[j]);
    }
    out
}

/// Expand a sparse ternary challenge (weight 26) with v9's `-1 = q−1`.
///
/// Must NOT reuse v8's expansion: its `-1` is `v8_q−1`, which is not
/// `−1 mod v9_q`.
#[must_use]
pub fn expand_challenge(seed: &[u8; 32]) -> Poly {
    let mut stream: [u8; 128] = [0; 128];
    if crate::hash::xof_into(seed, 0x50, &mut stream).is_err() {
        return [0; NCOEFFS];
    }
    let weight: usize = crate::params_v9::CHAL_WEIGHT_V9;
    let mut used: [bool; NCOEFFS] = [false; NCOEFFS];
    let mut out: Poly = [0; NCOEFFS];
    let mut placed: usize = 0;
    for b in &stream[..96] {
        if placed >= weight {
            break;
        }
        let pos: usize = (*b as usize) % NCOEFFS;
        if !used[pos] {
            used[pos] = true;
            let sign: u32 = if (stream[96 + placed] & 1) == 0 {
                1
            } else {
                Q - 1
            };
            out[pos] = sign;
            placed += 1;
        }
    }
    let mut pos: usize = 0;
    while placed < weight && pos < NCOEFFS {
        if !used[pos] {
            used[pos] = true;
            out[pos] = 1;
            placed += 1;
        }
        pos += 1;
    }
    out
}

/// Full-field ring challenge (`64` uniform coefficients `< q`).
///
/// Used by the range-enabled transfer proof: every coefficient is an
/// independent field challenge, so coefficient-wise quadratic checks get
/// the full `64 × log2(q)` challenge entropy instead of the sparse
/// `weight-26` challenge. Callers MUST check [`challenge_invertible`].
#[must_use]
pub fn expand_challenge_full(seed: &[u8; 32]) -> Poly {
    let mut stream: [u8; 512] = [0; 512];
    if crate::hash::xof_into(seed, 0x51, &mut stream).is_err() {
        return [0; NCOEFFS];
    }
    let rej: u64 = (u64::from(u32::MAX) / u64::from(Q)) * u64::from(Q);
    let mut out: Poly = [0; NCOEFFS];
    let mut cursor: usize = 0;
    for c in &mut out {
        loop {
            if cursor + 4 > stream.len() {
                return [0; NCOEFFS];
            }
            let v: u32 = u32::from_le_bytes([
                stream[cursor],
                stream[cursor + 1],
                stream[cursor + 2],
                stream[cursor + 3],
            ]);
            cursor += 4;
            if u64::from(v) < rej {
                *c = v % Q;
                break;
            }
        }
    }
    out
}

/// True iff `c` is invertible in `R_q` (all NTT slots nonzero).
#[must_use]
pub fn challenge_invertible(c: &Poly) -> bool {
    ntt_forward(c).iter().all(|slot| *slot != 0)
}

/// Sparse ternary product (`c` weight 26): signed rotation sum.
#[must_use]
pub fn poly_mul_sparse(c: &Poly, b: &Poly) -> Poly {
    let mut acc: [i64; NCOEFFS] = [0; NCOEFFS];
    for k in 0..NCOEFFS {
        let ck: u32 = c[k];
        let sign: i64 = if ck == 0 {
            continue;
        } else if ck == 1 {
            1
        } else if ck == Q - 1 {
            -1
        } else {
            return poly_mul_nwc(c, b);
        };
        for i in 0..NCOEFFS {
            let j: usize = i + k;
            if j < NCOEFFS {
                acc[j] += sign * i64::from(b[i]);
            } else {
                acc[j - NCOEFFS] -= sign * i64::from(b[i]);
            }
        }
    }
    let q: i64 = i64::from(Q);
    let mut out: Poly = [0; NCOEFFS];
    for (o, a) in out.iter_mut().zip(acc.iter()) {
        let mut r: i64 = *a % q;
        if r < 0 {
            r += q;
        }
        *o = r as u32;
    }
    out
}

#[cfg(test)]
#[allow(clippy::missing_panics_doc)]
mod tests {
    use super::*;

    #[test]
    fn roots_exact_order() {
        let mut p: u32 = 1;
        for _ in 0..64 {
            p = mul_mod(p, W64);
        }
        assert_eq!(p, 1);
        assert_eq!(mul_mod(W64, W64_INV), 1);
        assert_eq!(mul_mod(PSI128, PSI_INV), 1);
        assert_eq!(mul_mod(PSI128, PSI128), W64);
        assert_eq!(PSI_POW[1], PSI128);
        assert_eq!(mul_mod(N_INV64, 64), 1);
    }

    fn lcg(s: &mut u64) -> u32 {
        *s = s
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        u32::try_from((*s >> 33) % u64::from(Q)).expect("mod q")
    }

    #[test]
    fn ntt_roundtrip_and_products() {
        let mut s: u64 = 7;
        let mut a: Poly = [0; NCOEFFS];
        let mut b: Poly = [0; NCOEFFS];
        for i in 0..NCOEFFS {
            a[i] = lcg(&mut s);
            b[i] = lcg(&mut s);
        }
        assert_eq!(ntt_inverse(&ntt_forward(&a)), a);
        assert_eq!(poly_mul_nwc(&a, &b), poly_mul_naive(&a, &b));
        let ct: Poly = twist_ntt(&a);
        assert_eq!(poly_mul_pre(&ct, &b), poly_mul_naive(&a, &b));
        // Sparse path equals NTT on a weight-26 ternary multiplier.
        let mut c: Poly = [0; NCOEFFS];
        for i in 0..26 {
            c[(i * 7 + 3) % NCOEFFS] = if i % 2 == 0 { 1 } else { Q - 1 };
        }
        assert_eq!(poly_mul_sparse(&c, &b), poly_mul_naive(&c, &b));
    }

    #[test]
    fn challenge_is_ternary_in_v9_ring() {
        for i in 0..200u32 {
            let mut seed: [u8; 32] = [0xC4; 32];
            seed[..4].copy_from_slice(&i.to_le_bytes());
            let c = expand_challenge(&seed);
            let mut nz: u32 = 0;
            for v in c {
                assert!(v == 0 || v == 1 || v == Q - 1, "non-ternary {v}");
                if v != 0 {
                    nz += 1;
                }
            }
            assert_eq!(nz as usize, crate::params_v9::CHAL_WEIGHT_V9);
        }
    }
}

#[cfg(kani)]
mod kani_v9 {
    use super::{add_mod, mul_mod, sub_mod, Q};

    /// `add_mod` is exact on reduced inputs (`2·(Q−1) < 2^32`).
    #[kani::proof]
    fn h_v9_add_mod_bounded() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();
        kani::assume(a < Q && b < Q);
        let s: u32 = add_mod(a, b);
        assert!(s < Q);
        assert_eq!(s, (a + b) % Q);
    }

    /// `sub_mod` is exact on reduced inputs.
    #[kani::proof]
    fn h_v9_sub_mod_bounded() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();
        kani::assume(a < Q && b < Q);
        let s: u32 = sub_mod(a, b);
        assert!(s < Q);
        assert_eq!(s, (a + Q - b) % Q);
    }

    /// `mul_mod` is exact on reduced inputs (`(Q−1)² < 2^60`).
    #[kani::proof]
    fn h_v9_mul_mod_bounded() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();
        kani::assume(a < Q && b < Q);
        let s: u32 = mul_mod(a, b);
        assert!(s < Q);
        assert_eq!(u64::from(s), (u64::from(a) * u64::from(b)) % u64::from(Q));
    }
}

#[cfg(test)]
mod proptests {
    use super::{add_mod, mul_mod, sub_mod, Q};
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn prop_add_mod(a in 0u32..Q, b in 0u32..Q) {
            let s = add_mod(a, b);
            prop_assert!(s < Q);
            prop_assert_eq!(u64::from(s), (u64::from(a) + u64::from(b)) % u64::from(Q));
        }

        #[test]
        fn prop_sub_mod(a in 0u32..Q, b in 0u32..Q) {
            let s = sub_mod(a, b);
            prop_assert!(s < Q);
            prop_assert_eq!(
                u64::from(s),
                (u64::from(a) + u64::from(Q) - u64::from(b)) % u64::from(Q)
            );
        }

        #[test]
        fn prop_mul_mod(a in 0u32..Q, b in 0u32..Q) {
            let s = mul_mod(a, b);
            prop_assert!(s < Q);
            prop_assert_eq!(u64::from(s), (u64::from(a) * u64::from(b)) % u64::from(Q));
        }
    }
}
