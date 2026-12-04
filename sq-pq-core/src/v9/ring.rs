// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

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
#[must_use]
#[inline]
pub const fn add_mod(a: u32, b: u32) -> u32 {
    let s: u32 = a + b;
    if s >= Q {
        s - Q
    } else {
        s
    }
}

/// Modular subtraction.
#[must_use]
#[inline]
pub const fn sub_mod(a: u32, b: u32) -> u32 {
    if a >= b {
        a - b
    } else {
        a + Q - b
    }
}

/// Modular multiplication (`u64` intermediate).
#[must_use]
#[inline]
pub fn mul_mod(a: u32, b: u32) -> u32 {
    u32::try_from((u64::from(a) * u64::from(b)) % u64::from(Q)).unwrap_or(0)
}

/// Coefficient-wise addition.
#[must_use]
#[inline]
pub fn add_poly(a: &Poly, b: &Poly) -> Poly {
    let mut out: Poly = [0; NCOEFFS];
    for (dst, (x, y)) in out.iter_mut().zip(a.iter().zip(b.iter())) {
        *dst = add_mod(*x, *y);
    }
    out
}

/// Centered representative in `[-(Q-1)/2, (Q-1)/2]`.
#[must_use]
#[inline]
pub fn centered(c: u32) -> i64 {
    if c <= Q / 2 {
        i64::from(c)
    } else {
        i64::from(c) - i64::from(Q)
    }
}

/// Powers `PSI_POW` (precomputed const table).
pub const PSI_POW: [u32; NCOEFFS] = [
    1, 11_087_927, 19_484_183, 19_735_424, 12_746_943, 12_194_505, 19_479_051, 23_292_812,
    9_460_047, 28_126_740, 31_564_725, 18_439_657, 32_510_575, 7_114_350, 1_018_023, 19_326_151,
    5_264_974, 29_322_503, 18_486_624, 14_730_207, 15_122_710, 31_770_943, 9_237_341, 19_258_256,
    31_170_978, 32_467_480, 8_820_702, 7_415_063, 2_731_210, 14_264_153, 22_626_022, 11_172_445,
    32_163_496, 9_871_795, 31_434_768, 21_356_983, 10_656_612, 15_878_788, 18_221_799, 25_145_913,
    12_833_132, 31_247_411, 20_754_325, 3_193_733, 12_268_283, 29_325_197, 26_714_032, 27_387_341,
    33_552_358, 13_213_497, 12_321_088, 18_089_782, 3_338_779, 17_145_978, 18_371_716, 18_121_455,
    19_932_408, 23_021_633, 29_615_295, 2_336_373, 21_724_866, 565_600, 7_678_215, 30_873_131,
];

/// Powers `PSI_INV_POW` (precomputed const table).
pub const PSI_INV_POW: [u32; NCOEFFS] = [
    1, 2_680_406, 25_875_322, 32_987_937, 11_828_671, 31_217_164, 3_938_242, 10_531_904,
    13_621_129, 15_432_082, 15_181_821, 16_407_559, 30_214_758, 15_463_755, 21_232_449, 20_340_040,
    1_179, 6_166_196, 6_839_505, 4_228_340, 21_285_254, 30_359_804, 12_799_212, 2_306_126,
    20_720_405, 8_407_624, 15_331_738, 17_674_749, 22_896_925, 12_196_554, 2_118_769, 23_681_742,
    1_390_041, 22_381_092, 10_927_515, 19_289_384, 30_822_327, 26_138_474, 24_732_835, 1_086_057,
    2_382_559, 14_295_281, 24_316_196, 1_782_594, 18_430_827, 18_823_330, 15_066_913, 4_231_034,
    28_288_563, 14_227_386, 32_535_514, 26_439_187, 1_042_962, 15_113_880, 1_988_812, 5_426_797,
    24_093_490, 10_260_725, 14_074_486, 21_359_032, 20_806_594, 13_818_113, 14_069_354, 22_465_610,
];

/// 6-bit reversal.
#[must_use]
#[inline]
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

#[inline]
fn pget(p: &Poly, i: usize) -> u32 {
    p.get(i).copied().unwrap_or(0)
}

#[inline]
fn pset(p: &mut Poly, i: usize, v: u32) {
    if let Some(slot) = p.get_mut(i) {
        *slot = v;
    }
}

/// Iterative radix-2 cyclic NTT core (size 64).
#[must_use]
#[inline]
#[allow(clippy::many_single_char_names)]
pub fn ntt_core(a: &Poly, root: u32) -> Poly {
    let mut t: Poly = [0; NCOEFFS];
    for (i, slot) in t.iter_mut().enumerate() {
        *slot = pget(a, bitrev6(i));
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
                let idx: usize = i + j;
                let u: u32 = pget(&t, idx);
                let v: u32 = mul_mod(pget(&t, idx + len), w);
                pset(&mut t, idx, add_mod(u, v));
                pset(&mut t, idx + len, sub_mod(u, v));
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
#[inline]
pub fn ntt_forward(a: &Poly) -> Poly {
    ntt_core(a, W64)
}

/// Inverse NTT (scaled by `64^{-1}`).
#[must_use]
#[inline]
pub fn ntt_inverse(a: &Poly) -> Poly {
    let mut t: Poly = ntt_core(a, W64_INV);
    for c in &mut t {
        *c = mul_mod(*c, N_INV64);
    }
    t
}

/// Twist + NTT (negacyclic transform).
#[must_use]
#[inline]
pub fn twist_ntt(p: &Poly) -> Poly {
    let mut tw: Poly = [0; NCOEFFS];
    for (j, (dst, v)) in tw.iter_mut().zip(p.iter()).enumerate() {
        *dst = mul_mod(*v, PSI_POW.get(j).copied().unwrap_or(0));
    }
    ntt_forward(&tw)
}

/// Schoolbook negacyclic product (ground truth).
#[must_use]
#[inline]
pub fn poly_mul_naive(a: &Poly, b: &Poly) -> Poly {
    let mut acc: [i128; NCOEFFS] = [0; NCOEFFS];
    for (i, ai) in a.iter().enumerate() {
        for (j, bj) in b.iter().enumerate() {
            let p: i128 = i128::from(*ai) * i128::from(*bj);
            let k: usize = i + j;
            let idx: usize = if k < NCOEFFS { k } else { k - NCOEFFS };
            if let Some(slot) = acc.get_mut(idx) {
                if k < NCOEFFS {
                    *slot += p;
                } else {
                    *slot -= p;
                }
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
        *o = u32::try_from(r).unwrap_or(0);
    }
    out
}

/// Negacyclic product via NTT.
#[must_use]
#[inline]
pub fn poly_mul_nwc(a: &Poly, b: &Poly) -> Poly {
    let at: Poly = twist_ntt(a);
    let bt: Poly = twist_ntt(b);
    let mut cp: Poly = [0; NCOEFFS];
    for (dst, (x, y)) in cp.iter_mut().zip(at.iter().zip(bt.iter())) {
        *dst = mul_mod(*x, *y);
    }
    let inv: Poly = ntt_inverse(&cp);
    let mut out: Poly = [0; NCOEFFS];
    for (j, (dst, v)) in out.iter_mut().zip(inv.iter()).enumerate() {
        *dst = mul_mod(*v, PSI_INV_POW.get(j).copied().unwrap_or(0));
    }
    out
}

/// Product with a precomputed twisted NTT of `c` (sparse challenges:
/// signed rotation sums; falls back to NTT for non-sparse inputs).
#[must_use]
#[inline]
pub fn poly_mul_pre(c_ntt: &Poly, b: &Poly) -> Poly {
    let bt: Poly = twist_ntt(b);
    let mut cp: Poly = [0; NCOEFFS];
    for (dst, (x, y)) in cp.iter_mut().zip(c_ntt.iter().zip(bt.iter())) {
        *dst = mul_mod(*x, *y);
    }
    let inv: Poly = ntt_inverse(&cp);
    let mut out: Poly = [0; NCOEFFS];
    for (j, (dst, v)) in out.iter_mut().zip(inv.iter()).enumerate() {
        *dst = mul_mod(*v, PSI_INV_POW.get(j).copied().unwrap_or(0));
    }
    out
}

/// Expand a sparse ternary challenge (weight 26) with v9's `-1 = q−1`.
///
/// Must NOT reuse v8's expansion: its `-1` is `v8_q−1`, which is not
/// `−1 mod v9_q`.
#[must_use]
#[inline]
pub fn expand_challenge(seed: &[u8; 32]) -> Poly {
    let mut stream: [u8; 128] = [0; 128];
    if crate::hash::xof_into(seed, 0x50, &mut stream).is_err() {
        return [0; NCOEFFS];
    }
    let weight: usize = crate::params_v9::CHAL_WEIGHT_V9;
    let mut used: [bool; NCOEFFS] = [false; NCOEFFS];
    let mut out: Poly = [0; NCOEFFS];
    let mut placed: usize = 0;
    for b in stream.get(..96).unwrap_or(&[]) {
        if placed >= weight {
            break;
        }
        let pos: usize = usize::from(*b) % NCOEFFS;
        if let Some(u) = used.get_mut(pos) {
            if !*u {
                *u = true;
                let sign: u32 = if (stream.get(96 + placed).copied().unwrap_or(0) & 1) == 0 {
                    1
                } else {
                    Q - 1
                };
                pset(&mut out, pos, sign);
                placed += 1;
            }
        }
    }
    let mut pos: usize = 0;
    while placed < weight && pos < NCOEFFS {
        if let Some(u) = used.get_mut(pos) {
            if !*u {
                *u = true;
                pset(&mut out, pos, 1);
                placed += 1;
            }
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
#[inline]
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
            let word: [u8; 4] = stream
                .get(cursor..cursor + 4)
                .and_then(|s| s.try_into().ok())
                .unwrap_or([0; 4]);
            cursor += 4;
            let v: u32 = u32::from_le_bytes(word);
            if u64::from(v) < rej {
                *c = v % Q;
                break;
            }
            if cursor >= stream.len() {
                return [0; NCOEFFS];
            }
        }
    }
    out
}

/// True iff `c` is invertible in `R_q` (all NTT slots nonzero).
#[must_use]
#[inline]
pub fn challenge_invertible(c: &Poly) -> bool {
    ntt_forward(c).iter().all(|slot| *slot != 0)
}

/// Sparse ternary product (`c` weight 26): signed rotation sum.
#[must_use]
#[inline]
pub fn poly_mul_sparse(c: &Poly, b: &Poly) -> Poly {
    let mut acc: [i64; NCOEFFS] = [0; NCOEFFS];
    for (k, ck) in c.iter().enumerate() {
        let sign: i64 = if *ck == 0 {
            continue;
        } else if *ck == 1 {
            1
        } else if *ck == Q - 1 {
            -1
        } else {
            return poly_mul_nwc(c, b);
        };
        for (i, bi) in b.iter().enumerate() {
            let j: usize = i + k;
            let idx: usize = if j < NCOEFFS { j } else { j - NCOEFFS };
            if let Some(slot) = acc.get_mut(idx) {
                if j < NCOEFFS {
                    *slot += sign * i64::from(*bi);
                } else {
                    *slot -= sign * i64::from(*bi);
                }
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
        *o = u32::try_from(r).unwrap_or(0);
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

    /// Centered representative is bounded and congruent on canonical input.
    #[kani::proof]
    fn h_v9_centered_range() {
        let c: u32 = kani::any();
        kani::assume(c < Q);
        let v = super::centered(c);
        assert!(v >= -i64::from(Q / 2));
        assert!(v <= i64::from(Q / 2));
        let reduced = ((v % i64::from(Q)) + i64::from(Q)) % i64::from(Q);
        assert_eq!(reduced, i64::from(c));
    }

    /// 6-bit reversal is a permutation/involution on the 64 slots.
    #[kani::proof]
    fn h_v9_bitrev6_involution() {
        let x: usize = kani::any();
        kani::assume(x < 64);
        let r = super::bitrev6(x);
        assert!(r < 64);
        assert_eq!(super::bitrev6(r), x);
    }

    /// Coefficient-wise addition is exact and stays canonical.
    #[kani::proof]
    fn h_v9_add_poly_exact() {
        let a: super::Poly = kani::any();
        let b: super::Poly = kani::any();
        for i in 0..super::NCOEFFS {
            kani::assume(a[i] < Q && b[i] < Q);
        }
        let out = super::add_poly(&a, &b);
        for i in 0..super::NCOEFFS {
            assert!(out[i] < Q);
            assert_eq!(
                u64::from(out[i]),
                (u64::from(a[i]) + u64::from(b[i])) % u64::from(Q)
            );
        }
    }

    /// One-polynomial response pack/unpack is an exact roundtrip.
    #[kani::proof]
    fn h_v9_pack_roundtrip_one() {
        let mut z: super::Poly = [0; super::NCOEFFS];
        for c in &mut z {
            *c = kani::any();
            kani::assume(*c < Q);
            kani::assume(super::centered(*c).abs() <= i64::from(crate::params_v9::RESP_BOUND_V9));
        }
        let mut buf = [0u8; crate::v9::proof::Z_POLY_BYTES];
        let packed = crate::v9::proof::pack_slice(core::slice::from_ref(&z), &mut buf);
        assert!(packed.is_ok());
        let mut out: super::Poly = [0; super::NCOEFFS];
        let unpacked = crate::v9::proof::unpack_slice(&buf, core::slice::from_mut(&mut out));
        assert!(unpacked.is_ok());
        assert_eq!(out, z);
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

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod edge_tests {
    use super::*;

    #[test]
    fn dense_fallback_matches_naive() {
        let mut c: Poly = [0; NCOEFFS];
        c[0] = 2;
        let mut b: Poly = [0; NCOEFFS];
        for (i, v) in b.iter_mut().enumerate() {
            *v = u32::try_from(i * 17 + 3).expect("bounded") % Q;
        }
        assert_eq!(poly_mul_sparse(&c, &b), poly_mul_nwc(&c, &b));
    }

    #[test]
    fn zero_challenge_is_not_invertible() {
        assert!(!challenge_invertible(&[0; NCOEFFS]));
        let mut c: Poly = [0; NCOEFFS];
        c[0] = 1;
        assert!(challenge_invertible(&c));
    }

    #[test]
    fn full_challenge_is_canonical() {
        for i in 0..32u32 {
            let mut seed: [u8; 32] = [0x5A; 32];
            seed[..4].copy_from_slice(&i.to_le_bytes());
            let c = expand_challenge_full(&seed);
            assert!(c.iter().all(|v| *v < Q));
        }
    }
}
