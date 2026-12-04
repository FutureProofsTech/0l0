// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! Spending keys and LWE addresses.
//!
//! - [`SpendKey`]: 4 ternary ring elements (`‖sk‖∞ ≤ 1`).
//! - [`Address`]: `pk = A_p·sk`, 3 ring elements over the chain matrix
//!   `A_p` (3×4 submatrix of a NUMS-derived matrix — hiding is ternary
//!   secret recovery at gap `2^20.5`, see `commitments::chain_dims_note`).
//! - One key ⇒ one spend EVER (nullifier determinism): wallets MUST use a
//!   fresh key per received note ([`crate::v8_wallet`]).

use sq_pq::error::{Error, Result};
use sq_pq::hash::hash;
use sq_pq::ring::{Poly, NCOEFFS};

/// Spending-key width (ring elements, ternary).
pub const SK_POLYS: usize = 4;
/// Address width (ring elements): `N_ADDR × SK_POLYS` matrix.
pub const ADDR_POLYS: usize = 3;

/// Seed string for the address matrix (NUMS: anyone recomputes it).
pub const ADDR_MATRIX_SEED: &[u8] = b"0l0-chain/address/v0";

/// Spending key: ternary coefficients only.
///
/// `Debug`/`Clone`/`Copy` are retained deliberately (test assertions need
/// `Debug`, wallet moves need `Copy`): keys are NEVER logged anywhere
/// in-tree (grep `eprintln!`/`println!`/`format!` — no key material), so the
/// residual risk is a secret in a failing-test dump only (WS3.6 triage:
/// removal churn outweighs the gain; compile-fail checks unavailable
/// zero-dep).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpendKey(pub [Poly; SK_POLYS]);

/// Address: LWE sample `A_p·sk` (public, shareable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [Poly; ADDR_POLYS]);

/// Chain address matrix `A_p` (3×4): submatrix (rows 0–2, cols 0–3) of the
/// NUMS-derived 9×10 matrix (marginals of uniform stay uniform).
///
/// The full NUMS matrix is cached (public seed ⇒ pure function): the
/// per-call derivation measured 224 µs; copying the 3×4 submatrix is
/// negligible.
///
/// # Panics
/// Panics if XOF derivation fails (unreachable for the frozen sizes).
#[must_use]
pub fn addr_matrix() -> [[Poly; SK_POLYS]; ADDR_POLYS] {
    static FULL_CACHE: std::sync::OnceLock<sq_pq::commit::MatrixA> = std::sync::OnceLock::new();
    let full: &sq_pq::commit::MatrixA = FULL_CACHE.get_or_init(|| {
        sq_pq::commit::derive_matrix(&hash(ADDR_MATRIX_SEED)).expect("chain matrix derives")
    });
    let mut out: [[Poly; SK_POLYS]; ADDR_POLYS] = [[[0; NCOEFFS]; SK_POLYS]; ADDR_POLYS];
    for (r, row) in out.iter_mut().enumerate() {
        for (c, poly) in row.iter_mut().enumerate() {
            *poly = full[r][c];
        }
    }
    out
}

/// Matrix–vector product over `R_q` (negacyclic schoolbook; operands are
/// tiny — the audited NTT path offers nothing here).
#[must_use]
pub fn matvec(a: &[[Poly; SK_POLYS]; ADDR_POLYS], x: &[Poly; SK_POLYS]) -> [Poly; ADDR_POLYS] {
    let mut out: [Poly; ADDR_POLYS] = [[0; NCOEFFS]; ADDR_POLYS];
    for (r, row) in a.iter().enumerate() {
        let mut acc: Poly = [0; NCOEFFS];
        for (p, q) in row.iter().zip(x.iter()) {
            acc = sq_pq::ring::poly_add(&acc, &sq_pq::ring::poly_mul_naive(p, q));
        }
        out[r] = acc;
    }
    out
}

/// Derive the address for `sk`.
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `sk` is not ternary (fail closed —
///   an address is only defined for valid keys).
pub fn address_of(sk: &SpendKey) -> Result<Address> {
    if !is_ternary(&sk.0) {
        return Err(Error::UnsatisfiedRelation);
    }
    Ok(Address(matvec(&addr_matrix(), &sk.0)))
}

/// Generate a key from 32 seed bytes (caller OS randomness in production;
/// fixed seeds in tests). Coefficients from `XOF(seed) mod 3`.
///
/// # Panics
/// Panics if XOF squeezing fails (unreachable: fixed 512 B stream).
#[must_use]
pub fn generate_key(seed: &[u8; 32]) -> SpendKey {
    let mut stream: [u8; 512] = [0; 512];
    sq_pq::hash::xof_into(seed, 0x6B, &mut stream).expect("fixed stream");
    let mut sk: [Poly; SK_POLYS] = [[0; NCOEFFS]; SK_POLYS];
    let mut pos: usize = 0;
    for poly in &mut sk {
        for c in poly.iter_mut() {
            let q: u32 = sq_pq::params::Q;
            *c = match stream[pos % stream.len()] % 3 {
                0 => 0,
                1 => 1,
                _ => q - 1,
            };
            pos += 1;
        }
    }
    SpendKey(sk)
}

/// Ternary check over centered representatives.
#[must_use]
pub fn is_ternary(w: &[Poly]) -> bool {
    for poly in w {
        for c in poly {
            let v: i64 = sq_pq::prover::centered(*c);
            if !(-1..=1).contains(&v) {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::{addr_matrix, address_of, generate_key, is_ternary, matvec};

    #[test]
    fn generated_keys_are_ternary_and_address_deterministic() {
        let sk = generate_key(&[7; 32]);
        assert!(is_ternary(&sk.0));
        let a1 = address_of(&sk).expect("valid key");
        let a2 = address_of(&generate_key(&[7; 32])).expect("replay");
        assert_eq!(a1, a2);
        assert_ne!(a1, address_of(&generate_key(&[8; 32])).expect("other"));
    }

    #[test]
    fn non_ternary_key_refused() {
        let mut sk = generate_key(&[7; 32]);
        sk.0[0][0] = 2;
        assert!(!is_ternary(&sk.0));
        assert!(address_of(&sk).is_err());
    }

    #[test]
    #[allow(clippy::many_single_char_names)]
    fn address_matvec_linear() {
        // Linearity over Z_q pins the schoolbook products (audited NTT
        // path is not reused here — this test guards the local loops).
        let m = addr_matrix();
        let a = generate_key(&[1; 32]).0;
        let b = generate_key(&[2; 32]).0;
        let mut s = a;
        let q = sq_pq::params::Q;
        for (sp, (ap, bp)) in s.iter_mut().zip(a.iter().zip(b.iter())) {
            for (dst, (x, y)) in sp.iter_mut().zip(ap.iter().zip(bp.iter())) {
                *dst = (*x + *y) % q;
            }
        }
        let (ma, mb, ms) = (matvec(&m, &a), matvec(&m, &b), matvec(&m, &s));
        for r in 0..super::ADDR_POLYS {
            for k in 0..sq_pq::ring::NCOEFFS {
                assert_eq!((ma[r][k] + mb[r][k]) % q, ms[r][k]);
            }
        }
    }
}
