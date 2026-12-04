// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! Value + note commitments and the balance check.
//!
//! - Value commitment: `cv = A_v·rcv + a·1` (KEY-FREE — balance works).
//! - Note commitment: `cm = A_m·ρm + a·1 + A_pk·(pk‖0…)` (binds amount to
//!   recipient; `pk` is public input, zero-padded to 10 elements).
//! - `A_v`, `A_m`, `A_pk` are full 9×10 NUMS matrices (engine shape — the
//!   unique-SVP analysis transfers directly, no new estimator needed).
//! - Amounts `< MAX_AMOUNT` (consensus; overflow safety needs
//!   `(nin+nout)·MAX_AMOUNT < q`).
//!
//! # Chain-dimension note (estimator, `param_search.legs` equivalent)
//! - `A_v`/`A_m` (9×10, `S = 13000`): bind gap `2^10.3`, hide gap `2^11.3`.
//! - `A_p`/`A_n` (3×4, ternary secrets): gap `2^20.5` (deep unique).
//! - `A_pk` (9×10 over PUBLIC `pk`): no secret — binding structure only.

use sq_pq::commit::{commit, Commitment, MatrixA};
use sq_pq::error::{Error, Result};
use sq_pq::hash::hash;
use sq_pq::params::{M_COLS, Q};
use sq_pq::ring::{Poly, NCOEFFS};

use crate::keys::Address;
use crate::{MAX_AMOUNT, MAX_FEE};
use std::sync::OnceLock;

/// NUMS seeds for the chain matrices (hashed to 32 B for `derive_matrix`).
pub const VALUE_MATRIX_SEED: &[u8] = b"0l0-chain/value-commitment/v0";
/// Seed string for the note-commitment matrix (NUMS).
pub const NOTE_MATRIX_SEED: &[u8] = b"0l0-chain/note-commitment/v0";
/// Seed string for the address-link matrix (NUMS).
pub const ADDR_LINK_MATRIX_SEED: &[u8] = b"0l0-chain/addr-link/v0";

/// Commitment randomness width (engine shape).
pub const RAND_POLYS: usize = M_COLS;

/// Derive a full chain matrix from its seed string.
///
/// # Panics
/// Panics if XOF derivation fails (unreachable for the frozen sizes).
#[must_use]
pub fn chain_matrix(seed: &[u8]) -> MatrixA {
    sq_pq::commit::derive_matrix(&hash(seed)).expect("chain matrix derives")
}

/// Cached chain matrices: the NUMS derivations are pure functions of
/// public seeds, so re-deriving them per prove/verify call (measured
/// 224 µs each) is pure waste. Copy-on-return keeps the API unchanged
/// (23 KB memcpy ≪ 224 µs XOF expansion).
static VALUE_CACHE: OnceLock<MatrixA> = OnceLock::new();
static NOTE_CACHE: OnceLock<MatrixA> = OnceLock::new();
static ADDR_LINK_CACHE: OnceLock<MatrixA> = OnceLock::new();

/// Value-commitment matrix (cached NUMS).
#[must_use]
pub fn value_matrix() -> MatrixA {
    *VALUE_CACHE.get_or_init(|| chain_matrix(VALUE_MATRIX_SEED))
}

/// Note-commitment matrix (cached NUMS).
#[must_use]
pub fn note_matrix() -> MatrixA {
    *NOTE_CACHE.get_or_init(|| chain_matrix(NOTE_MATRIX_SEED))
}

/// Address-link matrix (maps zero-padded `pk` into note space).
#[must_use]
pub fn addr_link_matrix() -> MatrixA {
    *ADDR_LINK_CACHE.get_or_init(|| chain_matrix(ADDR_LINK_MATRIX_SEED))
}

/// Ternary note randomness (10 polys, `‖·‖∞ ≤ 1`).
///
/// The `R_mixed` relation REQUIRES ternary commitment randomness
/// (frozen v1 design — the real prover rejects anything else). Hiding is
/// then ternary-secret LWE over the 9×10 chain matrices: unique-regime on
/// the in-house estimator with gap `2^25.0` (see `0l0_chain/rmixed.md` —
/// stronger than the `S = 13000` leg because the target norm is tiny).
/// `seed` MUST be 32 OS-random bytes per note in production (fixed seeds
/// are for tests; randomness reuse across notes destroys hiding).
///
/// # Panics
/// Panics if XOF squeezing fails (unreachable: fixed 512 B stream).
#[must_use]
pub fn sample_note_rand(seed: &[u8; 32]) -> [Poly; RAND_POLYS] {
    let mut stream: [u8; 512] = [0; 512];
    sq_pq::hash::xof_into(seed, 0x6E, &mut stream).expect("fixed stream");
    let q: u32 = Q;
    let mut out: [Poly; RAND_POLYS] = [[0; NCOEFFS]; RAND_POLYS];
    let mut pos: usize = 0;
    for poly in &mut out {
        for c in poly.iter_mut() {
            *c = match stream[pos % stream.len()] % 3 {
                0 => 0,
                1 => 1,
                _ => q - 1,
            };
            pos += 1;
        }
    }
    out
}

/// Bit decomposition of `a` into 64 field-element bits (20 used).
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `a >= MAX_AMOUNT` (consensus bound —
///   larger amounts have no encoding).
pub fn decompose_amount(a: u32) -> Result<[u32; NCOEFFS]> {
    if a >= MAX_AMOUNT {
        return Err(Error::UnsatisfiedRelation);
    }
    let mut bits: [u32; NCOEFFS] = [0; NCOEFFS];
    for (k, slot) in bits.iter_mut().take(20).enumerate() {
        *slot = (a >> k) & 1;
    }
    Ok(bits)
}

/// Recompose: `Σ_{k<20} 2^k·bits[k]`; high bits must be zero.
///
/// # Errors
/// * [`Error::MalformedEncoding`] on non-binary coefficients or nonzero
///   high bits (ambiguous encodings never validate).
pub fn recompose_amount(bits: &[u32; NCOEFFS]) -> Result<u32> {
    let mut a: u32 = 0;
    for (k, b) in bits.iter().enumerate() {
        if *b != 0 && *b != 1 {
            return Err(Error::MalformedEncoding);
        }
        if k < 20 {
            a |= b << k;
        } else if *b != 0 {
            return Err(Error::MalformedEncoding);
        }
    }
    Ok(a)
}

/// Value commitment `cv = A_v·rcv + a·1` (scalar added to constant terms).
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `a >= MAX_AMOUNT`.
pub fn commit_value(a: u32, rcv: &[Poly; RAND_POLYS]) -> Result<Commitment> {
    if a >= MAX_AMOUNT {
        return Err(Error::UnsatisfiedRelation);
    }
    let mut cv: Commitment = commit(&value_matrix(), rcv);
    for poly in &mut cv {
        poly[0] = (poly[0] + a) % Q;
    }
    Ok(cv)
}

/// Note commitment `cm = A_m·ρm + a·1 + A_pk·(pk‖0…)`.
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `a >= MAX_AMOUNT`.
pub fn commit_note(a: u32, pk: &Address, rhom: &[Poly; RAND_POLYS]) -> Result<Commitment> {
    if a >= MAX_AMOUNT {
        return Err(Error::UnsatisfiedRelation);
    }
    let mut cm: Commitment = commit(&note_matrix(), rhom);
    let mut pkpad: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    for (dst, src) in pkpad.iter_mut().zip(pk.0.iter()) {
        *dst = *src;
    }
    let link: Commitment = commit(&addr_link_matrix(), &pkpad);
    for r in 0..sq_pq::params::N_ROWS {
        for k in 0..NCOEFFS {
            cm[r][k] = (cm[r][k] + link[r][k]) % Q;
        }
    }
    for poly in &mut cm {
        poly[0] = (poly[0] + a) % Q;
    }
    Ok(cm)
}

/// Norm gate for balance randomness: every coefficient of `delta_rcv`
/// must satisfy `|centered| ≤ nin + nout` (honest openings are ternary
/// sums, always within bound). Testable separately so both sides of the
/// boundary stay pinned (below).
pub(crate) fn delta_within_bound(delta_rcv: &[Poly; RAND_POLYS], nin: usize, nout: usize) -> bool {
    let bound: usize = nin + nout;
    delta_rcv
        .iter()
        .all(|poly| poly.iter().all(|c| coeff_in_bound(*c, bound)))
}

/// One coefficient within bound (centered, reduced first): the exact
/// predicate the SIS reduction rests on — Kani-proven below, so the
/// loop above adds no logic beyond `&&`-accumulation.
const fn coeff_in_bound(c: u32, bound: usize) -> bool {
    // Reduced first: total over all u32 inputs (consistent with
    // the mod-Q equation below — no underflow, no panic path).
    let r: u32 = c % Q;
    let v: usize = if r > Q / 2 {
        (Q - r) as usize
    } else {
        r as usize
    };
    v <= bound
}

/// Balance check: `A_v·Δrcv + fee·1 == Σcv_in − Σcv_out` over `R_q`.
///
/// Soundness (not just exactness): `Δrcv` MUST be short —
/// `‖Δrcv‖∞ ≤ nin + nout` — or the equation is vacuous (any amounts can
/// be "balanced" by solving the underdetermined linear system for an
/// unbounded `Δrcv`; finding a norm-bounded one is SIS). Honest openings
/// are ternary sums, always within bound. With the norm check, balance
/// implies exact integer conservation of true (signed) value up to SIS
/// (estimator gap `2^21` at the 8+8 bound) — no overflow cap, no amount
/// bounds needed. See `0l0_chain/rmixed.md` (conservation analysis).
#[must_use]
pub fn balance_check(
    cvs_in: &[Commitment],
    cvs_out: &[Commitment],
    fee: u32,
    delta_rcv: &[Poly; RAND_POLYS],
) -> bool {
    if fee > MAX_FEE {
        return false;
    }
    if !delta_within_bound(delta_rcv, cvs_in.len(), cvs_out.len()) {
        return false;
    }
    let mut lhs: Commitment = commit(&value_matrix(), delta_rcv);
    for poly in &mut lhs {
        poly[0] = (poly[0] + fee) % Q;
    }
    let mut rhs: Commitment = [[0; NCOEFFS]; sq_pq::params::N_ROWS];
    for cv in cvs_in {
        for (dst, src) in rhs.iter_mut().zip(cv.iter()) {
            for (d, s) in dst.iter_mut().zip(src.iter()) {
                *d = (*d + *s) % Q;
            }
        }
    }
    for cv in cvs_out {
        for (dst, src) in rhs.iter_mut().zip(cv.iter()) {
            for (d, s) in dst.iter_mut().zip(src.iter()) {
                *d = (*d + Q - *s) % Q;
            }
        }
    }
    lhs == rhs
}

#[cfg(test)]
#[allow(clippy::missing_panics_doc)]
mod tests {
    use super::{balance_check, commit_note, commit_value, decompose_amount, recompose_amount};
    use crate::keys::{address_of, generate_key};
    use sq_pq::params::M_COLS;
    use sq_pq::ring::{Poly, NCOEFFS};

    // Ternary test randomness (norm-checked balance requires short
    // openings — wide randomness no longer validates, by design).
    fn test_rand(tag: u8) -> [Poly; M_COLS] {
        let mut seed: [u8; 32] = [tag; 32];
        seed[31] = tag ^ 0x5A;
        super::sample_note_rand(&seed)
    }

    #[test]
    fn amount_codec_roundtrip_and_bounds() {
        for a in [0, 1, 255, 1 << 19, (1 << 20) - 1] {
            let bits = decompose_amount(a).expect("valid");
            assert_eq!(recompose_amount(&bits).expect("recompose"), a);
        }
        assert!(decompose_amount(1 << 20).is_err());
        assert!(decompose_amount(u32::MAX).is_err());
        let mut bad: [u32; NCOEFFS] = [0; NCOEFFS];
        bad[0] = 2;
        assert!(recompose_amount(&bad).is_err());
        let mut hib: [u32; NCOEFFS] = [0; NCOEFFS];
        hib[63] = 1;
        assert!(recompose_amount(&hib).is_err());
    }

    #[test]
    fn commitments_deterministic_and_binding_spot() {
        let sk = generate_key(&[3; 32]);
        let pk = address_of(&sk).expect("addr");
        let c1 = commit_value(100, &test_rand(1)).expect("cv");
        let c2 = commit_value(100, &test_rand(1)).expect("cv");
        assert_eq!(c1, c2);
        assert_ne!(c1, commit_value(101, &test_rand(1)).expect("cv"));
        assert_ne!(c1, commit_value(100, &test_rand(2)).expect("cv"));
        let n1 = commit_note(100, &pk, &test_rand(1)).expect("cm");
        assert_eq!(n1, commit_note(100, &pk, &test_rand(1)).expect("cm"));
        assert_ne!(
            n1,
            commit_note(
                100,
                &address_of(&generate_key(&[4; 32])).expect("a"),
                &test_rand(1)
            )
            .expect("cm")
        );
    }

    #[test]
    fn balance_with_fee() {
        // 100 + 50 = 120 + 25 + fee 5.
        let r1 = test_rand(11);
        let r2 = test_rand(12);
        let r3 = test_rand(13);
        let r4 = test_rand(14);
        let c1 = commit_value(100, &r1).expect("cv");
        let c2 = commit_value(50, &r2).expect("cv");
        let c3 = commit_value(120, &r3).expect("cv");
        let c4 = commit_value(25, &r4).expect("cv");
        // Δrcv = (r1 + r2) − (r3 + r4) mod q.
        let q = sq_pq::params::Q;
        let mut d = r1;
        for (dst, src) in d.iter_mut().zip(r2.iter()) {
            for (x, y) in dst.iter_mut().zip(src.iter()) {
                *x = (*x + *y) % q;
            }
        }
        for src in [&r3, &r4] {
            for (dst, s2) in d.iter_mut().zip(src.iter()) {
                for (x, y) in dst.iter_mut().zip(s2.iter()) {
                    *x = (*x + q - *y) % q;
                }
            }
        }
        assert!(balance_check(&[c1, c2], &[c3, c4], 5, &d));
        assert!(!balance_check(&[c1, c2], &[c3, c4], 6, &d));
        assert!(!balance_check(&[c1, c2], &[c3], 5, &d));
    }
}

#[cfg(test)]
mod bound_tests {
    use super::delta_within_bound;
    use sq_pq::params::Q;
    use sq_pq::ring::{Poly, NCOEFFS};

    const NP: usize = super::RAND_POLYS;

    #[test]
    fn bound_edges_both_sides() {
        // Exact bound passes (honest max-alignment), bound+1 fails.
        let mut edge: [Poly; NP] = [[0; NCOEFFS]; NP];
        edge[0][0] = 3;
        edge[1][0] = Q - 2;
        assert!(delta_within_bound(&edge, 1, 2));
        edge[2][0] = 4;
        assert!(!delta_within_bound(&edge, 1, 2));
        // Unreduced representatives reduce first (q-1 counts as 1).
        let mut unred: [Poly; NP] = [[0; NCOEFFS]; NP];
        unred[0][0] = Q - 1;
        assert!(delta_within_bound(&unred, 0, 1));
        // Empty fan-in: only exact zeros pass.
        let zeros: [Poly; NP] = [[0; NCOEFFS]; NP];
        assert!(delta_within_bound(&zeros, 0, 0));
        let mut one: [Poly; NP] = [[0; NCOEFFS]; NP];
        one[0][0] = 1;
        assert!(!delta_within_bound(&one, 0, 0));
    }
}

// ---------------------------------------------------------------------------
// Kani harnesses (`cargo kani --harness <name>`; `cfg(kani)` only, the
// library stays zero-dependency).

/// Kani pins for the balance soundness gate.
#[cfg(kani)]
mod kani_harness {
    use sq_pq::params::Q;
    use sq_pq::prover::centered;

    /// `coeff_in_bound` accepts exactly `|centered| ≤ bound` (the exact
    /// predicate the SIS reduction rests on; the caller loop adds only
    /// `&&`-accumulation, covered by boundary unit tests).
    #[kani::proof]
    fn h_coeff_bound_exact() {
        let c: u32 = kani::any();
        let bound: usize = kani::any();
        kani::assume(bound <= 16);
        let r: u32 = c % Q;
        let v: i64 = centered(r);
        let b: i64 = bound as i64;
        let expected: bool = v >= -b && v <= b;
        assert_eq!(super::coeff_in_bound(c, bound), expected);
    }
}
