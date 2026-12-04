// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! v9 MLWE parameters (128-bit PQ target) — frozen, not yet wired.
//!
//! This module is the source of truth for the v9 rebuild described in
//! `docs/v9-mlwe.md`. The v8 wire stays live until every v9 stage lands;
//! nothing here changes v8 behaviour.
//!
//! Relation (v9): `A·w + e = y` over `R_q = Z_q[X]/(X^64 + 1)` with `w`
//! ternary, `e` uniform in `[-5, 5]`, and `⟨w,w⟩ = t`. Square `20×20`
//! matrices, so LWE secret-recovery is priced directly by the official
//! `lattice-estimator` (`m = n`): `β = 517` → **137-bit quantum /
//! 151-bit classical** Core-SVP for the witness/key legs; binding
//! (`[A|I]` SIS) and mask recovery report no admissible reduction.
//!
//! Estimator run (official code, numeric Sage shim):
//! - secret ternary, noise `U[-5,5]`, `n=m=1280`, `q=33,553,537`:
//!   `β=517`, quantum `2^137`, classical `2^151`.
//! - mask `t1 = A·r_w + r_e` with masks `U[-2^24,2^24]`: no attack found
//!   (primal/dual `rop=∞`).
//! - binding `[A|I]` with `‖Δw‖∞≤2`, `‖Δe‖∞≤10`: no admissible reduction.
//!
//! Soundness: the 256-bit digest fixed point (v7/v8) already gives
//! `2^-256` classical / `2^-128` quantum (Grover); `TAU = 1` suffices.
//!
//! NOT yet implemented: the noisy-relation prover/verifier, mixed-proof
//! responses for the noise blocks, noise-aware consensus balance, and
//! the v9 vector/model/test cutover.

/// v9 modulus: prime, `q ≡ 1 (mod 128)` (NTT of size 64 with roots of
/// order 128), 25 bits, and `q > (MAX_IN + MAX_OUT)·MAX_AMOUNT + MAX_FEE`
/// under the v9 fee cap (`2^20`): `17·2^20 = 17,825,792 < q`.
pub const Q_V9: u32 = 33_553_537;
/// Ring degree (unchanged from v8; the NTT already supports it).
pub const D_V9: usize = 64;
/// Square matrix rows (equations) for every commitment in v9.
///
/// Square is required so the official estimator prices the planted-LWE
/// legs directly (`m = n`); invertibility of `A` is enforced at
/// derivation time (v9 commitment code).
pub const N_ROWS_V9: usize = 20;
/// Square matrix columns (witness width).
pub const M_COLS_V9: usize = 20;
/// Witness coefficients are ternary (`{-1,0,1}`).
pub const BETA_V9: u32 = 1;
/// Euclidean witness cap: `sqrt(20·64) ≈ 35.8`; bound leaves margin.
pub const B_NORM_V9: u32 = 64;
/// Uniform commitment noise half-width (`e ∈ [-5,5]`, `σ ≈ 3.16`).
pub const NOISE_ETA_V9: u32 = 5;
/// Mask half-width: `r_w, r_e ∈ [-2^24, 2^24]` (maximum-hiding masks
/// while keeping 25-bit responses and ≈0.96 per-salt acceptance).
pub const MASK_BOUND_V9: u32 = 1 << 24;
/// Response/rejection slack: covers `‖c⋆w‖∞ ≤ 26` and
/// `‖c⋆e‖∞ ≤ 26·5 = 130` with wide margin.
pub const RESP_MARGIN_V9: u32 = 512;
/// Response bound: `MASK_BOUND − RESP_MARGIN`.
pub const RESP_BOUND_V9: u32 = MASK_BOUND_V9 - RESP_MARGIN_V9;
/// Offset for 25-bit offset-binary response packing.
pub const PACK_OFFSET_V9: u32 = 1 << 24;
/// Response packing width in bits.
pub const PACK_BITS_V9: u32 = 25;
/// Packing bit-width as `usize` (const, no `as`).
pub const PACK_BITS_V9_USIZE: usize = 25;
/// One response block (`w` or `e`): `20·64` coefficients × 25 bits.
pub const Z_W_BYTES_V9: usize = N_ROWS_V9 * D_V9 * PACK_BITS_V9_USIZE / 8;
/// Same width for the noise response block.
pub const Z_E_BYTES_V9: usize = Z_W_BYTES_V9;
/// Mask-commitment digest (v7/v8 binding, reused).
pub const DIGEST_BYTES_V9: usize = 32;
/// Salt block.
pub const SALT_BYTES_V9: usize = 32;
/// Total wire: version + digest + `z_w` + `z_e` + salt (`TAU = 1`).
pub const PROOF_BYTES_V9: usize = 1 + DIGEST_BYTES_V9 + Z_W_BYTES_V9 + Z_E_BYTES_V9 + SALT_BYTES_V9;
/// v9 wire version.
pub const PROOF_VERSION_V9: u8 = 9;
/// v9 fee cap (reduced from `2^24` so amount sums stay `< q`).
pub const MAX_FEE_V9: u32 = 1 << 20;
/// Amount headroom check basis: `(MAX_IN + MAX_OUT)·MAX_AMOUNT + fee`.
pub const MAX_AMOUNT_V9: u32 = 1 << 20;

const _: () = {
    assert!(Q_V9 % 128 == 1, "NTT root of order 128 exists");
};
const _: () = {
    assert!(Q_V9.bit_width() == 25, "25-bit modulus, 25-bit packing");
};
const _: () = {
    assert!(
        Z_W_BYTES_V9 == 4000 && Z_E_BYTES_V9 == 4000,
        "v9 response blocks"
    );
};
const _: () = {
    assert!(PROOF_BYTES_V9 == 8065, "v9 wire size");
};
const _: () = {
    assert!(PROOF_BYTES_V9 <= 10_240, "10 KB envelope");
};

/// Challenge weight (sparse ternary), frozen with the v9 parameters.
pub const CHAL_WEIGHT_V9: usize = 26;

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
mod tests {
    use super::{MASK_BOUND_V9, PROOF_BYTES_V9, Q_V9, RESP_BOUND_V9, Z_W_BYTES_V9};

    /// Deterministic Miller–Rabin for 32-bit candidates (bases sufficient
    /// for `< 3.2·10^9`).
    fn is_prime(n: u32) -> bool {
        if n < 2 {
            return false;
        }
        for p in [2u32, 3, 5, 7, 11, 13] {
            if n.is_multiple_of(p) {
                return n == p;
            }
        }
        let mut d: u32 = n - 1;
        let mut s: u32 = 0;
        while d.is_multiple_of(2) {
            d /= 2;
            s += 1;
        }
        for a in [2u32, 3, 5, 7, 11] {
            let mut x: u64 = 1;
            let mut b: u64 = u64::from(a % n);
            let mut e: u32 = d;
            while e > 0 {
                if e & 1 == 1 {
                    x = x * b % u64::from(n);
                }
                b = b * b % u64::from(n);
                e >>= 1;
            }
            if x == 1 || x == u64::from(n - 1) {
                continue;
            }
            let mut composite: bool = true;
            for _ in 1..s {
                x = x * x % u64::from(n);
                if x == u64::from(n - 1) {
                    composite = false;
                    break;
                }
            }
            if composite {
                return false;
            }
        }
        true
    }

    #[test]
    fn v9_modulus_is_prime_and_ntt_compatible() {
        assert!(is_prime(Q_V9), "v9 modulus must be prime");
        assert_eq!((Q_V9 - 1) % 128, 0, "needs 128th root for D=64 NTT");
    }

    #[test]
    fn v9_amount_headroom_and_wire_pins() {
        assert!(17 * (1u64 << 20) + (1u64 << 20) < u64::from(Q_V9));
        assert_eq!(PROOF_BYTES_V9, 8065);
        assert_eq!(Z_W_BYTES_V9, 4000);
        assert_eq!(RESP_BOUND_V9, MASK_BOUND_V9 - 512);
        // Acceptance (per 1280-coefficient response) sanity: > 0.9.
        let ratio: f64 = f64::from(2 * RESP_BOUND_V9 + 1) / f64::from(2 * MASK_BOUND_V9 + 1);
        assert!(ratio.powi(1280) > 0.9, "v9 rejection acceptance");
    }
}
