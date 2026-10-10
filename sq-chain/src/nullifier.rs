// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE (in sq-pq).

//! Nullifier serials: `N = A_n·sk` (3 ring elements, deterministic).
//!
//! Double-spend detection = duplicate serial in the ledger set. Hiding of
//! `sk` from `N` is ternary-secret recovery over the 3×4 chain matrix
//! (gap `2^20.5`, deep unique — see `commitments` dimension note).
//! Ledger stores [`SerialId`] = 32 B hash (collision = hash collision).

use sq_pq::hash::hash;
use sq_pq::ring::{Poly, NCOEFFS};

use crate::keys::{matvec, SpendKey, SK_POLYS};

/// Serial width (ring elements).
pub const SERIAL_POLYS: usize = 3;

/// Seed string for the serial matrix (NUMS).
pub const SERIAL_MATRIX_SEED: &[u8] = b"0l0-chain/serial/v0";

/// Nullifier serial (public once spent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Serial(pub [Poly; SERIAL_POLYS]);

/// Ledger key for a serial (32 B).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SerialId(pub [u8; 32]);

/// Chain serial matrix `A_n` (3×4 submatrix of a NUMS matrix).
///
/// # Panics
/// Panics if XOF derivation fails (unreachable for the frozen sizes).
#[must_use]
pub fn serial_matrix() -> [[Poly; SK_POLYS]; SERIAL_POLYS] {
    let full = sq_pq::commit::derive_matrix(&hash(SERIAL_MATRIX_SEED)).expect("derives");
    let mut out: [[Poly; SK_POLYS]; SERIAL_POLYS] = [[[0; NCOEFFS]; SK_POLYS]; SERIAL_POLYS];
    for (r, row) in out.iter_mut().enumerate() {
        for (c, poly) in row.iter_mut().enumerate() {
            *poly = full[r][c];
        }
    }
    out
}

/// Deterministic serial for `sk`.
///
/// # Errors
/// * Propagates key-validation failure (non-ternary `sk` has no serial).
pub fn nullifier(sk: &SpendKey) -> Result<Serial, sq_pq::error::Error> {
    if !crate::keys::is_ternary(&sk.0) {
        return Err(sq_pq::error::Error::UnsatisfiedRelation);
    }
    Ok(Serial(matvec(&serial_matrix(), &sk.0)))
}

/// Canonical 32 B ledger id: `BLAKE3(flat(serial))`.
#[must_use]
pub fn serial_id(s: &Serial) -> SerialId {
    let mut flat: [u8; SERIAL_POLYS * NCOEFFS * 4] = [0; SERIAL_POLYS * NCOEFFS * 4];
    for (r, poly) in s.0.iter().enumerate() {
        for (k, c) in poly.iter().enumerate() {
            flat[r * NCOEFFS * 4 + k * 4..r * NCOEFFS * 4 + k * 4 + 4]
                .copy_from_slice(&c.to_le_bytes());
        }
    }
    SerialId(hash(&flat))
}

#[cfg(test)]
mod tests {
    use super::{nullifier, serial_id};
    use crate::keys::generate_key;

    #[test]
    fn serial_deterministic_and_key_bound() {
        let s1 = nullifier(&generate_key(&[9; 32])).expect("serial");
        let s2 = nullifier(&generate_key(&[9; 32])).expect("serial");
        assert_eq!(s1, s2);
        assert_eq!(serial_id(&s1), serial_id(&s2));
        let s3 = nullifier(&generate_key(&[10; 32])).expect("serial");
        assert_ne!(s1, s3);
        assert_ne!(serial_id(&s1), serial_id(&s3));
    }
}
