// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! Nullifier serials: `N = A_n(chain_id)·sk` (3 ring elements).
//!
//! Double-spend detection = duplicate serial in the ledger set. The serial
//! matrix is chain-bound (the `chain_id` seeds the NUMS derivation), so one
//! key yields different serials on different chains — same-key activity
//! does not collide across networks. Hiding of `sk` from `N` is
//! ternary-secret recovery over the 3×4 chain matrix (see SR-3; the linear
//! serial is NOT a PRF — key relations are visible through public
//! serials, and one key MUST own at most one note, see [`crate::keys`]).
//! Ledger stores [`SerialId`] = 32 B domain-tagged hash (collision = hash
//! collision).

use sq_pq::hash::hash;
use sq_pq::ring::{Poly, NCOEFFS};

use crate::keys::{matvec, SpendKey, SK_POLYS};

/// Serial width (ring elements).
pub const SERIAL_POLYS: usize = 3;

/// Seed string for the serial matrix (NUMS base; the chain id is hashed
/// in per call — see [`serial_matrix`]).
pub const SERIAL_MATRIX_SEED: &[u8] = b"0l0-chain/serial/v0";

/// Nullifier serial (public once spent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Serial(pub [Poly; SERIAL_POLYS]);

/// Ledger key for a serial (32 B).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SerialId(pub [u8; 32]);

/// Domain tag for [`serial_id`] (separates ledger ids from all other
/// BLAKE3 uses over raw serial bytes).
pub const SERIAL_ID_TAG: &[u8] = b"0l0-serial-id/v0";

/// Chain serial matrix type (`SERIAL_POLYS × SK_POLYS`).
pub type SerialMatrix = [[Poly; SK_POLYS]; SERIAL_POLYS];

/// Memoized serial matrices per chain id.
///
/// SR-6 follow-up: `serial_matrix()` used to re-expand the XOF on every
/// call. Capped: at most [`SERIAL_CACHE_MAX`] chains are memoized;
/// exceeding it clears the cache (recompute, never wrong — chain ids
/// are long-lived and few).
pub const SERIAL_CACHE_MAX: usize = 8;

/// Chain serial matrix `A_n` (3×4 submatrix of a NUMS matrix seeded by
/// `H(SERIAL_MATRIX_SEED ‖ chain_id)`).
///
/// # Errors
/// * Propagates XOF-derivation failure (unreachable for the frozen sizes;
///   returned, never panicked — library code must not panic).
pub fn serial_matrix(chain_id: &[u8]) -> Result<SerialMatrix, sq_pq::error::Error> {
    if let Some(hit) = serial_cache_get(chain_id) {
        return Ok(hit);
    }
    let mut seed_input: Vec<u8> = Vec::with_capacity(SERIAL_MATRIX_SEED.len() + chain_id.len());
    seed_input.extend_from_slice(SERIAL_MATRIX_SEED);
    seed_input.extend_from_slice(chain_id);
    let full = sq_pq::commit::derive_matrix(&hash(&seed_input))?;
    let mut out: SerialMatrix = [[[0; NCOEFFS]; SK_POLYS]; SERIAL_POLYS];
    for (r, row) in out.iter_mut().enumerate() {
        for (c, poly) in row.iter_mut().enumerate() {
            *poly = full[r][c];
        }
    }
    serial_cache_put(chain_id, &out);
    Ok(out)
}

fn serial_cache_get(chain_id: &[u8]) -> Option<SerialMatrix> {
    let cache = serial_cache().lock().ok()?;
    cache.get(chain_id).copied()
}

fn serial_cache_put(chain_id: &[u8], m: &SerialMatrix) {
    if let Ok(mut cache) = serial_cache().lock() {
        if cache.len() >= SERIAL_CACHE_MAX {
            cache.clear();
        }
        cache.insert(chain_id.to_vec(), *m);
    }
}

fn serial_cache() -> &'static std::sync::Mutex<std::collections::HashMap<Vec<u8>, SerialMatrix>> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<Vec<u8>, SerialMatrix>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Deterministic chain-bound serial for `sk`.
///
/// # Errors
/// * Propagates key-validation failure (non-ternary `sk` has no serial).
/// * Propagates serial-matrix derivation failure (unreachable sizes).
pub fn nullifier(sk: &SpendKey, chain_id: &[u8]) -> Result<Serial, sq_pq::error::Error> {
    if !crate::keys::is_ternary(&sk.0) {
        return Err(sq_pq::error::Error::UnsatisfiedRelation);
    }
    Ok(Serial(matvec(&serial_matrix(chain_id)?, &sk.0)))
}

/// Canonical 32 B ledger id: `BLAKE3(tag ‖ flat(serial))`.
#[must_use]
pub fn serial_id(s: &Serial) -> SerialId {
    let mut flat: [u8; SERIAL_POLYS * NCOEFFS * 4] = [0; SERIAL_POLYS * NCOEFFS * 4];
    for (r, poly) in s.0.iter().enumerate() {
        for (k, c) in poly.iter().enumerate() {
            flat[r * NCOEFFS * 4 + k * 4..r * NCOEFFS * 4 + k * 4 + 4]
                .copy_from_slice(&c.to_le_bytes());
        }
    }
    let mut tagged: Vec<u8> = Vec::with_capacity(SERIAL_ID_TAG.len() + flat.len());
    tagged.extend_from_slice(SERIAL_ID_TAG);
    tagged.extend_from_slice(&flat);
    SerialId(hash(&tagged))
}

#[cfg(test)]
mod tests {
    use super::{nullifier, serial_id, serial_matrix, SERIAL_CACHE_MAX};

    #[test]
    fn serial_deterministic_and_key_bound() {
        let cid: &[u8] = b"test-chain-0l0";
        let s1 = nullifier(&crate::keys::generate_key(&[9; 32]), cid).expect("serial");
        let s2 = nullifier(&crate::keys::generate_key(&[9; 32]), cid).expect("serial");
        assert_eq!(s1, s2);
        assert_eq!(serial_id(&s1), serial_id(&s2));
        let s3 = nullifier(&crate::keys::generate_key(&[10; 32]), cid).expect("serial");
        assert_ne!(s1, s3);
        assert_ne!(serial_id(&s1), serial_id(&s3));
    }

    #[test]
    fn serial_chain_bound() {
        // Same key, different chains: different matrices, different
        // serials (SR-6 cross-network collision class closed).
        let sk = crate::keys::generate_key(&[9; 32]);
        let a = nullifier(&sk, b"chain-A").expect("serial");
        let b = nullifier(&sk, b"chain-B").expect("serial");
        assert_ne!(a, b);
        assert_ne!(serial_id(&a), serial_id(&b));
        // Empty chain id is a valid (degenerate) domain, distinct from any
        // nonempty one.
        let e = nullifier(&sk, b"").expect("serial");
        assert_ne!(a, e);
    }

    #[test]
    fn serial_matrix_cached_and_fallible() {
        // Same chain twice: memo hit, byte-identical (exercises the cache
        // put + get paths deterministically).
        let m1 = serial_matrix(b"cache-me").expect("matrix");
        let m2 = serial_matrix(b"cache-me").expect("matrix");
        assert_eq!(m1, m2);
        // Cache cap: inserting past the cap clears (still correct).
        for i in 0..=u8::try_from(SERIAL_CACHE_MAX).expect("cap fits u8") {
            let mut cid: [u8; 32] = [0xCC; 32];
            cid[0] = i;
            let _ = serial_matrix(&cid).expect("matrix");
        }
        let m3 = serial_matrix(b"cache-me").expect("matrix");
        assert_eq!(m1, m3);
    }
}
