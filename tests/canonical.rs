// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE.

//! Canonical-encoding gates (Phase 2.1): one test per decoding rule.
//!
//! Rule inventory lives in `docs/canonical.md`. Rules already covered
//! elsewhere (exhaustive B1 sweep, B9/B10/B11 edges, packer exhaustive)
//! are NOT duplicated here; this file pins the rules that had no direct
//! test: fixed-length decoder inputs, the full version-byte sweep, the
//! error KIND per reserved region (`MalformedEncoding`, never a silent
//! accept), and the salt's bound-not-canonicalized status.

#![allow(clippy::missing_panics_doc)]
#![allow(clippy::many_single_char_names)]

mod common;

use common::prove_ok;
use sq_pq::commit::{derive_matrix, Commitment, MatrixA};
use sq_pq::error::Error;
use sq_pq::params::{M_COLS, PROOF_BYTES, PROOF_VERSION};
use sq_pq::proof::{
    decode_poly, decode_u32, decode_z_packed, Proof, CHAL_OFF, PACK_OFF, ROUND_BYTES,
};
use sq_pq::prover::sample_witness_for;
use sq_pq::ring::Poly;
use sq_pq::verifier::verify;

fn setup() -> (MatrixA, [Poly; M_COLS], Commitment, u32, Proof) {
    let a: MatrixA = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t): ([Poly; M_COLS], Commitment, u32) = sample_witness_for(&a, &[22; 32]);
    let (p, _): (Proof, [u8; 32]) = prove_ok(&a, &w, &y, t, 0xCA);
    (a, w, y, t, p)
}

/// Rule C1: `decode_poly` rejects any length other than 256 B.
#[test]
fn decode_poly_length_rule() {
    let good: [u8; 256] = [0; 256];
    assert!(decode_poly(&good).is_ok());
    for len in [0, 1, 4, 255, 257, 512, 1024] {
        let bad: Vec<u8> = vec![0; len];
        assert_eq!(
            decode_poly(&bad),
            Err(Error::MalformedEncoding),
            "len {len} must reject"
        );
    }
}

/// Rule C2: `decode_u32` rejects any length other than 4 B.
#[test]
fn decode_u32_length_rule() {
    assert_eq!(decode_u32(&[1, 2, 3, 4]), Ok(0x0403_0201));
    for len in [0, 1, 3, 5, 8] {
        let bad: Vec<u8> = vec![0; len];
        assert_eq!(
            decode_u32(&bad),
            Err(Error::MalformedEncoding),
            "len {len} must reject"
        );
    }
}

/// Rule C3: `decode_z_packed` rejects any length other than 1200 B.
#[test]
fn decode_z_packed_length_rule() {
    // A valid block is embedded in a real proof (round-0 z region).
    let (_, _, _, _, p): (MatrixA, [Poly; M_COLS], Commitment, u32, Proof) = setup();
    let raw: [u8; PROOF_BYTES] = p.to_bytes();
    let zb: usize = 1 + sq_pq::params::COMMIT_BYTES;
    let good: &[u8] = &raw[zb..zb + sq_pq::params::Z_PACKED_BYTES];
    assert!(decode_z_packed(good).is_ok());
    for len in [0, 1, 1199, 1201, 2400] {
        let mut bad: Vec<u8> = vec![0; len];
        let take: usize = len.min(good.len());
        bad[..take].copy_from_slice(&good[..take]);
        assert_eq!(
            decode_z_packed(&bad),
            Err(Error::MalformedEncoding),
            "len {len} must reject"
        );
    }
}

/// Rule C4: every version byte other than 3 rejects at parse.
#[test]
fn version_byte_sweep() {
    let (_, _, _, _, p): (MatrixA, [Poly; M_COLS], Commitment, u32, Proof) = setup();
    let raw: [u8; PROOF_BYTES] = p.to_bytes();
    for v in [0u8, 1, 2, 4, 5, 127, 255] {
        let mut tmp: [u8; PROOF_BYTES] = raw;
        tmp[0] = v;
        assert_eq!(
            Proof::from_bytes(&tmp),
            Err(Error::MalformedEncoding),
            "version {v} must reject"
        );
    }
    let mut ok: [u8; PROOF_BYTES] = raw;
    ok[0] = PROOF_VERSION;
    assert!(Proof::from_bytes(&ok).is_ok());
}

/// Rules C5–C7: each reserved region flips to `MalformedEncoding` (kind
/// pinned — a reserved flip must never reach equation checking, and must
/// never accept).
#[test]
fn reserved_regions_kinds() {
    let (a, _, y, t, p): (MatrixA, [Poly; M_COLS], Commitment, u32, Proof) = setup();
    let raw: [u8; PROOF_BYTES] = p.to_bytes();
    // Pack tail, challenge tail, both v-slots.
    let positions: [usize; 4] = [
        1 + PACK_OFF + 16,
        1 + CHAL_OFF + 32,
        1 + PACK_OFF + 4,
        1 + PACK_OFF + 12,
    ];
    for pos in positions {
        let mut tmp: [u8; PROOF_BYTES] = raw;
        tmp[pos] ^= 0xFF;
        assert_eq!(
            Proof::from_bytes(&tmp)
                .map(|pp| verify(&a, &y, t, &pp))
                .and_then(|r| r),
            Err(Error::MalformedEncoding),
            "reserved flip at {pos} must be MalformedEncoding"
        );
    }
}

/// Rule C8: the salt has NO canonicality rule — it is challenge-bound, not
/// format-checked. A salt flip must fail as `VerificationFailed` (wrong
/// challenge), proving the salt feeds derivation rather than parsing.
#[test]
fn salt_is_bound_not_canonicalized() {
    let (a, _, y, t, p): (MatrixA, [Poly; M_COLS], Commitment, u32, Proof) = setup();
    let raw: [u8; PROOF_BYTES] = p.to_bytes();
    let mut tmp: [u8; PROOF_BYTES] = raw;
    tmp[1 + CHAL_OFF] ^= 0x01;
    assert_eq!(
        Proof::from_bytes(&tmp)
            .map(|pp| verify(&a, &y, t, &pp))
            .and_then(|r| r),
        Err(Error::VerificationFailed),
        "salt flip must fail challenges, not parsing"
    );
}

/// Rule C9: round-block offsets are exact — `t1`/`z` region confusion fails.
/// Flipping the last byte of round-0 `t1` (wire `COMMIT_BYTES`) must reject.
#[test]
fn round_block_boundary() {    let (a, _, y, t, p): (MatrixA, [Poly; M_COLS], Commitment, u32, Proof) = setup();
    let raw: [u8; PROOF_BYTES] = p.to_bytes();
    let mut tmp: [u8; PROOF_BYTES] = raw;
    tmp[1 + sq_pq::params::COMMIT_BYTES - 1] ^= 0x01;
    assert!(
        Proof::from_bytes(&tmp)
            .map(|pp| verify(&a, &y, t, &pp))
            .and_then(|r| r)
            .is_err()
    );
    // Sanity: ROUND_BYTES really is the stride (round-1 t1 starts there).
    assert_eq!(ROUND_BYTES, sq_pq::params::COMMIT_BYTES + sq_pq::params::Z_PACKED_BYTES);
}

/// Rule C11 (all slots): EVERY pack scalar position enforces `< Q`, not
/// just slot 0 (mutation testing found slots 1–3 unchecked by the suite:
/// `2/TAU` loop-bound mutant survived — this test kills it).
#[test]
fn pack_scalars_all_slots_range_checked() {
    let (a, _, y, t, p): (MatrixA, [Poly; M_COLS], Commitment, u32, Proof) = setup();
    let raw: [u8; PROOF_BYTES] = p.to_bytes();
    for slot in 0..4 {
        let mut tmp: [u8; PROOF_BYTES] = raw;
        tmp[1 + PACK_OFF + slot * 4..1 + PACK_OFF + (slot + 1) * 4]
            .copy_from_slice(&[0xFF; 4]);
        assert_eq!(
            Proof::from_bytes(&tmp)
                .map(|pp| verify(&a, &y, t, &pp))
                .and_then(|r| r),
            Err(Error::MalformedEncoding),
            "pack slot {slot} must enforce < Q"
        );
    }
}
