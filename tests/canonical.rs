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

use common::prove_ctx_hedged_ok;
use sq_pq::commit::{derive_matrix, Commitment, MatrixA};
use sq_pq::error::Error;
use sq_pq::params::{M_COLS, PROOF_BYTES, PROOF_VERSION};
use sq_pq::proof::{
    decode_poly, decode_u32, decode_z_packed, Proof, CHAL_OFF, PACK_OFF, ROUND_BYTES,
};
use sq_pq::prover::sample_witness_for;
use sq_pq::ring::Poly;
use sq_pq::verifier::verify_ctx;

/// Deployment-path context + entropy (fixed: deterministic tests).
const CTX: &[u8] = b"canonical-ctx-v1";
const ENTROPY: [u8; 32] = [0xCA; 32];

fn setup() -> (MatrixA, [Poly; M_COLS], Commitment, u32, Proof) {
    let a: MatrixA = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t): ([Poly; M_COLS], Commitment, u32) = sample_witness_for(&a, &[22; 32]);
    let (p, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0xCA, CTX, &ENTROPY);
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
    let zb: usize = 1 + sq_pq::params::T1_DIGEST_BYTES;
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

/// Rule C4: every version byte other than `PROOF_VERSION` rejects at parse.
#[test]
fn version_byte_sweep() {
    let (_, _, _, _, p): (MatrixA, [Poly; M_COLS], Commitment, u32, Proof) = setup();
    let raw: [u8; PROOF_BYTES] = p.to_bytes();
    for v in [0u8, 1, 2, 3, 5, 127, 255] {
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

/// Rules C5–C7: reserved regions are GONE (trimmed cutover — the wire is
/// exact, so there is nothing to flip). The sole remaining canonical-zero
/// rule is the pack `v` slot: flipping it must fail as `MalformedEncoding`
/// (kind pinned — must never reach equation checking, and must never
/// accept). Length framing (B10) covers the old tail positions.
#[test]
fn reserved_regions_kinds() {
    let (a, _, y, t, p): (MatrixA, [Poly; M_COLS], Commitment, u32, Proof) = setup();
    let raw: [u8; PROOF_BYTES] = p.to_bytes();
    let pos: usize = 1 + PACK_OFF + 4;
    let mut tmp: [u8; PROOF_BYTES] = raw;
    tmp[pos] ^= 0xFF;
    assert_eq!(
        Proof::from_bytes(&tmp)
            .map(|pp| verify_ctx(&a, &y, t, &pp, CTX))
            .and_then(|r| r),
        Err(Error::MalformedEncoding),
        "v-slot flip at {pos} must be MalformedEncoding"
    );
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
            .map(|pp| verify_ctx(&a, &y, t, &pp, CTX))
            .and_then(|r| r),
        Err(Error::VerificationFailed),
        "salt flip must fail challenges, not parsing"
    );
}

/// Rule C9: round-block offsets are exact — digest/`z` region confusion fails.
/// Flipping the last byte of the round-0 digest (wire `T1_DIGEST_BYTES`)
/// must reject.
#[test]
fn round_block_boundary() {
    let (a, _, y, t, p): (MatrixA, [Poly; M_COLS], Commitment, u32, Proof) = setup();
    let raw: [u8; PROOF_BYTES] = p.to_bytes();
    let mut tmp: [u8; PROOF_BYTES] = raw;
    tmp[1 + sq_pq::params::T1_DIGEST_BYTES - 1] ^= 0x01;
    assert!(Proof::from_bytes(&tmp)
        .map(|pp| verify_ctx(&a, &y, t, &pp, CTX))
        .and_then(|r| r)
        .is_err());
    // Sanity: ROUND_BYTES really is the round stride (digest ++ z).
    assert_eq!(
        ROUND_BYTES,
        sq_pq::params::T1_DIGEST_BYTES + sq_pq::params::Z_PACKED_BYTES
    );
}

/// Rule C11 (all slots): EVERY pack scalar position enforces `< Q`, not
/// just slot 0 (mutation testing found slots 1–3 unchecked by the suite:
/// `2/TAU` loop-bound mutant survived — this test kills it).
#[test]
fn pack_scalars_all_slots_range_checked() {
    let (a, _, y, t, p): (MatrixA, [Poly; M_COLS], Commitment, u32, Proof) = setup();
    let raw: [u8; PROOF_BYTES] = p.to_bytes();
    for slot in 0..2 * sq_pq::params::TAU {
        let mut tmp: [u8; PROOF_BYTES] = raw;
        tmp[1 + PACK_OFF + slot * 4..1 + PACK_OFF + (slot + 1) * 4].copy_from_slice(&[0xFF; 4]);
        assert_eq!(
            Proof::from_bytes(&tmp)
                .map(|pp| verify_ctx(&a, &y, t, &pp, CTX))
                .and_then(|r| r),
            Err(Error::MalformedEncoding),
            "pack slot {slot} must enforce < Q"
        );
    }
}

/// Rule C17: framing reads EXACTLY `2·TAU` pack slots — salt bytes are
/// never consumed as scalars.
///
/// Re-mutation finding (2026-10-10): the `2*TAU → 2+TAU` mutant survived
/// roundtrips because every test salt had small low words (low-counter
/// scan pattern — since fixed via `common::full_salt`, but this test
/// pins exactness deterministically regardless of salt discipline). A
/// proof made under a HIGH-word salt (`0xFF…`, first word `≥ Q`)
/// verifies honestly; any framing that over-reads into the salt fails
/// it as `MalformedEncoding`.
#[test]
fn framing_reads_exactly_two_tau_slots() {
    use sq_pq::prover::prove_ctx_hedged;
    let a: MatrixA = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t): ([Poly; M_COLS], Commitment, u32) = sample_witness_for(&a, &[22; 32]);
    let mut proof: Option<Proof> = None;
    for tail in 0..100u8 {
        let mut salt: [u8; 32] = [0xFF; 32];
        salt[31] = 0xFF - tail;
        if u32::from_le_bytes([salt[0], salt[1], salt[2], salt[3]]) < sq_pq::params::Q {
            continue; // keep the first salt word above Q (the point)
        }
        if let Ok(p) = prove_ctx_hedged(&a, &w, &y, t, &salt, CTX, &ENTROPY) {
            proof = Some(p);
            break;
        }
    }
    let p: Proof = proof.expect("high-word salt proves (deterministic scan)");
    verify_ctx(&a, &y, t, &p, CTX).expect("high-word-salt proof verifies");
}
