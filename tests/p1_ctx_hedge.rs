// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! Phase 1 tests: NUMS matrix (P1.5), hedged masks (P1.6), context binding (P1.7).

// `(a, w, y, t, p)` is standard lattice notation; renaming would hurt audit.
#![allow(clippy::many_single_char_names)]

mod common;

use common::{full_salt, prove_ctx_hedged_ok};
#[cfg(feature = "legacy")]
use common::{prove_ctx_ok, prove_hedged_ok, prove_ok};
use sq_pq::commit::{derive_matrix, nums_matrix};
use sq_pq::error::Error;
#[cfg(feature = "legacy")]
use sq_pq::prover::prove;
use sq_pq::prover::{
    prove_bin_ctx_hedged, prove_ctx_hedged, sample_binary_for, sample_witness_for,
};
#[cfg(feature = "legacy")]
use sq_pq::verifier::verify;
use sq_pq::verifier::verify_ctx;

fn ctx_a() -> [u8; 96] {
    let mut c: [u8; 96] = [0x1f; 96];
    let tag: &[u8] = b"0l0-testnet-alpha/v1/tx0000000000000001";
    c[..tag.len()].copy_from_slice(tag);
    c
}

fn ctx_b() -> [u8; 96] {
    let mut c: [u8; 96] = ctx_a();
    c[95] ^= 1;
    c
}

#[test]
fn ctx_roundtrip_and_wrong_ctx_rejects() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    let (p, _) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x33, &ctx_a(), &[44; 32]);
    assert_eq!(p.to_bytes().len(), sq_pq::params::PROOF_BYTES);
    verify_ctx(&a, &y, t, &p, &ctx_a()).expect("same ctx verifies");
    assert!(
        verify_ctx(&a, &y, t, &p, &ctx_b()).is_err(),
        "wrong ctx rejects"
    );
}

/// Legacy domain separation (gated): unhedged legacy proofs and ctx
/// proofs never cross-verify.
#[test]
#[cfg(feature = "legacy")]
fn legacy_and_ctx_paths_do_not_cross_verify() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    let (legacy, _) = prove_ok(&a, &w, &y, t, 0x33);
    let (ctxp, _) = prove_ctx_ok(&a, &w, &y, t, 0x34, &ctx_a());
    assert!(
        verify(&a, &y, t, &ctxp).is_err(),
        "ctx proof fails legacy verify"
    );
    assert!(
        verify_ctx(&a, &y, t, &legacy, &ctx_a()).is_err(),
        "legacy proof fails ctx verify"
    );
    assert!(
        verify_ctx(&a, &y, t, &legacy, &[]).is_err(),
        "legacy proof fails ctx verify even with empty ctx"
    );
}

#[test]
fn oversize_ctx_fails_closed() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    let big: Vec<u8> = vec![7; 2049];
    // Kind pinned: policy rejection (TranscriptError), not a downstream
    // equation failure — API users match on this (mutation-found gap).
    assert!(matches!(
        prove_ctx_hedged(&a, &w, &y, t, &[33; 32], &big, &[44; 32]),
        Err(sq_pq::error::Error::TranscriptError)
    ));
    let (p, _) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x33, &ctx_a(), &[44; 32]);
    assert!(matches!(
        verify_ctx(&a, &y, t, &p, &big),
        Err(sq_pq::error::Error::TranscriptError)
    ));
}

/// Boundary: exactly 2048 B of context is legal and roundtrips (the
/// `>`-vs-`>=` policy edge — mutation-found gap).
#[test]
fn max_size_ctx_roundtrips() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    let maxed: Vec<u8> = vec![9; 2048];
    let (p, _) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x35, &maxed, &[44; 32]);
    verify_ctx(&a, &y, t, &p, &maxed).expect("2048 B ctx verifies");
}

/// Legacy verifier accepts no-ctx hedged proofs (gated): hedging is
/// prover-local (no wire change) on the legacy domain.
#[test]
#[cfg(feature = "legacy")]
fn legacy_verifier_accepts_hedged_noctx() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    let (p, _) = prove_hedged_ok(&a, &w, &y, t, 0x33, &[44; 32]);
    verify(&a, &y, t, &p).expect("legacy verify accepts hedged proof");
}

#[test]
fn ctx_hedged_roundtrip() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    let (pc, _) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x33, &ctx_a(), &[44; 32]);
    verify_ctx(&a, &y, t, &pc, &ctx_a()).expect("ctx verify accepts hedged proof");
}

#[test]
fn hedge_determinism_and_entropy_sensitivity() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    let (p1, salt) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x33, &ctx_a(), &[44; 32]);
    // Same inputs replay deterministically (the helper-found salt works).
    let p2 = prove_ctx_hedged(&a, &w, &y, t, &salt, &ctx_a(), &[44; 32]).expect("replay");
    assert_eq!(p1.to_bytes(), p2.to_bytes(), "same entropy deterministic");
    let (p3, _) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x34, &ctx_a(), &[45; 32]);
    assert_ne!(p1.to_bytes(), p3.to_bytes(), "fresh entropy changes masks");
    verify_ctx(&a, &y, t, &p3, &ctx_a()).expect("rotated-entropy proof verifies");
}

/// WS3.2 gate (SR-1b): the hedge binds `ctx` — identical
/// `(w, salt, entropy)` under different contexts MUST yield different
/// masks (hence different proofs).
#[test]
fn same_witness_salt_different_ctx_diversifies_masks() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    let mut done: bool = false;
    for i in 0..50u32 {
        let salt: [u8; 32] = full_salt(0x33, i);
        if let (Ok(pa), Ok(pb)) = (
            prove_ctx_hedged(&a, &w, &y, t, &salt, &ctx_a(), &[44; 32]),
            prove_ctx_hedged(&a, &w, &y, t, &salt, &ctx_b(), &[44; 32]),
        ) {
            assert_ne!(
                pa.to_bytes(),
                pb.to_bytes(),
                "ctx must diversify hedged masks"
            );
            done = true;
            break;
        }
    }
    assert!(done, "no jointly-working salt in 50 tries");
}

/// WS3.3 gate (D19): all-zero entropy fails closed on every hedged entry
/// point — the library never silently degrades to deterministic hedging.
#[test]
fn zero_entropy_fails_closed() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    assert_eq!(
        prove_ctx_hedged(&a, &w, &y, t, &[33; 32], &ctx_a(), &[0; 32]),
        Err(Error::EntropyRequired)
    );
    let (b, yb) = sample_binary_for(&a, &[24; 32]);
    assert_eq!(
        prove_bin_ctx_hedged(&a, &b, &yb, &[33; 32], &ctx_a(), &[0; 32]),
        Err(Error::EntropyRequired)
    );
}

#[test]
fn salt_reuse_hazard_documented_and_hedge_fixes_cross_witness() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w1, y1, t1) = sample_witness_for(&a, &[22; 32]);
    let (w2, y2, t2) = sample_witness_for(&a, &[23; 32]);
    // Hedged: same salt, different witnesses = different masks. Scan a
    // deterministic salt sequence for one where both hedged proves work
    // (per-salt joint success ≈ 0.66; 50 tries is effectively certain yet
    // fully deterministic under frozen params).
    let mut done: bool = false;
    for i in 0..50u32 {
        let salt: [u8; 32] = full_salt(0x33, i);
        if let (Ok(h1), Ok(h2)) = (
            prove_ctx_hedged(&a, &w1, &y1, t1, &salt, &ctx_a(), &[46; 32]),
            prove_ctx_hedged(&a, &w2, &y2, t2, &salt, &ctx_a(), &[46; 32]),
        ) {
            assert_ne!(h1.to_bytes(), h2.to_bytes(), "witness hedge diversifies");
            done = true;
            break;
        }
    }
    assert!(done, "no jointly-working salt in 50 tries");
}

/// Legacy salt-reuse hazard, retained as the documented exhibit (gated):
/// same salt + same witness = byte-identical proof (the SR-1 hazard the
/// hedged paths fix).
#[test]
#[cfg(feature = "legacy")]
fn salt_reuse_hazard_legacy() {
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w1, y1, t1) = sample_witness_for(&a, &[22; 32]);
    // Legacy: same salt + same witness = byte-identical proof (the hazard).
    // Use a helper-found working salt; determinism replays it exactly.
    let (_, salt) = prove_ok(&a, &w1, &y1, t1, 0x33);
    let l1 = prove(&a, &w1, &y1, t1, &salt).expect("l1");
    let l2 = prove(&a, &w1, &y1, t1, &salt).expect("l2");
    assert_eq!(l1.to_bytes(), l2.to_bytes(), "salt reuse repeats masks");
}

#[test]
fn nums_matrix_end_to_end() {
    let a = nums_matrix();
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    let (p, _) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x33, &ctx_a(), &[55; 32]);
    verify_ctx(&a, &y, t, &p, &ctx_a()).expect("NUMS deployment path verifies");
}
