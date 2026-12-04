// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! Shared deterministic proving helper for integration tests.
//!
//! v3 acceptance ≈ 0.25/attempt: any single fixed salt exhausts with
//! probability ≈ 0.19/proof. Tests that need A working proof (not a
//! SPECIFIC salt) use [`prove_ok`], which scans a deterministic salt
//! sequence and returns the first working proof+salt (frozen params ⇒
//! frozen choice). Tests ABOUT salts (reuse, discipline, differential
//! vectors) keep literal salts chosen to work under v3.
//!
//! Salt shape (re-mutation finding, 2026-10-10): scan salts are FULL-WIDTH
//! deterministic (`BLAKE3(tag ‖ i)`), never low-counter prefixes. The old
//! `[tag; 32]`-with-counter pattern left `salt[4..]` constant, so every
//! helper-proved proof carried small salt words — blinding over-read
//! mutants that consume salt bytes as integers (framing-exactness blind
//! spot: `verifier.rs` `2*TAU → 2+TAU` survived roundtrips). See
//! [`full_salt`].

use sq_pq::commit::{Commitment, MatrixA};
use sq_pq::hash::hash;
use sq_pq::mixed::{
    MixedMatsIn, MixedMatsOut, MixedProofIn, MixedProofOut, MixedStmtIn, MixedStmtOut,
    MixedWitnessIn, MixedWitnessOut,
};
use sq_pq::params::M_COLS;
use sq_pq::proof::Proof;
#[cfg(feature = "legacy")]
use sq_pq::prover::{prove, prove_bin, prove_bin_ctx, prove_ctx, prove_hedged};
use sq_pq::prover::{prove_bin_ctx_hedged, prove_ctx_hedged};
use sq_pq::ring::Poly;

/// Full-width deterministic scan salt: `BLAKE3(tag ‖ i LE)`.
///
/// Never a low-counter prefix (see module docs — the prefix pattern
/// blinds over-read mutants).
#[must_use]
pub fn full_salt(tag: u8, i: u32) -> [u8; 32] {
    let mut pre: [u8; 36] = [0; 36];
    pre[..32].copy_from_slice(&[tag; 32]);
    pre[32..].copy_from_slice(&i.to_le_bytes());
    hash(&pre)
}

/// First working proof over deterministic full-width salts (see
/// [`full_salt`]), plus the salt that worked.
///
/// Legacy helper (unhedged [`prove`]): available under `legacy` only, for
/// the differential-adjacent tests. New tests MUST use
/// [`prove_ctx_hedged_ok`].
///
/// # Panics
/// Panics if no salt works in 1000 tries (sampler broken, not flaky:
/// per-salt success ≈ 0.81, so 1000 consecutive exhaustions is impossible
/// for a working sampler).
#[must_use]
#[cfg(feature = "legacy")]
#[allow(dead_code)]
pub fn prove_ok(
    a: &MatrixA,
    w: &[Poly; M_COLS],
    y: &Commitment,
    t: u32,
    tag: u8,
) -> (Proof, [u8; 32]) {
    for i in 0..1000u32 {
        let salt: [u8; 32] = full_salt(tag, i);
        if let Ok(p) = prove(a, w, y, t, &salt) {
            return (p, salt);
        }
    }
    panic!("no working salt in 1000 tries — sampler suspect");
}

/// First working context-bound proof over deterministic salts (see
/// [`prove_ok`]).
///
/// Legacy helper (unhedged): `legacy` only. New tests MUST use
/// [`prove_ctx_hedged_ok`].
#[must_use]
#[cfg(feature = "legacy")]
#[allow(dead_code)]
pub fn prove_ctx_ok(
    a: &MatrixA,
    w: &[Poly; M_COLS],
    y: &Commitment,
    t: u32,
    tag: u8,
    ctx: &[u8],
) -> (Proof, [u8; 32]) {
    for i in 0..1000u32 {
        let salt: [u8; 32] = full_salt(tag, i);
        if let Ok(p) = prove_ctx(a, w, y, t, &salt, ctx) {
            return (p, salt);
        }
    }
    panic!("no working ctx salt in 1000 tries — sampler suspect");
}

/// First working hedged proof over deterministic salts (see [`prove_ok`]).
///
/// Legacy helper (no context binding): `legacy` only. New tests MUST use
/// [`prove_ctx_hedged_ok`].
#[must_use]
#[cfg(feature = "legacy")]
#[allow(dead_code)]
pub fn prove_hedged_ok(
    a: &MatrixA,
    w: &[Poly; M_COLS],
    y: &Commitment,
    t: u32,
    tag: u8,
    entropy: &[u8; 32],
) -> (Proof, [u8; 32]) {
    for i in 0..1000u32 {
        let salt: [u8; 32] = full_salt(tag, i);
        if let Ok(p) = prove_hedged(a, w, y, t, &salt, entropy) {
            return (p, salt);
        }
    }
    panic!("no working hedged salt in 1000 tries — sampler suspect");
}

/// First working `R_bin` proof over deterministic salts (see [`prove_ok`]).
///
/// Legacy helper (unhedged): `legacy` only. New tests MUST use
/// [`prove_bin_ctx_hedged_ok`].
#[must_use]
#[cfg(feature = "legacy")]
#[allow(dead_code)]
pub fn prove_bin_ok(a: &MatrixA, b: &[Poly; M_COLS], y: &Commitment, tag: u8) -> (Proof, [u8; 32]) {
    for i in 0..1000u32 {
        let salt: [u8; 32] = full_salt(tag, i);
        if let Ok(p) = prove_bin(a, b, y, &salt) {
            return (p, salt);
        }
    }
    panic!("no working bin salt in 1000 tries — sampler suspect");
}

/// First working ctx-bound `R_bin` proof (see [`prove_ok`]).
///
/// Legacy helper (unhedged): `legacy` only. New tests MUST use
/// [`prove_bin_ctx_hedged_ok`].
#[must_use]
#[cfg(feature = "legacy")]
#[allow(dead_code)]
pub fn prove_bin_ctx_ok(
    a: &MatrixA,
    b: &[Poly; M_COLS],
    y: &Commitment,
    tag: u8,
    ctx: &[u8],
) -> (Proof, [u8; 32]) {
    for i in 0..1000u32 {
        let salt: [u8; 32] = full_salt(tag, i);
        if let Ok(p) = prove_bin_ctx(a, b, y, &salt, ctx) {
            return (p, salt);
        }
    }
    panic!("no working bin-ctx salt in 1000 tries — sampler suspect");
}

/// First working `R_mixed` input proof over deterministic salts.
///
/// Legacy helper (unhedged): `legacy` only. New tests MUST use
/// [`prove_mixed_in_hedged_ok`].
#[must_use]
#[cfg(feature = "legacy")]
#[allow(dead_code)]
pub fn prove_mixed_in_ok(
    a: &MixedMatsIn,
    w: &MixedWitnessIn,
    stmt: &MixedStmtIn,
    tag: u8,
    ctx: Option<&[u8]>,
) -> (MixedProofIn, [u8; 32]) {
    for i in 0..1000u32 {
        let salt: [u8; 32] = full_salt(tag, i);
        if let Ok(p) = sq_pq::mixed::prove_mixed_in(a, w, stmt, &salt, ctx) {
            return (p, salt);
        }
    }
    panic!("no working mixed-in salt in 1000 tries — sampler suspect");
}

/// First working `R_mixed` output proof over deterministic salts.
///
/// Legacy helper (unhedged): `legacy` only. New tests MUST use
/// [`prove_mixed_out_hedged_ok`].
#[must_use]
#[cfg(feature = "legacy")]
#[allow(dead_code)]
pub fn prove_mixed_out_ok(
    a: &MixedMatsOut,
    w: &MixedWitnessOut,
    stmt: &MixedStmtOut,
    tag: u8,
    ctx: Option<&[u8]>,
) -> (MixedProofOut, [u8; 32]) {
    for i in 0..1000u32 {
        let salt: [u8; 32] = full_salt(tag, i);
        if let Ok(p) = sq_pq::mixed::prove_mixed_out(a, w, stmt, &salt, ctx) {
            return (p, salt);
        }
    }
    panic!("no working mixed-out salt in 1000 tries — sampler suspect");
}

/// First working ctx+hedged proof over deterministic salts (see [`prove_ok`]).
#[must_use]
#[allow(dead_code)]
pub fn prove_ctx_hedged_ok(
    a: &MatrixA,
    w: &[Poly; M_COLS],
    y: &Commitment,
    t: u32,
    tag: u8,
    ctx: &[u8],
    entropy: &[u8; 32],
) -> (Proof, [u8; 32]) {
    for i in 0..1000u32 {
        let salt: [u8; 32] = full_salt(tag, i);
        if let Ok(p) = prove_ctx_hedged(a, w, y, t, &salt, ctx, entropy) {
            return (p, salt);
        }
    }
    panic!("no working ctx+hedged salt in 1000 tries — sampler suspect");
}

/// First working ctx-bound hedged `R_bin` proof (deployment helper, see
/// [`prove_ok`]).
#[must_use]
#[allow(dead_code)]
pub fn prove_bin_ctx_hedged_ok(
    a: &MatrixA,
    b: &[Poly; M_COLS],
    y: &Commitment,
    tag: u8,
    ctx: &[u8],
    entropy: &[u8; 32],
) -> (Proof, [u8; 32]) {
    for i in 0..1000u32 {
        let salt: [u8; 32] = full_salt(tag, i);
        if let Ok(p) = prove_bin_ctx_hedged(a, b, y, &salt, ctx, entropy) {
            return (p, salt);
        }
    }
    panic!("no working bin-ctx-hedged salt in 1000 tries — sampler suspect");
}

/// First working hedged `R_mixed` input proof (deployment helper, see
/// [`prove_ok`]).
#[must_use]
#[allow(dead_code)]
pub fn prove_mixed_in_hedged_ok(
    a: &MixedMatsIn,
    w: &MixedWitnessIn,
    stmt: &MixedStmtIn,
    tag: u8,
    ctx: &[u8],
    entropy: &[u8; 32],
) -> (MixedProofIn, [u8; 32]) {
    for i in 0..1000u32 {
        let salt: [u8; 32] = full_salt(tag, i);
        if let Ok(p) = sq_pq::mixed::prove_mixed_in_hedged(a, w, stmt, &salt, ctx, entropy) {
            return (p, salt);
        }
    }
    panic!("no working mixed-in-hedged salt in 1000 tries — sampler suspect");
}

/// First working hedged `R_mixed` output proof (deployment helper, see
/// [`prove_ok`]).
#[must_use]
#[allow(dead_code)]
pub fn prove_mixed_out_hedged_ok(
    a: &MixedMatsOut,
    w: &MixedWitnessOut,
    stmt: &MixedStmtOut,
    tag: u8,
    ctx: &[u8],
    entropy: &[u8; 32],
) -> (MixedProofOut, [u8; 32]) {
    for i in 0..1000u32 {
        let salt: [u8; 32] = full_salt(tag, i);
        if let Ok(p) = sq_pq::mixed::prove_mixed_out_hedged(a, w, stmt, &salt, ctx, entropy) {
            return (p, salt);
        }
    }
    panic!("no working mixed-out-hedged salt in 1000 tries — sampler suspect");
}
