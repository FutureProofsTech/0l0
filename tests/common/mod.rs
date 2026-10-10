// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE.

//! Shared deterministic proving helper for integration tests.
//!
//! v3 acceptance ≈ 0.25/attempt: any single fixed salt exhausts with
//! probability ≈ 0.19/proof. Tests that need A working proof (not a
//! SPECIFIC salt) use [`prove_ok`], which scans a deterministic salt
//! sequence and returns the first working proof+salt (frozen params ⇒
//! frozen choice). Tests ABOUT salts (reuse, discipline, differential
//! vectors) keep literal salts chosen to work under v3.

use sq_pq::commit::{Commitment, MatrixA};
use sq_pq::params::M_COLS;
use sq_pq::proof::Proof;
use sq_pq::prover::{prove, prove_bin, prove_bin_ctx, prove_ctx, prove_ctx_hedged, prove_hedged};
use sq_pq::ring::Poly;

/// First working proof over deterministic salts `[tag; 32]` with the low
/// 4 bytes counting `i = 0..1000`, plus the salt that worked.
///
/// # Panics
/// Panics if no salt works in 1000 tries (sampler broken, not flaky:
/// per-salt success ≈ 0.81, so 1000 consecutive exhaustions is impossible
/// for a working sampler).
#[must_use]
pub fn prove_ok(
    a: &MatrixA,
    w: &[Poly; M_COLS],
    y: &Commitment,
    t: u32,
    tag: u8,
) -> (Proof, [u8; 32]) {
    for i in 0..1000u32 {
        let mut salt: [u8; 32] = [tag; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if let Ok(p) = prove(a, w, y, t, &salt) {
            return (p, salt);
        }
    }
    panic!("no working salt in 1000 tries — sampler suspect");
}

/// First working context-bound proof over deterministic salts (see
/// [`prove_ok`]).
#[must_use]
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
        let mut salt: [u8; 32] = [tag; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if let Ok(p) = prove_ctx(a, w, y, t, &salt, ctx) {
            return (p, salt);
        }
    }
    panic!("no working ctx salt in 1000 tries — sampler suspect");
}

/// First working hedged proof over deterministic salts (see [`prove_ok`]).
#[must_use]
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
        let mut salt: [u8; 32] = [tag; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if let Ok(p) = prove_hedged(a, w, y, t, &salt, entropy) {
            return (p, salt);
        }
    }
    panic!("no working hedged salt in 1000 tries — sampler suspect");
}

/// First working `R_bin` proof over deterministic salts (see [`prove_ok`]).
#[must_use]
#[allow(dead_code)]
pub fn prove_bin_ok(a: &MatrixA, b: &[Poly; M_COLS], y: &Commitment, tag: u8) -> (Proof, [u8; 32]) {
    for i in 0..1000u32 {
        let mut salt: [u8; 32] = [tag; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if let Ok(p) = prove_bin(a, b, y, &salt) {
            return (p, salt);
        }
    }
    panic!("no working bin salt in 1000 tries — sampler suspect");
}

/// First working ctx-bound `R_bin` proof (see [`prove_ok`]).
#[must_use]
#[allow(dead_code)]
pub fn prove_bin_ctx_ok(
    a: &MatrixA,
    b: &[Poly; M_COLS],
    y: &Commitment,
    tag: u8,
    ctx: &[u8],
) -> (Proof, [u8; 32]) {
    for i in 0..1000u32 {
        let mut salt: [u8; 32] = [tag; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if let Ok(p) = prove_bin_ctx(a, b, y, &salt, ctx) {
            return (p, salt);
        }
    }
    panic!("no working bin-ctx salt in 1000 tries — sampler suspect");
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
        let mut salt: [u8; 32] = [tag; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if let Ok(p) = prove_ctx_hedged(a, w, y, t, &salt, ctx, entropy) {
            return (p, salt);
        }
    }
    panic!("no working ctx+hedged salt in 1000 tries — sampler suspect");
}
