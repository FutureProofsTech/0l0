// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! O-RANGE forgery gate: a hand-forged over-range proof verifies.
//!
//! Runs `tools/forge_range.py`, which crafts a VALID input-note proof for
//! amount 1,100,000 (above `MAX_AMOUNT = 2^20`) by running the exact
//! prover pipeline while bypassing the relation asserts honest code
//! enforces. This test feeds those bytes to the REAL Rust verifier and
//! asserts acceptance — the range hole, measured end-to-end, not
//! hypothesized. (Consequence contained: norm-checked balance forces
//! exact conservation, so forged notes cannot mint — see O-RANGE.)
//!
//! TRIPWIRE: this test MUST keep passing while O-RANGE is open. If it
//! ever fails, range may be closing: confirm a real verifier-side range
//! mechanism, then delete this test AND `mixed_zb_unconstrained_range_gap`
//! AND update `rmixed.md` O-RANGE, `docs/extraction.md` §7, and
//! `tools/forge_range.py` together.

#![allow(clippy::missing_panics_doc)]

use std::process::Command;

use sq_pq::commit::derive_matrix;
use sq_pq::mixed::{verify_mixed_in, ChainMat34, MixedMatsIn, MixedProofIn, MixedStmtIn};
use sq_pq::ring::NCOEFFS;

/// Chain consensus max mirrored here (`sq-chain::MAX_AMOUNT`); `sq-pq`
/// itself knows no amounts — the point is the proof does not either.
const CHAIN_MAX: u32 = 1 << 20;

fn submat34(seed: &[u8; 32]) -> ChainMat34 {
    let full = derive_matrix(seed).expect("matrix");
    let mut out: ChainMat34 = [[[0; NCOEFFS]; 4]; 3];
    for (r, row) in out.iter_mut().enumerate() {
        for (c, poly) in row.iter_mut().enumerate() {
            *poly = full[r][c];
        }
    }
    out
}

fn unhex(s: &str) -> Vec<u8> {
    let b: &[u8] = s.as_bytes();
    assert!(b.len().is_multiple_of(2), "even hex length");
    let mut out: Vec<u8> = Vec::with_capacity(b.len() / 2);
    let val = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("hex digit"),
    };
    for pair in b.as_chunks::<2>().0 {
        out.push(val(pair[0]) * 16 + val(pair[1]));
    }
    out
}

fn unflat9(h: &str) -> sq_pq::commit::Commitment {
    let b: Vec<u8> = unhex(h);
    assert_eq!(b.len(), 9 * NCOEFFS * 4, "cv/cm flat length");
    let mut out: sq_pq::commit::Commitment = [[0; NCOEFFS]; 9];
    for (r, poly) in out.iter_mut().enumerate() {
        for (k, c) in poly.iter_mut().enumerate() {
            let o: usize = r * NCOEFFS * 4 + k * 4;
            *c = u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        }
    }
    out
}

fn unflat3(h: &str) -> [sq_pq::ring::Poly; 3] {
    let b: Vec<u8> = unhex(h);
    assert_eq!(b.len(), 3 * NCOEFFS * 4, "pk/n flat length");
    let mut out: [sq_pq::ring::Poly; 3] = [[0; NCOEFFS]; 3];
    for (r, poly) in out.iter_mut().enumerate() {
        for (k, c) in poly.iter_mut().enumerate() {
            let o: usize = r * NCOEFFS * 4 + k * 4;
            *c = u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        }
    }
    out
}

fn forge_with(args: &[&str]) -> (u32, MixedStmtIn, MixedProofIn, MixedMatsIn) {
    let out: std::process::Output = Command::new("python3")
        .arg("tools/forge_range.py")
        .args(args)
        .output()
        .expect("python3 must run tools/forge_range.py on this PC");
    assert!(out.status.success(), "forge script failed");
    let log: String = String::from_utf8(out.stdout).expect("utf8");
    assert!(
        log.contains("FORGED-AND-ACCEPTED"),
        "forge exhibit must accept:\n{log}"
    );
    let mut vals = std::collections::HashMap::new();
    for line in log.lines() {
        if let Some((k, v)) = line.split_once('=') {
            vals.insert(k, v);
        }
    }
    let amount: u32 = vals["FORGEAMOUNT"].parse().expect("amount");
    let a: MixedMatsIn = MixedMatsIn {
        a_v: derive_matrix(&[11; 32]).expect("matrix"),
        a_m: derive_matrix(&[12; 32]).expect("matrix"),
        a_pk: derive_matrix(&[13; 32]).expect("matrix"),
        a_p: submat34(&[14; 32]),
        a_n: submat34(&[15; 32]),
    };
    let stmt: MixedStmtIn = MixedStmtIn {
        cv: unflat9(vals["FORGECV"]),
        cm: unflat9(vals["FORGECM"]),
        pk: unflat3(vals["FORGEPK"]),
        n: unflat3(vals["FORGEN"]),
    };
    let raw: Vec<u8> = unhex(vals["FORGEPROOF"]);
    let proof: MixedProofIn = MixedProofIn::from_slice(&raw).expect("forged bytes parse");
    (amount, stmt, proof, a)
}

#[test]
fn forged_over_range_proof_verifies() {
    let (amount, stmt, proof, a): (u32, MixedStmtIn, MixedProofIn, MixedMatsIn) = forge_with(&[]);
    assert!(
        amount > CHAIN_MAX,
        "forged amount {amount} must exceed consensus max {CHAIN_MAX}"
    );
    // THE hole, against the real verifier: an over-range note verifies.
    // If this ever fails, O-RANGE may be closing — see module docs.
    verify_mixed_in(&a, &stmt, &proof, None).expect("forged over-range proof verifies");
    eprintln!("O-RANGE tripwire: forged amount={amount} verifies (gap open)");
}

/// Non-monomial amount element (`ab = [100, 5, 0, …]`) verifies: the
/// verifier never checks `ab` shape (nor value) — only response bounds.
/// Same missing equation as above, third shape.
/// IF THIS TEST FAILS, see the module docs (range may be closing).
#[test]
fn forged_nonmonomial_amount_verifies() {
    let (amount, stmt, proof, a): (u32, MixedStmtIn, MixedProofIn, MixedMatsIn) =
        forge_with(&["nonmono"]);
    assert_eq!(amount, 100, "nonmono forge labels 100");
    verify_mixed_in(&a, &stmt, &proof, None).expect("forged nonmono proof verifies");
    eprintln!("O-RANGE tripwire: non-monomial ab verifies (gap open)");
}

/// Negative-amount forgery: `ab = [q-100]` (centered −100) verifies.
/// Same missing equation, mirrored sign — the input leg of the overflow
/// vector (`8·(−134M)` inputs + maxed outputs reach `q`; see O-RANGE).
#[test]
fn forged_negative_amount_verifies() {
    const NEG_COIN: u32 = sq_pq::params::Q - 100;
    let (amount, stmt, proof, a): (u32, MixedStmtIn, MixedProofIn, MixedMatsIn) =
        forge_with(&["1073749917"]);
    assert_eq!(amount, NEG_COIN, "forged centered-negative amount");
    verify_mixed_in(&a, &stmt, &proof, None).expect("forged negative proof verifies");
    eprintln!("O-RANGE tripwire: forged amount=q-100 verifies (gap open)");
}
