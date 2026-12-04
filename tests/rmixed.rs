// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! `R_mixed` integration tests: roundtrips, refusal paths, three-way
//! domain separation (`R*` ⇄ `R_bin` ⇄ `R_mixed`), ctx binding, NUMS e2e.
//! The exhaustive wire sweep lives in `brutal.rs` style here (mixed wire
//! is bigger — runtime noted).

// `(a, w, y, p)` is standard lattice notation; renaming would hurt audit.
#![allow(clippy::many_single_char_names)]

mod common;

use common::{prove_ctx_hedged_ok, prove_mixed_in_hedged_ok, prove_mixed_out_hedged_ok};
use sq_pq::commit::{derive_matrix, MatrixA};
use sq_pq::error::Error;
use sq_pq::mixed::{
    check_relation_mixed_in, sample_mixed_in_for, sample_mixed_out_for, verify_mixed_in,
    verify_mixed_out, ChainMat34, MixedMatsIn, MixedMatsOut, MixedProofIn, MixedProofOut,
    MixedStmtIn, MixedStmtOut, MixedWitnessIn, MIXED_VERSION, M_IN_BYTES, M_OUT_BYTES,
};
use sq_pq::params::TAU;
use sq_pq::prover::sample_witness_for;
use sq_pq::ring::NCOEFFS;

/// Deployment-path context + entropy (fixed: deterministic tests).
const CTX: &[u8] = b"rmixed-ctx-v1";
const ENTROPY: [u8; 32] = [0xE5; 32];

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

fn mats_in() -> MixedMatsIn {
    MixedMatsIn {
        a_v: derive_matrix(&[11; 32]).expect("matrix"),
        a_m: derive_matrix(&[12; 32]).expect("matrix"),
        a_pk: derive_matrix(&[13; 32]).expect("matrix"),
        a_p: submat34(&[14; 32]),
        a_n: submat34(&[15; 32]),
    }
}

const fn mats_out(a: &MixedMatsIn) -> MixedMatsOut {
    MixedMatsOut {
        a_v: a.a_v,
        a_m: a.a_m,
        a_pk: a.a_pk,
    }
}

#[test]
fn mixed_in_roundtrip() {
    let a: MixedMatsIn = mats_in();
    let (w, s): (MixedWitnessIn, MixedStmtIn) = sample_mixed_in_for(&a, &[0xD1; 32]);
    assert!(check_relation_mixed_in(&a, &w, &s));
    let (p, _): (MixedProofIn, [u8; 32]) =
        prove_mixed_in_hedged_ok(&a, &w, &s, 0xE1, CTX, &ENTROPY);
    assert_eq!(p.to_bytes().len(), M_IN_BYTES);
    verify_mixed_in(&a, &s, &p, Some(CTX)).expect("mixed-in verifies");
}

#[test]
fn mixed_out_roundtrip() {
    let a: MixedMatsIn = mats_in();
    let ao: MixedMatsOut = mats_out(&a);
    // Recipient from a real key (deterministic test key).
    let (_, s0): (MixedWitnessIn, MixedStmtIn) = sample_mixed_in_for(&a, &[0xD1; 32]);
    let (wo, so): (sq_pq::mixed::MixedWitnessOut, MixedStmtOut) =
        sample_mixed_out_for(&ao, &s0.pk, &[0xD2; 32]);
    let (p, _): (MixedProofOut, [u8; 32]) =
        prove_mixed_out_hedged_ok(&ao, &wo, &so, 0xE2, CTX, &ENTROPY);
    assert_eq!(p.to_bytes().len(), M_OUT_BYTES);
    verify_mixed_out(&ao, &so, &p, Some(CTX)).expect("mixed-out verifies");
}

#[test]
fn mixed_ctx_binding() {
    let a: MixedMatsIn = mats_in();
    let (w, s): (MixedWitnessIn, MixedStmtIn) = sample_mixed_in_for(&a, &[0xD1; 32]);
    let ctx: [u8; 32] = [0xCC; 32];
    let (p, _): (MixedProofIn, [u8; 32]) =
        prove_mixed_in_hedged_ok(&a, &w, &s, 0xE1, &ctx, &ENTROPY);
    verify_mixed_in(&a, &s, &p, Some(&ctx)).expect("same ctx verifies");
    let mut wrong: [u8; 32] = ctx;
    wrong[0] ^= 1;
    assert!(verify_mixed_in(&a, &s, &p, Some(&wrong)).is_err());
    assert!(verify_mixed_in(&a, &s, &p, None).is_err());
}

#[test]
fn mixed_refusal_paths() {
    use sq_pq::mixed::prove_mixed_in_hedged;
    let a: MixedMatsIn = mats_in();
    let (w, s): (MixedWitnessIn, MixedStmtIn) = sample_mixed_in_for(&a, &[0xD1; 32]);
    // Unsatisfied relation (tampered cv) refuses at prove time.
    let mut sbad: MixedStmtIn = s.clone();
    sbad.cv[0][0] = (sbad.cv[0][0] + 1) % sq_pq::params::Q;
    assert!(matches!(
        prove_mixed_in_hedged(&a, &w, &sbad, &[7; 32], CTX, &ENTROPY),
        Err(Error::UnsatisfiedRelation)
    ));
    // −1 amount bit refuses (binary equation load-bearing).
    let mut wb: MixedWitnessIn = w.clone();
    wb.b[3] = sq_pq::params::Q - 1;
    assert!(matches!(
        prove_mixed_in_hedged(&a, &wb, &s, &[7; 32], CTX, &ENTROPY),
        Err(Error::UnsatisfiedRelation)
    ));
    // Wrong-version proof rejected at parse.
    let (p, _): (MixedProofIn, [u8; 32]) =
        prove_mixed_in_hedged_ok(&a, &w, &s, 0xE1, CTX, &ENTROPY);
    let mut raw: [u8; M_IN_BYTES] = p.to_bytes();
    raw[0] = MIXED_VERSION.wrapping_add(1);
    assert!(matches!(
        MixedProofIn::from_bytes(&raw),
        Err(Error::MalformedEncoding)
    ));
}

#[test]
fn mixed_three_way_separation() {
    // R* proofs fail under mixed verifiers and vice versa (domains total).
    let a: MixedMatsIn = mats_in();
    let am: MatrixA = derive_matrix(&[11; 32]).expect("matrix");
    let (w, ys, t) = sample_witness_for(&am, &[22; 32]);
    let (ps, _): (sq_pq::proof::Proof, [u8; 32]) =
        prove_ctx_hedged_ok(&am, &w, &ys, t, 0x33, CTX, &ENTROPY);
    let (wm, sm): (MixedWitnessIn, MixedStmtIn) = sample_mixed_in_for(&a, &[0xD1; 32]);
    let (pm, _): (MixedProofIn, [u8; 32]) =
        prove_mixed_in_hedged_ok(&a, &wm, &sm, 0xE1, CTX, &ENTROPY);
    // R* proof bytes are the wrong length for mixed parse (v7 1273 vs v7
    // 3385) — framing rejects before any crypto runs.
    assert!(MixedProofIn::from_slice(&ps.to_bytes()).is_err());
    // Mixed proof under R* verify: version differs → parse rejects.
    assert!(sq_pq::proof::Proof::from_slice(&pm.to_bytes()).is_err());
    let _ = (ys, t);
}

/// Exhaustive single-bitflip sweep over the CONSTRAINED input-note wire.
///
/// Covers every proof byte EXCEPT the `z_b` (amount-bit response) regions —
/// `z_b` participates in NO verifier equation (bound-checked only), so its
/// flips survive by architecture, not by accident (see
/// `mixed_zb_unconstrained_range_gap`). Everything else — digest sections,
/// `z_sk`/`z_rv`/`z_rm`/`z_a` responses, packing scalars, reserved words,
/// salt, version — must reject: 26,120 mutants, all must fail.
/// Runtime ~1 min release; the output-note wire shares
/// all code paths (differential-tested identical logic).
#[test]
fn mixed_wire_exhaustive_bitflip_constrained() {
    // `z_b` regions (wire indices): round `j` body starts at `1 + j*3344`
    // (byte 0 is the version); digests fill the first 128 B
    // (`32×4`); `z_b` is the next 120 B (64 coeffs × 15-bit
    // offset-binary words). Skipped here (all TAU rounds), pinned open in
    // the tripwire below.
    const ROUND: usize = 3344;
    const ZB_OFF: usize = 128;
    const ZB_LEN: usize = 120;
    let a: MixedMatsIn = mats_in();
    let (w, s): (MixedWitnessIn, MixedStmtIn) = sample_mixed_in_for(&a, &[0xD1; 32]);
    let (p, _): (MixedProofIn, [u8; 32]) =
        prove_mixed_in_hedged_ok(&a, &w, &s, 0xE1, CTX, &ENTROPY);
    let raw: [u8; M_IN_BYTES] = p.to_bytes();
    let in_zb: fn(usize) -> bool = |i| {
        (1 + ZB_OFF..1 + ZB_OFF + ZB_LEN).contains(&i)
            || (1 + ROUND + ZB_OFF..1 + ROUND + ZB_OFF + ZB_LEN).contains(&i)
    };
    let mut n: u32 = 0;
    for i in 0..M_IN_BYTES {
        if in_zb(i) {
            continue;
        }
        for b in 0..8u32 {
            let mut tmp: [u8; M_IN_BYTES] = raw;
            tmp[i] ^= 1 << b;
            let res: Result<(), Error> = MixedProofIn::from_bytes(&tmp)
                .map(|pp| verify_mixed_in(&a, &s, &pp, Some(CTX)))
                .and_then(|r| r);
            assert!(res.is_err(), "flip survived at {i}:{b}");
            n += 1;
        }
    }
    assert_eq!(
        n,
        u32::try_from(M_IN_BYTES * 8 - TAU * ZB_LEN * 8).expect("fits"),
        "sweep must cover every constrained bit"
    );
    eprintln!("mixed constrained wire: {n}/{n} rejected");
}

/// TRIPWIRE — open soundness item O-RANGE (amount range unproven).
///
/// `z_b` (the amount-bit response block) is bound-checked ONLY
/// (`responses_ok_in`: `‖z_b‖∞ ≤ 16356`); NO verifier equation constrains
/// it — the statement commits solely to the amount ELEMENT (`z_a`), and
/// the binary equation + bit↔element consistency live only in the
/// prover-side relation and the extractor's checklist. Consequences,
/// all verified by this test's existence (byte 129 = round-0 `z_b`
/// start; these exact flips verify OK):
/// - the proof does NOT establish `0 ≤ a < 2^20`, only `|a| < 2^27` centered;
/// - a custom prover (reimplementing the documented deterministic
///   blocks) can validate notes with true amounts up to ~2^27 under
///   cosmetic labels — but that mints nothing: norm-checked balance
///   forces exact conservation (SIS gap `2^21`), so the residual is
///   wallet mislabeling, not inflation (see O-RANGE conservation
///   analysis in `0l0_chain/rmixed.md`);
/// - honest APIs cannot mint (`check_relation` refuses `≥ 2^20` before
///   any bytes are emitted — pinned by
///   `sq-chain/tests/real_prover.rs::oversize_amount_refused`);
/// - transcript/label binding cannot fix this (a bound label without
///   equation-use is vacuous — same lesson as `yrc`, which works ONLY
///   because the link equation consumes it); a sound fix needs
///   Stern-grade binary machinery (scalar-challenge quadratic
///   cross-check — sketched and rejected for v1 in `rmixed.md`
///   O-RANGE: the NWC-challenge adaptation is novel protocol design,
///   and tests cannot catch its soundness).
///
/// IF THIS TEST FAILS, the range gap may be closed: confirm a real
/// verifier-side range mechanism (not a bound tweak), then delete this
/// test and restore the full-wire sweep.
#[test]
fn mixed_zb_unconstrained_range_gap() {
    let a: MixedMatsIn = mats_in();
    let (w, s): (MixedWitnessIn, MixedStmtIn) = sample_mixed_in_for(&a, &[0xD1; 32]);
    let (p, _): (MixedProofIn, [u8; 32]) =
        prove_mixed_in_hedged_ok(&a, &w, &s, 0xE1, CTX, &ENTROPY);
    let raw: [u8; M_IN_BYTES] = p.to_bytes();
    // Measured survivors (deterministic: witness + salt search + ctx +
    // entropy frozen): low-bit flips inside round-0 `z_b` verify OK.
    for b in 0..5u32 {
        let mut tmp: [u8; M_IN_BYTES] = raw;
        tmp[129] ^= 1 << b;
        let res: Result<(), Error> = MixedProofIn::from_bytes(&tmp)
            .map(|pp| verify_mixed_in(&a, &s, &pp, Some(CTX)))
            .and_then(|r| r);
        assert!(
            res.is_ok(),
            "O-RANGE tripwire tripped at 129:{b} — if range now closes, \
             delete this test and restore the full-wire sweep"
        );
    }
    eprintln!("O-RANGE tripwire: z_b flips still unconstrained (gap open)");
}

/// Framing reads EXACTLY `2·TAU` mixed pack slots (mixed analog of
/// `canonical::framing_reads_exactly_two_tau_slots` — same over-read
/// mutant class, same high-word-salt pin).
#[test]
fn mixed_framing_reads_exactly_two_tau_slots() {
    use sq_pq::mixed::prove_mixed_in_hedged;
    let a: MixedMatsIn = mats_in();
    let (w, s): (MixedWitnessIn, MixedStmtIn) = sample_mixed_in_for(&a, &[0xD1; 32]);
    let mut proof: Option<MixedProofIn> = None;
    for tail in 0..100u8 {
        let mut salt: [u8; 32] = [0xFF; 32];
        salt[31] = 0xFF - tail;
        if u32::from_le_bytes([salt[0], salt[1], salt[2], salt[3]]) < sq_pq::params::Q {
            continue; // keep the first salt word above Q (the point)
        }
        if let Ok(p) = prove_mixed_in_hedged(&a, &w, &s, &salt, CTX, &ENTROPY) {
            proof = Some(p);
            break;
        }
    }
    let p: MixedProofIn = proof.expect("high-word salt proves (deterministic scan)");
    verify_mixed_in(&a, &s, &p, Some(CTX)).expect("high-word-salt proof verifies");
}

/// Exhaustive single-bitflip sweep over the CONSTRAINED output-note wire.
///
/// Closes the input-only gap in the sweep coverage: every output proof
/// byte EXCEPT the `z_b` region (round: digests 64 B, then `z_b` 120 B at
/// `[65, 185)`) must reject — 21,768 mutants. `z_b` is skipped for the
/// same O-RANGE reason as the input sweep (bound-checked only); the input
/// tripwire plus the forge exhibit carry the positive evidence for both
/// sides (identical bound-only mechanism via `responses_ok_out`).
#[test]
fn mixed_out_wire_exhaustive_bitflip_constrained() {
    use sq_pq::mixed::MixedProofOut;
    const ZB_OFF_OUT: usize = 64;
    const ZB_LEN: usize = 120;
    let a: MixedMatsIn = mats_in();
    let ao: MixedMatsOut = mats_out(&a);
    let (_, s0): (MixedWitnessIn, MixedStmtIn) = sample_mixed_in_for(&a, &[0xD1; 32]);
    let (wo, so): (sq_pq::mixed::MixedWitnessOut, MixedStmtOut) =
        sample_mixed_out_for(&ao, &s0.pk, &[0xD2; 32]);
    let (p, _): (MixedProofOut, [u8; 32]) =
        prove_mixed_out_hedged_ok(&ao, &wo, &so, 0xE2, CTX, &ENTROPY);
    let raw: [u8; M_OUT_BYTES] = p.to_bytes();
    let in_zb: fn(usize) -> bool = |i| (1 + ZB_OFF_OUT..1 + ZB_OFF_OUT + ZB_LEN).contains(&i);
    let mut n: u32 = 0;
    for i in 0..M_OUT_BYTES {
        if in_zb(i) {
            continue;
        }
        for b in 0..8u32 {
            let mut tmp: [u8; M_OUT_BYTES] = raw;
            tmp[i] ^= 1 << b;
            let res: Result<(), Error> = MixedProofOut::from_slice(&tmp)
                .map(|pp| verify_mixed_out(&ao, &so, &pp, Some(CTX)))
                .and_then(|r| r);
            assert!(res.is_err(), "output flip survived at {i}:{b}");
            n += 1;
        }
    }
    assert_eq!(
        n,
        u32::try_from(M_OUT_BYTES * 8 - TAU * ZB_LEN * 8).expect("fits"),
        "sweep must cover every constrained output bit"
    );
    eprintln!("mixed-out constrained wire: {n}/{n} rejected");
}
