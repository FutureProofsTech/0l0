// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! BRUTAL red-team suite: every feasible attack vector, measured.
//!
//! - Exhaustive single-bitflip sweep (all `PROOF_BYTES` × all 8 bits).
//!
//! - Random two-bit pairs, round-block swaps, cross-proof splices.
//! - 20k-trial direct-grinding game on random wire bytes.
//! - 200-salt exhaustion census, sparsity classes, mask diversity.
//! - Decode edges, framing lengths, API limits, transcript collisions.
//! - Zero-witness edge.
//!
//! All results are recorded in `docs/redteam-log.md` (measured, dated).

#![allow(clippy::missing_panics_doc)]
#![allow(clippy::many_single_char_names)]

mod common;

use common::{full_salt, prove_ctx_hedged_ok};
use sq_pq::commit::{derive_matrix, Commitment, MatrixA};
use sq_pq::error::Error;
use sq_pq::params::{M_COLS, N_ROWS, PROOF_BYTES, PROOF_VERSION, Q, T1_DIGEST_BYTES};
use sq_pq::proof::{Proof, PACK_OFF};
use sq_pq::prover::{prove_ctx_hedged, sample_witness_for};
use sq_pq::ring::Poly;
use sq_pq::transcript::Transcript;
use sq_pq::verifier::verify_ctx;

/// Deployment-path context + entropy (fixed: deterministic tests).
const CTX: &[u8] = b"brutal-ctx-v1";
const ENTROPY: [u8; 32] = [0xB7; 32];

const fn splitmix(s: &mut u64) -> u64 {
    *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z: u64 = *s;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn setup() -> (MatrixA, [Poly; M_COLS], Commitment, u32) {
    let a: MatrixA = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t): ([Poly; M_COLS], Commitment, u32) = sample_witness_for(&a, &[22; 32]);
    (a, w, y, t)
}

fn check(raw: &[u8; PROOF_BYTES], a: &MatrixA, y: &Commitment, t: u32) -> Result<(), Error> {
    Proof::from_bytes(raw)
        .map(|p| verify_ctx(a, y, t, &p, CTX))
        .and_then(|r| r)
}

/// B1: exhaustive single-bitflip sweep — all `PROOF_BYTES` positions × all 8
/// bits (10,120 mutants at v8/TAU=1), every one must reject.
#[test]
fn b1_exhaustive_single_bitflip() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let (p, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x33, CTX, &ENTROPY);
    let raw: [u8; PROOF_BYTES] = p.to_bytes();
    let mut n: u32 = 0;
    for i in 0..PROOF_BYTES {
        for b in 0..8u32 {
            let mut tmp: [u8; PROOF_BYTES] = raw;
            tmp[i] ^= 1 << b;
            assert!(check(&tmp, &a, &y, t).is_err(), "flip survived at {i}:{b}");
            n += 1;
        }
    }
    assert_eq!(
        n,
        u32::try_from(PROOF_BYTES * 8).expect("sweep size fits u32"),
        "sweep must cover every bit"
    );
    eprintln!("B1 exhaustive bitflip: {n}/{n} rejected");
}

/// B2: 5000 random two-bit pairs (distinct positions), all must reject.
#[test]
fn b2_random_two_bit_pairs() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let (p, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x33, CTX, &ENTROPY);
    let raw: [u8; PROOF_BYTES] = p.to_bytes();
    let mut s: u64 = 0x2B17;
    for _ in 0..5000 {
        let i: usize = usize::try_from(splitmix(&mut s) % PROOF_BYTES as u64).expect("index");
        let mut j: usize = usize::try_from(splitmix(&mut s) % PROOF_BYTES as u64).expect("index");
        while j == i {
            j = usize::try_from(splitmix(&mut s) % PROOF_BYTES as u64).expect("index");
        }
        let mut tmp: [u8; PROOF_BYTES] = raw;
        tmp[i] ^= 1 << usize::try_from(splitmix(&mut s) % 8).expect("bit");
        tmp[j] ^= 1 << usize::try_from(splitmix(&mut s) % 8).expect("bit");
        assert!(check(&tmp, &a, &y, t).is_err(), "pair survived at {i},{j}");
    }
}

// B3: round-block swap — RETIRED at TAU=1 (v4 cutover).
//
// The test swapped round 0 ↔ round 1 bodies to pin round-index challenge
// binding. With one round there is no second block to swap (the wire is
// `1 + ROUND`, not `1 + 2·ROUND`); the `round` absorb still exists in the
// transcript (always byte 0 — verified by construction, and any tamper
// with the single round body is covered by B1/B2/B4). Restored
// automatically if TAU ever exceeds 1 — search for this note.

/// B4: cross-proof splice — `t1_0` from a second proof (same `y`, other
/// salt) transplanted in must reject in both directions.
#[test]
fn b4_cross_proof_splice() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let (p1, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x33, CTX, &ENTROPY);
    let (p2, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x44, CTX, &ENTROPY);
    let (p1, p2): ([u8; PROOF_BYTES], [u8; PROOF_BYTES]) = (p1.to_bytes(), p2.to_bytes());
    assert_ne!(p1, p2);
    for (dst, src) in [(&p1, &p2), (&p2, &p1)] {
        let mut tmp: [u8; PROOF_BYTES] = *dst;
        tmp[1..=T1_DIGEST_BYTES].copy_from_slice(&src[1..=T1_DIGEST_BYTES]);
        assert!(check(&tmp, &a, &y, t).is_err(), "spliced digest accepted");
    }
}

/// B5: direct-grinding game — 20,000 fully random wire proofs (valid
/// version byte). Expectation: 0 accepts (each trial faces `2^-256`-scale
/// digest fixed-point odds — the v7 binding barrier, unchanged in v8;
/// knowledge soundness stays the `2^-85.1` forking argument). No reserved
/// regions exist to zero (trimmed cutover — the wire is exact; v8 removed
/// the pack block too, so every non-version byte feeds equations).
#[test]
fn b5_grinding_random_wire() {
    let (a, _w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let mut s: u64 = 0x9712;
    let mut accepts: u32 = 0;
    for _ in 0..20000 {
        let mut raw: [u8; PROOF_BYTES] = [0; PROOF_BYTES];
        for b in &mut raw {
            *b = u8::try_from(splitmix(&mut s) % 256).expect("byte");
        }
        raw[0] = PROOF_VERSION;
        if check(&raw, &a, &y, t).is_ok() {
            accepts += 1;
        }
    }
    assert_eq!(accepts, 0, "random forgery accepted!");
    eprintln!("B5 grinding: {accepts}/20000 accepts");
}

/// B6: 200-salt exhaustion census — honest proving exhausts at the analyzed
/// rate (TAU=1: per-salt = per-round ≈ 0.86 success → fail ≈ 0.14, expect
/// ≈ 29/200, σ ≈ 5). The band `[10, 70]` catches a broken sampler
/// (→ ~200) and a disabled rejection (→ ~0, which would be unsound,
/// not lucky).
#[test]
fn b6_census_200_salts() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let mut exhausted: u32 = 0;
    for i in 0..200u32 {
        let salt: [u8; 32] = full_salt(0xC0, i);
        match prove_ctx_hedged(&a, &w, &y, t, &salt, CTX, &ENTROPY) {
            Ok(p) => verify_ctx(&a, &y, t, &p, CTX).expect("honest verifies"),
            Err(Error::SamplingExhausted) => exhausted += 1,
            Err(e) => panic!("unexpected error: {e:?}"),
        }
    }
    assert!(
        (10..=70).contains(&exhausted),
        "exhausted {exhausted}/200, sampler suspect"
    );
    eprintln!("B6 census: exhausted {exhausted}/200");
}

/// B7: sparsity classes — zero witness (sparsest possible, valid statement)
/// and dense witness both prove at the analyzed rate; acceptance must not
/// depend on witness density (timing-channel R1 magnitude check).
#[test]
fn b7_sparsity_classes() {
    let a: MatrixA = derive_matrix(&[11; 32]).expect("matrix");
    let w0: [Poly; M_COLS] = [[0; 64]; M_COLS];
    let y0: Commitment = [[0; 64]; N_ROWS];
    assert!(sq_pq::prover::check_relation(&a, &w0, &y0, 0));
    let (wd, yd, td): ([Poly; M_COLS], Commitment, u32) = sample_witness_for(&a, &[22; 32]);
    for (w, y, t, tag) in [(w0, y0, 0, "sparse"), (wd, yd, td, "dense")] {
        let mut exhausted: u32 = 0;
        for i in 0..40u32 {
            let salt: [u8; 32] = full_salt(0xD0, i);
            match prove_ctx_hedged(&a, &w, &y, t, &salt, CTX, &ENTROPY) {
                Ok(p) => verify_ctx(&a, &y, t, &p, CTX).expect("verifies"),
                Err(Error::SamplingExhausted) => exhausted += 1,
                Err(e) => panic!("{tag}: unexpected {e:?}"),
            }
        }
        assert!(
            (1..=20).contains(&exhausted),
            "{tag}: exhausted {exhausted}/40"
        );
        eprintln!("B7 {tag}: exhausted {exhausted}/40");
    }
}

/// B8: mask diversity — two salts must differ in most `z` bytes (masks are
/// fresh uniform; identical responses would signal entropy failure).
#[test]
fn b8_mask_diversity() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let (p1, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x33, CTX, &ENTROPY);
    let (p2, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x44, CTX, &ENTROPY);
    let (p1, p2): ([u8; PROOF_BYTES], [u8; PROOF_BYTES]) = (p1.to_bytes(), p2.to_bytes());
    // Round-0 `z` region: body[digest..digest+Z_PACKED] → wire offset by 1.
    let z0: usize = 1 + T1_DIGEST_BYTES;
    let z1: usize = z0 + sq_pq::params::Z_PACKED_BYTES;
    let diff: usize = p1[z0..z1]
        .iter()
        .zip(p2[z0..z1].iter())
        .filter(|(x, y)| x != y)
        .count();
    assert!(
        diff > 512,
        "masks suspiciously similar ({diff}/1200 bytes differ)"
    );
    eprintln!("B8 mask diversity: {diff}/1200 z-bytes differ");
}

/// B9: decode edges — non-canonical `t1` digest bytes and salt-region
/// corruption must fail at parse/verify with the pinned kinds.
#[test]
fn b9_decode_edges() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let (p, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x33, CTX, &ENTROPY);
    let p: [u8; PROOF_BYTES] = p.to_bytes();
    // v7: digest bytes have no range check (any 32 B valid) — corrupting
    // them parses fine but fails the recompute check with
    // `VerificationFailed` (the v6 `t1 = Q` `MalformedEncoding` moved from
    // decode to the digest comparison; pinned here).
    let mut dbad: [u8; PROOF_BYTES] = p;
    dbad[1..5].copy_from_slice(&Q.to_le_bytes());
    assert_eq!(
        Proof::from_bytes(&dbad)
            .map(|pp| verify_ctx(&a, &y, t, &pp, CTX))
            .and_then(|r| r),
        Err(Error::VerificationFailed)
    );
    // v8: no pack block (SR-2/D16) — the bytes after `z` are the salt,
    // which is challenge-bound, not range-checked. Corrupting them fails
    // the recompute check with `VerificationFailed` (same kind as the
    // digest corruption above — the salt feeds derivation, not parsing).
    let mut ubad: [u8; PROOF_BYTES] = p;
    ubad[1 + PACK_OFF..1 + PACK_OFF + 4].copy_from_slice(&[0xFF; 4]);
    assert_eq!(
        Proof::from_bytes(&ubad)
            .map(|pp| verify_ctx(&a, &y, t, &pp, CTX))
            .and_then(|r| r),
        Err(Error::VerificationFailed)
    );
}

/// B10: framing lengths — 0, `PROOF_BYTES`−1, `PROOF_BYTES`+1, and an interior
/// wrong length rejected; exact `PROOF_BYTES` with valid content accepted.
#[test]
fn b10_framing_lengths() {
    let (a, w, y, t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let (p, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, t, 0x33, CTX, &ENTROPY);
    let raw: [u8; PROOF_BYTES] = p.to_bytes();
    assert!(Proof::from_slice(&[]).is_err());
    assert!(Proof::from_slice(&raw[..PROOF_BYTES - 1]).is_err());
    assert!(Proof::from_slice(&raw).is_ok());
    let mut long: Vec<u8> = raw.to_vec();
    long.push(0);
    assert!(Proof::from_slice(&long).is_err());
    assert!(Proof::from_slice(&[0u8; 2048]).is_err());
}

/// B11: API limits fail closed — oversize hash/XOF/transcript inputs.
#[test]
fn b11_api_limits() {
    // try_hash has no length cap (streaming root — the old 32 KiB cap
    // panicked validators on valid 3+3 transfers). Boundary determinism:
    assert!(sq_pq::hash::try_hash(&vec![0u8; 32769]).is_ok());
    assert_eq!(
        sq_pq::hash::try_hash(&vec![0u8; 32769]).expect("streams"),
        sq_pq::hash::try_hash(&vec![0u8; 32769]).expect("streams"),
    );
    let mut out: [u8; 2049] = [0; 2049];
    assert_eq!(
        sq_pq::hash::xof_into(b"x", 0, &mut out),
        Err(Error::InputTooLong)
    );
    let mut tr: Transcript = Transcript::new(b"t");
    assert_eq!(tr.absorb(&[0u8; 65], b"x"), Err(Error::TranscriptError));
    assert_eq!(tr.absorb(b"x", &[0u8; 4097]), Err(Error::TranscriptError));
}

/// B12: matrix seeds — all-zero and all-FF seeds derive fine,
/// deterministically, fully reduced, and distinctly.
#[test]
fn b12_matrix_seed_edges() {
    let z1 = derive_matrix(&[0; 32]).expect("zero seed");
    let z2 = derive_matrix(&[0; 32]).expect("zero seed");
    let f = derive_matrix(&[0xFF; 32]).expect("ff seed");
    assert_eq!(z1, z2);
    assert_ne!(z1, f);
    for m in [&z1, &f] {
        for row in m {
            for poly in row {
                for c in poly {
                    assert!(*c < Q);
                }
            }
        }
    }
}

/// B13: transcript framing — ("ab","c") vs ("a","bc") diverge; domain tags
/// separate identical inputs.
#[test]
fn b13_transcript_framing() {
    let mut a1: Transcript = Transcript::new(b"t");
    let mut a2: Transcript = Transcript::new(b"t");
    a1.absorb(b"ab", b"c").expect("absorb");
    a2.absorb(b"a", b"bc").expect("absorb");
    assert_ne!(a1.state(), a2.state());
    let mut t1: Transcript = Transcript::new(b"t");
    let mut t2: Transcript = Transcript::new(b"t");
    t1.absorb(b"x", b"data").expect("absorb");
    t2.absorb(b"x", b"data").expect("absorb");
    let mut o1: [u8; 32] = [0; 32];
    let mut o2: [u8; 32] = [0; 32];
    t1.squeeze(0x50, &mut o1).expect("squeeze");
    t2.squeeze(0x42, &mut o2).expect("squeeze");
    assert_ne!(o1, o2);
}

/// B14: zero witness edge — `(w=0, y=0, t=0)` is a valid statement and
/// proves/verifies (masks still diversify).
#[test]
fn b14_zero_witness() {
    let (a, _w, _y, _t): (MatrixA, [Poly; M_COLS], Commitment, u32) = setup();
    let w: [Poly; M_COLS] = [[0; 64]; M_COLS];
    let y: Commitment = [[0; 64]; N_ROWS];
    let (p1, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, 0, 0x01, CTX, &ENTROPY);
    let (p2, _): (Proof, [u8; 32]) = prove_ctx_hedged_ok(&a, &w, &y, 0, 0x02, CTX, &ENTROPY);
    verify_ctx(&a, &y, 0, &p1, CTX).expect("verify");
    verify_ctx(&a, &y, 0, &p2, CTX).expect("verify");
    assert_ne!(p1.to_bytes(), p2.to_bytes());
}
