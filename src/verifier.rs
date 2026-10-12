// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE.

//! Verifier: digest-bound linear equations + response bounds + transcript.
//!
//! Per round `j`, with challenge `c_j` re-derived from the transcript over
//! the proof's own digest `d_j` plus all public inputs (including the
//! packing scalar `t`), checks:
//! 1. `H(A·z_j − c_j⋆y) = d_j` (v7: recompute-`t1`, don't send — the
//!    digest check REPLACES the `A·z = t1 + c⋆y` equation, which holds by
//!    construction under recompute; see `0l0_chain/v7-digests.md`).
//! 2. `‖z_j‖_∞ ≤ RESP_BOUND` (centered).
//! 3. Decoding canonicality (packed-word ranges; digests need none).
//!
//! v8: NO packing scalars on the wire (SR-2/D16 — `u` leaked an exact
//! witness equation per proof). Forgery without a satisfying witness must
//! produce a 256-bit digest fixed point per attempt (ROM); knowledge
//! soundness is the unchanged `2^-85.1` forking argument.

use crate::commit::{commit_precomputed, twisted_ntt_matrix, Commitment, MatrixA};
use crate::error::{Error, Result};
use crate::params::{M_COLS, N_ROWS, PROOF_VERSION, RESP_BOUND, TAU};
use crate::proof::{decode_z_packed, round_off, Proof, CHAL_OFF};
use crate::prover::{
    centered, digest_publics, expand_challenge, round_challenge, round_challenge_bin,
    round_challenge_ctx, Publics,
};
use crate::ring::{poly_mul_nwc, sub_mod, Poly, NCOEFFS};

/// Verify `proof` against `(a, y, t)`.
///
/// `t` is transcript-bound: it feeds every round challenge, so a proof
/// crafted for another `t` fails the linear equations under the recomputed
/// challenges. Exact packing sufficiency is the documented follow-up.
///
/// Legacy path (no context): kept byte-stable for the Python differential.
/// Gated behind `legacy` (WS3.4/D18) — deployments MUST use [`verify_ctx`].
///
/// # Errors
/// * [`Error::MalformedEncoding`] on version/coefficient/reserved failure.
/// * [`Error::VerificationFailed`] on any equation, bound, or challenge mismatch.
#[cfg(feature = "legacy")]
pub fn verify(a: &MatrixA, y: &Commitment, t: u32, proof: &Proof) -> Result<()> {
    verify_path(a, y, t, proof, None, false)
}

/// Verify a context-bound proof (Phase 1.7) against `(a, y, t, ctx)`.
///
/// Recomputes challenges under the `R*-ctx` domain with `ctx` absorbed:
/// accepts iff the proof was made for exactly this `ctx` (same `salt` is
/// read from the proof body, as in the legacy path). Legacy proofs always
/// fail here and ctx proofs always fail under [`verify`] — domain
/// separation is total, so no downgrade path exists.
///
/// # Errors
/// * [`Error::MalformedEncoding`] on version/coefficient/reserved failure.
/// * [`Error::VerificationFailed`] on equation, bound, or context mismatch.
/// * [`Error::TranscriptError`] if `ctx.len() > 2048`.
fn verify_path(
    a: &MatrixA,
    y: &Commitment,
    t: u32,
    proof: &Proof,
    ctx: Option<&[u8]>,
    bin: bool,
) -> Result<()> {
    if proof.version != PROOF_VERSION {
        return Err(Error::MalformedEncoding);
    }
    // v8: no pack block exists (SR-2/D16) — the salt immediately follows
    // the last round. No reserved tails exist to check (v6/v4 cutover
    // removed them; the wire is exact).
    let mut salt: [u8; 32] = [0; 32];
    salt.copy_from_slice(&proof.body[CHAL_OFF..CHAL_OFF + 32]);
    // Hoisted public transcript material + twisted-NTT matrix (hashed and
    // transformed once per call, not per round).
    let pubs: Publics = digest_publics(a, y);
    let antt: [[[u32; NCOEFFS]; M_COLS]; N_ROWS] = twisted_ntt_matrix(a);
    for j in 0..TAU {
        let inp: VerifyRound<'_> = VerifyRound {
            pubs: &pubs,
            y,
            t,
            salt: &salt,
            round: j,
            proof,
            ctx,
            bin,
        };
        verify_round(&antt, &inp)?;
    }
    Ok(())
}

/// Verify a context-bound proof (Phase 1.7 entry point).
///
/// See `verify_path`: `ctx` must equal the context the proof was made
/// for, byte for byte.
///
/// # Errors
/// * [`Error::MalformedEncoding`] on version/coefficient/reserved failure.
/// * [`Error::VerificationFailed`] on equation, bound, or context mismatch.
/// * [`Error::TranscriptError`] if `ctx.len() > 2048`.
pub fn verify_ctx(a: &MatrixA, y: &Commitment, t: u32, proof: &Proof, ctx: &[u8]) -> Result<()> {
    if ctx.len() > 2048 {
        return Err(Error::TranscriptError);
    }
    verify_path(a, y, t, proof, Some(ctx), false)
}

/// Verify an `R_bin` proof (binary witness) against `(a, y)`.
///
/// Legacy path (no context): kept byte-stable for the Python differential.
/// Gated behind `legacy` (WS3.4/D18) — deployments MUST use
/// [`verify_bin_ctx`].
///
/// Same wire format as the legacy verifier, dedicated challenge domain:
/// accepts iff the proof was made for exactly `(a, y)`.
/// `R*` proofs always fail here and `R_bin` proofs always fail under
/// the legacy/`ctx` `R*` entry points — domain separation is total.
///
/// # Errors
/// * [`Error::MalformedEncoding`] on version/coefficient/reserved failure.
/// * [`Error::VerificationFailed`] on any equation, bound, or challenge mismatch.
#[cfg(feature = "legacy")]
pub fn verify_bin(a: &MatrixA, y: &Commitment, proof: &Proof) -> Result<()> {
    verify_path(a, y, 0, proof, None, true)
}

/// Verify a context-bound `R_bin` proof against `(a, y, ctx)`.
///
/// See the legacy `verify_bin` path: `ctx` must equal the context the
/// proof was made for.
///
/// # Errors
/// * [`Error::MalformedEncoding`] on version/coefficient/reserved failure.
/// * [`Error::VerificationFailed`] on equation, bound, or context mismatch.
/// * [`Error::TranscriptError`] if `ctx.len() > 2048`.
pub fn verify_bin_ctx(a: &MatrixA, y: &Commitment, proof: &Proof, ctx: &[u8]) -> Result<()> {
    if ctx.len() > 2048 {
        return Err(Error::TranscriptError);
    }
    verify_path(a, y, 0, proof, Some(ctx), true)
}

/// Per-round verifier inputs, bundled so [`verify_round`] stays under the
/// argument-count lint (plain references, no logic).
struct VerifyRound<'a> {
    pubs: &'a Publics,
    y: &'a Commitment,
    t: u32,
    salt: &'a [u8; 32],
    round: usize,
    proof: &'a Proof,
    ctx: Option<&'a [u8]>,
    /// `R_bin` path: challenge via [`round_challenge_bin`], no `t`.
    bin: bool,
}

/// One round: decode → challenge → digest-bound equation → bounds.
fn verify_round(antt: &[[[u32; NCOEFFS]; M_COLS]; N_ROWS], inp: &VerifyRound<'_>) -> Result<()> {
    let base: usize = round_off(inp.round);
    // Round digest (any 32 B valid — no canonicality trap).
    let mut digest: [u8; 32] = [0; 32];
    digest.copy_from_slice(&inp.proof.body[base..base + crate::params::T1_DIGEST_BYTES]);
    // Decode `z` (packed, range-checked: canonicality + bound together).
    let zb: usize = base + crate::params::T1_DIGEST_BYTES;
    let z: [Poly; M_COLS] =
        decode_z_packed(&inp.proof.body[zb..zb + crate::params::Z_PACKED_BYTES])?;
    // Re-derive the challenge from the proof's own digest (plus `t`,
    // plus `ctx` on the context-bound path).
    let c_seed: [u8; 32] = if inp.bin {
        round_challenge_bin(inp.pubs, inp.salt, inp.round, &digest, inp.ctx)
            .map_err(|_| Error::VerificationFailed)?
    } else {
        match inp.ctx {
            Some(c) => round_challenge_ctx(inp.pubs, inp.t, inp.salt, inp.round, &digest, c)
                .map_err(|_| Error::VerificationFailed)?,
            None => round_challenge(inp.pubs, inp.t, inp.salt, inp.round, &digest)
                .map_err(|_| Error::VerificationFailed)?,
        }
    };
    let c: Poly = expand_challenge(&c_seed);
    // Recompute `t1' = A·z − c⋆y` per row (fast NTT path with hoisted
    // matrix; equivalence proven by `commit_fast_matches_naive`) and
    // check its digest against the proof's. This REPLACES the v6 equation
    // check (tautological under recompute) — the binding is the 256-bit
    // fixed point, not the linear equation (see `0l0_chain/v7-digests.md`).
    let az: Commitment = commit_precomputed(antt, &z);
    let mut t1p: Commitment = [[0; NCOEFFS]; N_ROWS];
    for r in 0..N_ROWS {
        let cy: Poly = poly_mul_nwc(&c, &inp.y[r]);
        for k in 0..NCOEFFS {
            t1p[r][k] = sub_mod(az[r][k], cy[k]);
        }
    }
    if crate::prover::t1_digest(&t1p) != digest {
        return Err(Error::VerificationFailed);
    }
    // Response bound (centered).
    let bound: i64 = i64::from(RESP_BOUND);
    for poly in &z {
        for coeff in poly {
            let v: i64 = centered(*coeff);
            if v < -bound || v > bound {
                return Err(Error::VerificationFailed);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::missing_panics_doc)]
mod tests {
    // v8 retired the P8 packing-scalar gap demonstration with the `u`
    // removal itself (SR-2/D16): there is no packing scalar left to bias.
    // The retired OLS exhibit (640/640 coordinates from 1000 proofs) is
    // recorded in `docs/redteam-log.md`; the wire-absence pin lives in
    // `prover::tests::v8_wire_has_no_pack_block`.
}
