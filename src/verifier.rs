// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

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

use crate::commit::{commit_precomputed, prepare_matrix, Commitment, MatrixA, PreparedMatrix};
use crate::error::{Error, Result};
use crate::params::{M_COLS, N_ROWS, PROOF_VERSION, RESP_BOUND, TAU};
use crate::proof::{decode_z_packed, round_off, Proof, CHAL_OFF};
use crate::prover::{
    centered, expand_challenge, round_challenge, round_challenge_bin, round_challenge_ctx, Publics,
};
use crate::ring::{poly_mul_nwc_sparse, sub_mod, Poly, NCOEFFS};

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
    verify_path(&prepare_matrix(a), y, t, proof, None, false)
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
    prep: &PreparedMatrix,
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
    // Prepared context: `A`'s transform + digest are caller-cached
    // (unprepared entry points build them on the fly).
    let pubs: Publics = crate::prover::publics_from_a_digest(&prep.a_digest, y);
    let antt: &[[[u32; NCOEFFS]; M_COLS]; N_ROWS] = &prep.antt;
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
        verify_round(antt, &inp)?;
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
    verify_path(&prepare_matrix(a), y, t, proof, Some(ctx), false)
}

/// [`verify_ctx`] with a precomputed [`PreparedMatrix`].
///
/// For validators verifying many proofs under one `A`: removes the
/// per-call matrix transform + digest (~86 µs release, measured).
/// Accepts exactly the same proofs as [`verify_ctx`].
///
/// # Errors
/// * [`Error::MalformedEncoding`] on version/coefficient/reserved failure.
/// * [`Error::VerificationFailed`] on equation, bound, or context mismatch.
/// * [`Error::TranscriptError`] if `ctx.len() > 2048`.
pub fn verify_ctx_prepared(
    prep: &PreparedMatrix,
    y: &Commitment,
    t: u32,
    proof: &Proof,
    ctx: &[u8],
) -> Result<()> {
    if ctx.len() > 2048 {
        return Err(Error::TranscriptError);
    }
    verify_path(prep, y, t, proof, Some(ctx), false)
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
    verify_path(&prepare_matrix(a), y, 0, proof, None, true)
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
    verify_path(&prepare_matrix(a), y, 0, proof, Some(ctx), true)
}

/// [`verify_bin_ctx`] with a precomputed [`PreparedMatrix`] (same
/// contract and accepted proofs; see [`verify_ctx_prepared`]).
///
/// # Errors
/// * [`Error::MalformedEncoding`] on version/coefficient/reserved failure.
/// * [`Error::VerificationFailed`] on equation, bound, or context mismatch.
/// * [`Error::TranscriptError`] if `ctx.len() > 2048`.
pub fn verify_bin_ctx_prepared(
    prep: &PreparedMatrix,
    y: &Commitment,
    proof: &Proof,
    ctx: &[u8],
) -> Result<()> {
    if ctx.len() > 2048 {
        return Err(Error::TranscriptError);
    }
    verify_path(prep, y, 0, proof, Some(ctx), true)
}

/// One item in a same-matrix verification batch.
///
/// All items in a batch share the same `A` (the prepared context);
/// statements, proofs, and contexts may differ.
#[derive(Debug, Clone, Copy)]
pub struct BatchItem<'a> {
    /// Commitment `y` of this item's statement.
    pub y: &'a Commitment,
    /// Packing scalar `t` (transcript-bound).
    pub t: u32,
    /// Proof bytes.
    pub proof: &'a Proof,
    /// Chain context (must match the proof's).
    pub ctx: &'a [u8],
}

/// Verify a batch of context-bound proofs under one matrix.
///
/// Preprocesses `A` ONCE for the whole batch (the per-call transform +
/// digest would otherwise be paid per proof) and verifies in order.
/// Fails fast on the first invalid item (validate-then-accept callers get
/// the same verdict as verifying items one by one).
///
/// # Errors
/// * The first item's error, exactly as [`verify_ctx_prepared`] reports it.
pub fn verify_ctx_batch(a: &MatrixA, items: &[BatchItem<'_>]) -> Result<()> {
    let prep: PreparedMatrix = prepare_matrix(a);
    verify_ctx_batch_prepared(&prep, items)
}

/// [`verify_ctx_batch`] with a precomputed [`PreparedMatrix`].
///
/// # Errors
/// * The first item's error, exactly as [`verify_ctx_prepared`] reports it.
pub fn verify_ctx_batch_prepared(prep: &PreparedMatrix, items: &[BatchItem<'_>]) -> Result<()> {
    for item in items {
        verify_ctx_prepared(prep, item.y, item.t, item.proof, item.ctx)?;
    }
    Ok(())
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
    // `c` is sparse ternary (weight 26): the row products are signed
    // rotation sums (no NTT; measured faster than transform hoisting).
    // Recompute `t1' = A·z − c⋆y` per row (fast NTT path with hoisted
    // matrix; equivalence proven by `commit_fast_matches_naive`) and
    // check its digest against the proof's. This REPLACES the v6 equation
    // check (tautological under recompute) — the binding is the 256-bit
    // fixed point, not the linear equation (see `0l0_chain/v7-digests.md`).
    let az: Commitment = commit_precomputed(antt, &z);
    let mut t1p: Commitment = [[0; NCOEFFS]; N_ROWS];
    for r in 0..N_ROWS {
        let cy: Poly = poly_mul_nwc_sparse(&c, &inp.y[r]);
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

    use super::{verify_ctx, verify_ctx_batch, verify_ctx_batch_prepared, BatchItem};
    use crate::commit::{derive_matrix, Commitment, MatrixA};
    use crate::prover::{prove_ctx_hedged, sample_witness_for};
    use crate::ring::Poly;

    const CTX: &[u8] = b"batch-ctx";
    const ENTROPY: [u8; 32] = [0x5B; 32];

    fn proofs(
        n: u32,
    ) -> (
        MatrixA,
        [Poly; 10],
        Commitment,
        u32,
        Vec<crate::proof::Proof>,
    ) {
        let a: MatrixA = derive_matrix(&[11; 32]).expect("matrix");
        let (w, y, t): ([Poly; 10], Commitment, u32) = sample_witness_for(&a, &[22; 32]);
        let mut out: Vec<crate::proof::Proof> = Vec::new();
        for i in 0..n {
            let mut salt: [u8; 32] = [0x91; 32];
            salt[..4].copy_from_slice(&i.to_le_bytes());
            let mut made: Option<crate::proof::Proof> = None;
            for k in 0..100u32 {
                let mut s: [u8; 32] = salt;
                s[..4].copy_from_slice(&(i * 1000 + k).to_le_bytes());
                if let Ok(p) = prove_ctx_hedged(&a, &w, &y, t, &s, CTX, &ENTROPY) {
                    made = Some(p);
                    break;
                }
            }
            out.push(made.expect("working salt"));
        }
        (a, w, y, t, out)
    }

    /// Batch verification accepts a valid set with per-item contexts and
    /// matches the one-by-one verdict; tampering any item fails the batch.
    #[test]
    fn batch_matches_individual_verdicts() {
        let (a, _w, y, t, ps) = proofs(3);
        let items: Vec<BatchItem<'_>> = ps
            .iter()
            .map(|p| BatchItem {
                y: &y,
                t,
                proof: p,
                ctx: CTX,
            })
            .collect();
        verify_ctx_batch(&a, &items).expect("batch accepts");
        let prep = crate::commit::prepare_matrix(&a);
        verify_ctx_batch_prepared(&prep, &items).expect("prepared batch accepts");
        for p in &ps {
            verify_ctx(&a, &y, t, p, CTX).expect("individual accepts");
        }
        // Empty batch is vacuously valid.
        verify_ctx_batch(&a, &[]).expect("empty batch");
        // Tampering any single item rejects the whole batch.
        for idx in 0..ps.len() {
            let mut bad = ps[idx];
            bad.body[40] ^= 1;
            let items_bad: Vec<BatchItem<'_>> = ps
                .iter()
                .enumerate()
                .map(|(i, p)| BatchItem {
                    y: &y,
                    t,
                    proof: if i == idx { &bad } else { p },
                    ctx: CTX,
                })
                .collect();
            assert!(
                verify_ctx_batch(&a, &items_bad).is_err(),
                "tampered item {idx} must reject the batch"
            );
        }
    }
}
