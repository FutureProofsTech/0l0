// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! Real `R_mixed` prover/verifier for `0l0_chain` transfers.
//!
//! [`MixedProver`] / [`MixedVerifier`] implement the [`crate::proof`]
//! traits with genuine zero-knowledge proofs (`sq_pq::mixed`): no opening
//! material leaves the prover — proof bytes are opaque `R_mixed` bodies.
//!
//! Statement wiring (frozen v1):
//! - input: witness `(bits, amount-elem, sk, rcv, ρm)` for
//!   `(cv, cm, pk, n)` under the chain NUMS matrices; the tx MUST carry
//!   `pk` (public claimed address — `relation.md` §5 `pk_in`) and the
//!   nullifier `n`, both bound by the proof.
//! - output: witness `(bits, amount-elem, rcv, ρm)` for `(cv, cm, recipient)`.
//! - `ctx = cid ‖ proto ‖ htx` binds every proof to its chain and tx body
//!   (cross-chain / cross-tx replay fails verification).
//! - salts are `H(ctx ‖ tag ‖ cv ‖ cm)` (deterministic per note body —
//!   test-stable); mask bases additionally bind the witness, the full
//!   statement, `ctx`, the salt, and per-proof `chain_entropy` (hedged
//!   deployment path — re-proofs of the same body at different times use
//!   different masks).
//!
//! Randomness MUST be ternary for the real prover (the relation enforces
//! `‖rv‖∞ ≤ 1`, `‖ρm‖∞ ≤ 1`; use
//! [`crate::commitments::sample_note_rand`]). Wide randomness fails closed
//! with [`RealError::Relation`].
//!
//! Rejection sampling needs caller salt-search: at `TAU = 1` one salt is
//! one round, proving w.p. ≈ 0.21 (input) / ≈ 0.33 (output) — the amount
//! block alone accepts only ≈ 0.37 of attempts (64 coeffs at width
//! `2·M_RESP_A+1` over `2·M_MASK_A+1`; see
//! `sq_pq::mixed::M_SAMPLING_RETRIES`). Both prove paths therefore search
//! up to [`SALT_SEARCH`] transcript-bound salts and return the first
//! success (miss w.p. ≈ 2e-7 input / ≈ 1e-11 output at 64 — then the
//! caller retries tx assembly with fresh note randomness). Search is
//! prover-local and affects neither soundness (every salt is
//! challenge-bound) nor ZK.

use sq_pq::commit::Commitment;
use sq_pq::error::Error as SqError;
use sq_pq::hash::hash;
use sq_pq::mixed::{
    prepare_mixed_in, prepare_mixed_out, prove_mixed_in_hedged_prepared,
    prove_mixed_out_hedged_prepared, verify_mixed_in_prepared, verify_mixed_out_prepared,
    MixedMatsIn, MixedMatsOut, MixedProofIn, MixedProofOut, MixedStmtIn, MixedStmtOut,
    MixedWitnessIn, MixedWitnessOut, PreparedMixedIn, PreparedMixedOut,
};
use sq_pq::ring::Poly;

use crate::commitments::{
    addr_link_matrix, commit_note, commit_value, decompose_amount, note_matrix, value_matrix,
};
use crate::keys::{addr_matrix, address_of, Address, SpendKey};
use crate::nullifier::{nullifier, serial_matrix};
use crate::proof::{
    InputRandomness, InputStatement, OutputRandomness, OutputStatement, TransferProver,
    TransferVerifier,
};
use crate::v8_tx::ctx_chain_id;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

/// Prover-side salt-search budget (see module docs).
pub const SALT_SEARCH: u8 = 64;

/// Real-prover failures (fail-closed; no secrets in any variant).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RealError {
    /// Public statement and secret openings disagree (recomputed
    /// commitments / address / nullifier / bits differ — caller bug or
    /// tampered statement; nothing is proved).
    StatementMismatch,
    /// Relation unsatisfied (non-ternary randomness/key, bad amount
    /// encoding — the proof was refused before any bytes were emitted).
    Relation,
    /// Honest proving failed (rejection-sampling retry budget exhausted
    /// for the derived salt — retry the tx assembly with fresh note
    /// randomness; verifiers never see this).
    Proving,
    /// Proof bytes malformed (wrong length or version).
    MalformedProof,
    /// Proof rejected by `R_mixed` verification (wrong statement, ctx, or
    /// a forged/mutated body).
    RejectedProof,
    /// Chain matrices failed to derive (unreachable for the frozen sizes;
    /// fail closed, never panic).
    ChainMatrix,
}

impl core::fmt::Display for RealError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Chain input-note equation matrices (NUMS — same seeds as the statement
/// layer, so `commit_value`/`commit_note`/addresses/serials verify as-is).
///
/// # Errors
/// * [`RealError::ChainMatrix`] if the chain-bound serial matrix fails to
///   derive (unreachable sizes).
pub fn mixed_mats_in(chain_id: &[u8]) -> Result<MixedMatsIn, RealError> {
    Ok(MixedMatsIn {
        a_v: value_matrix(),
        a_m: note_matrix(),
        a_pk: addr_link_matrix(),
        a_p: addr_matrix(),
        a_n: serial_matrix(chain_id).map_err(|_| RealError::ChainMatrix)?,
    })
}

/// Chain output-note equation matrices.
#[must_use]
pub fn mixed_mats_out() -> MixedMatsOut {
    MixedMatsOut {
        a_v: value_matrix(),
        a_m: note_matrix(),
        a_pk: addr_link_matrix(),
    }
}

/// Deterministic proof salt: `H(ctx ‖ tag ‖ cv ‖ cm)`.
fn prove_salt(tag: u8, ctx: &[u8], cv: &Commitment, cm: &Commitment) -> [u8; 32] {
    let mut v: Vec<u8> = Vec::with_capacity(ctx.len() + 1 + 4608);
    v.extend_from_slice(ctx);
    v.push(tag);
    for poly in cv.iter().chain(cm.iter()) {
        for c in poly {
            v.extend_from_slice(&c.to_le_bytes());
        }
    }
    hash(&v)
}

/// Per-proof hedging entropy (D19): `H(tag ‖ nonce ‖ ctx ‖ wall-clock)`.
///
/// The hedge already binds witness + statement + `ctx` + salt, so
/// theft-prevention is deterministic; the clock adds cross-run freshness
/// so identical note bodies re-proven at different times use different
/// masks (unlinkability defense in depth). Clock failure degrades to
/// deterministic-per-body hedging — still safe and structurally nonzero
/// (the all-zero refusal only triggers on exact `[0; 32]`).
fn chain_entropy(tag: u8, nonce: u8, ctx: &[u8]) -> [u8; 32] {
    let nanos: u128 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0x5EED, |d| d.as_nanos());
    let mut v: Vec<u8> = Vec::with_capacity(32 + ctx.len());
    v.extend_from_slice(b"0l0-chain/entropy/v0");
    v.push(tag);
    v.push(nonce);
    v.extend_from_slice(ctx);
    v.extend_from_slice(&nanos.to_le_bytes());
    hash(&v)
}

/// Amount element: `[a, 0, …, 0]` (constant `< 2^20`, rest zero).
const fn amount_elem(a: u32) -> Poly {
    let mut e: Poly = [0; sq_pq::ring::NCOEFFS];
    e[0] = a;
    e
}

/// Real `R_mixed` transfer prover (opaque ZK bytes, no openings inside).
#[derive(Debug, Default, Clone, Copy)]
pub struct MixedProver;

impl TransferProver for MixedProver {
    type Error = RealError;
    fn prove_input(
        &self,
        stmt: &InputStatement,
        sk: &SpendKey,
        openings: &InputRandomness,
        ctx: &[u8],
    ) -> Result<Vec<u8>, RealError> {
        // Chain-bound serials: short `ctx` is a caller bug — fail closed.
        let cid: [u8; 32] = ctx_chain_id(ctx).ok_or(RealError::Relation)?;
        let bits: [u32; 64] = decompose_amount(stmt.amount).map_err(|_| RealError::Relation)?;
        if openings.bits != bits {
            return Err(RealError::StatementMismatch);
        }
        let pk: Address = address_of(sk).map_err(|_| RealError::Relation)?;
        if pk != stmt.pk {
            return Err(RealError::StatementMismatch);
        }
        let serial = nullifier(sk, &cid).map_err(|_| RealError::Relation)?;
        if serial != stmt.nullifier {
            return Err(RealError::StatementMismatch);
        }
        if commit_value(stmt.amount, &openings.rcv).map_err(|_| RealError::Relation)? != stmt.cv {
            return Err(RealError::StatementMismatch);
        }
        if commit_note(stmt.amount, &pk, &openings.rhom).map_err(|_| RealError::Relation)?
            != stmt.cm
        {
            return Err(RealError::StatementMismatch);
        }
        let witness: MixedWitnessIn = MixedWitnessIn {
            b: bits,
            a: amount_elem(stmt.amount),
            sk: sk.0,
            rv: openings.rcv,
            rm: openings.rhom,
        };
        let statement: MixedStmtIn = MixedStmtIn {
            cv: stmt.cv,
            cm: stmt.cm,
            pk: pk.0,
            n: serial.0,
        };
        // Prepared context (cached per chain): matrices are public
        // constants; the prepared path also runs the relation gate.
        let prep: Arc<PreparedMixedIn> = prepared_in(&cid)?;
        let base: [u8; 32] = prove_salt(0xA1, ctx, &stmt.cv, &stmt.cm);
        for nonce in 0..SALT_SEARCH {
            let mut salt_input: [u8; 33] = [0; 33];
            salt_input[..32].copy_from_slice(&base);
            salt_input[32] = nonce;
            let salt: [u8; 32] = hash(&salt_input);
            let entropy: [u8; 32] = chain_entropy(0xA1, nonce, ctx);
            match prove_mixed_in_hedged_prepared(&prep, &witness, &statement, &salt, ctx, &entropy)
            {
                Ok(proof) => return Ok(proof.to_bytes().to_vec()),
                Err(SqError::SamplingExhausted) => {}
                Err(SqError::UnsatisfiedRelation) => return Err(RealError::Relation),
                Err(_) => return Err(RealError::Proving),
            }
        }
        Err(RealError::Proving)
    }

    fn prove_output(
        &self,
        stmt: &OutputStatement,
        openings: &OutputRandomness,
        ctx: &[u8],
    ) -> Result<Vec<u8>, RealError> {
        let bits: [u32; 64] = decompose_amount(stmt.amount).map_err(|_| RealError::Relation)?;
        if openings.bits != bits {
            return Err(RealError::StatementMismatch);
        }
        if commit_value(stmt.amount, &openings.rcv).map_err(|_| RealError::Relation)? != stmt.cv {
            return Err(RealError::StatementMismatch);
        }
        if commit_note(stmt.amount, &stmt.recipient, &openings.rhom)
            .map_err(|_| RealError::Relation)?
            != stmt.cm
        {
            return Err(RealError::StatementMismatch);
        }
        let witness: MixedWitnessOut = MixedWitnessOut {
            b: bits,
            a: amount_elem(stmt.amount),
            rv: openings.rcv,
            rm: openings.rhom,
        };
        let statement: MixedStmtOut = MixedStmtOut {
            cv: stmt.cv,
            cm: stmt.cm,
            recipient: stmt.recipient.0,
        };
        // Prepared context (chain-independent, cached).
        let prep: Arc<PreparedMixedOut> = prepared_out();
        let base: [u8; 32] = prove_salt(0xA2, ctx, &stmt.cv, &stmt.cm);
        for nonce in 0..SALT_SEARCH {
            let mut salt_input: [u8; 33] = [0; 33];
            salt_input[..32].copy_from_slice(&base);
            salt_input[32] = nonce;
            let salt: [u8; 32] = hash(&salt_input);
            let entropy: [u8; 32] = chain_entropy(0xA2, nonce, ctx);
            match prove_mixed_out_hedged_prepared(&prep, &witness, &statement, &salt, ctx, &entropy)
            {
                Ok(proof) => return Ok(proof.to_bytes().to_vec()),
                Err(SqError::SamplingExhausted) => {}
                Err(SqError::UnsatisfiedRelation) => return Err(RealError::Relation),
                Err(_) => return Err(RealError::Proving),
            }
        }
        Err(RealError::Proving)
    }
}

/// Prepared-matrix cache (bounded): deriving/hashing the five chain
/// matrices per verify call was measured ~265 µs of pure repetition
/// (the matrices are public NUMS/chain-bound constants).
const PREP_CACHE_MAX: usize = 8;

fn prepared_in(chain_id: &[u8]) -> Result<Arc<PreparedMixedIn>, RealError> {
    static CACHE: OnceLock<Mutex<HashMap<Vec<u8>, Arc<PreparedMixedIn>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(g) = cache.lock() {
        if let Some(hit) = g.get(chain_id) {
            return Ok(Arc::clone(hit));
        }
    }
    let mats: MixedMatsIn = mixed_mats_in(chain_id)?;
    let prep: Arc<PreparedMixedIn> = Arc::new(prepare_mixed_in(&mats));
    if let Ok(mut g) = cache.lock() {
        if g.len() >= PREP_CACHE_MAX {
            g.clear();
        }
        g.insert(chain_id.to_vec(), Arc::clone(&prep));
    }
    Ok(prep)
}

fn prepared_out() -> Arc<PreparedMixedOut> {
    static CACHE: OnceLock<Arc<PreparedMixedOut>> = OnceLock::new();
    if let Some(hit) = CACHE.get() {
        return Arc::clone(hit);
    }
    // `mixed_mats_out` is chain-independent (public constants only).
    let prep: Arc<PreparedMixedOut> = Arc::new(prepare_mixed_out(&mixed_mats_out()));
    let _ = CACHE.set(Arc::clone(&prep));
    prep
}

/// Real `R_mixed` transfer verifier (checks opaque bytes, learns nothing).
#[derive(Debug, Default, Clone, Copy)]
pub struct MixedVerifier;

impl TransferVerifier for MixedVerifier {
    type Error = RealError;
    fn verify_input(
        &self,
        stmt: &InputStatement,
        proof: &[u8],
        ctx: &[u8],
    ) -> Result<(), RealError> {
        // Chain-bound serials: short `ctx` is a caller bug — fail closed.
        let cid: [u8; 32] = ctx_chain_id(ctx).ok_or(RealError::Relation)?;
        let p: MixedProofIn =
            MixedProofIn::from_slice(proof).map_err(|_| RealError::MalformedProof)?;
        let s: MixedStmtIn = MixedStmtIn {
            cv: stmt.cv,
            cm: stmt.cm,
            pk: stmt.pk.0,
            n: stmt.nullifier.0,
        };
        let prep: Arc<PreparedMixedIn> = prepared_in(&cid)?;
        verify_mixed_in_prepared(&prep, &s, &p, Some(ctx)).map_err(|_| RealError::RejectedProof)
    }

    fn verify_output(
        &self,
        stmt: &OutputStatement,
        proof: &[u8],
        ctx: &[u8],
    ) -> Result<(), RealError> {
        let p: MixedProofOut =
            MixedProofOut::from_slice(proof).map_err(|_| RealError::MalformedProof)?;
        let s: MixedStmtOut = MixedStmtOut {
            cv: stmt.cv,
            cm: stmt.cm,
            recipient: stmt.recipient.0,
        };
        let prep: Arc<PreparedMixedOut> = prepared_out();
        verify_mixed_out_prepared(&prep, &s, &p, Some(ctx)).map_err(|_| RealError::RejectedProof)
    }
}
