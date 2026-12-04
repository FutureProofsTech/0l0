// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! Proof interface for `0l0_chain` transfers (STABLE — `R_mixed` fills it).
//!
//! The zero-knowledge protocol is NOT implemented in this crate (that is the
//! `R_mixed` work package: `../0l0_chain/gadgets.md`). These traits pin
//! the exact statements every input/output proof must establish, so the
//! validator pipeline ([`crate::v8_tx`]) is complete and tested TODAY against
//! a tests-only oracle (see `tests/pipeline.rs`), and real provers drop in
//! without changing a line of consensus code.
//!
//! Proof bytes are OPAQUE to validators (`Vec<u8>`): only the relation
//! witnesses below give them meaning.

use sq_pq::commit::Commitment;

use crate::keys::{Address, SpendKey};
use crate::nullifier::Serial;

/// What an input-note proof establishes (relation `0l0_chain`, §5.1–5.5).
#[derive(Debug, Clone)]
pub struct InputStatement {
    /// Value commitment of the spent note.
    pub cv: Commitment,
    /// Note commitment of the spent note.
    pub cm: Commitment,
    /// Claimed owner address (public — bound inside the proof via the
    /// address-link equation; `relation.md` §5 `pk_in`).
    pub pk: Address,
    /// Nullifier (must be fresh in the ledger set).
    pub nullifier: Serial,
    /// Claimed amount (checked against openings by the prover; NOT
    /// established by the proof — O-RANGE: no verifier equation
    /// constrains the amount, so consensus MUST NOT treat this label
    /// as range-proven).
    pub amount: u32,
}

/// What an output-note proof establishes (§5.6).
#[derive(Debug, Clone)]
pub struct OutputStatement {
    /// Value commitment of the created note.
    pub cv: Commitment,
    /// Note commitment of the created note.
    pub cm: Commitment,
    /// Recipient address bound in `cm`.
    pub recipient: Address,
    /// Claimed amount (NOT established by the proof — O-RANGE, see
    /// [`InputStatement::amount`]).
    pub amount: u32,
}

/// Prover side: produce opaque proof bytes for statements the caller knows
/// openings for. Implementors: the future `R_mixed` prover.
pub trait TransferProver {
    /// Error type (protocol errors; implementors use their own).
    type Error: core::fmt::Debug;
    /// Prove an input note: opener knows `(amount, rcv, bits, ρm, sk)`.
    ///
    /// # Errors
    /// Implementor-defined (proof failure, bad openings).
    fn prove_input(
        &self,
        stmt: &InputStatement,
        sk: &SpendKey,
        randomness: &InputRandomness,
        ctx: &[u8],
    ) -> Result<Vec<u8>, Self::Error>;
    /// Prove an output note: opener knows `(amount, rcv, bits, ρm)`.
    ///
    /// # Errors
    /// Implementor-defined (proof failure, bad openings).
    fn prove_output(
        &self,
        stmt: &OutputStatement,
        randomness: &OutputRandomness,
        ctx: &[u8],
    ) -> Result<Vec<u8>, Self::Error>;
}

/// Secret opening material for an input note (prover-side only).
///
/// `Debug` is implemented by hand and redacts (secret material must never
/// reach logs; the crate lint requires an impl).
pub struct InputRandomness {
    /// Value-commitment randomness.
    pub rcv: [sq_pq::ring::Poly; 10],
    /// Amount bits (20 used, 44 zero — see `commitments::decompose_amount`).
    pub bits: [u32; 64],
    /// Note-commitment randomness.
    pub rhom: [sq_pq::ring::Poly; 10],
}

impl core::fmt::Debug for InputRandomness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("InputRandomness(<redacted>)")
    }
}

/// Secret opening material for an output note (prover-side only).
///
/// Hand-redacted `Debug` like [`InputRandomness`]; no `Clone` (nothing
/// in-tree copies openings).
pub struct OutputRandomness {
    /// Value-commitment randomness.
    pub rcv: [sq_pq::ring::Poly; 10],
    /// Amount bits.
    pub bits: [u32; 64],
    /// Note-commitment randomness.
    pub rhom: [sq_pq::ring::Poly; 10],
}

impl core::fmt::Debug for OutputRandomness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OutputRandomness(<redacted>)")
    }
}

/// Verifier side: check opaque proof bytes against public statements.
/// Implementors: the future `R_mixed` verifier (plus the tests-only oracle).
pub trait TransferVerifier {
    /// Error type.
    type Error: core::fmt::Debug;
    /// Verify an input-note proof under `ctx`.
    ///
    /// # Errors
    /// Implementor-defined (rejection).
    fn verify_input(
        &self,
        stmt: &InputStatement,
        proof: &[u8],
        ctx: &[u8],
    ) -> Result<(), Self::Error>;
    /// Verify an output-note proof under `ctx`.
    ///
    /// # Errors
    /// Implementor-defined (rejection).
    fn verify_output(
        &self,
        stmt: &OutputStatement,
        proof: &[u8],
        ctx: &[u8],
    ) -> Result<(), Self::Error>;
}
