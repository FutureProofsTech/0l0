// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! v9 live transaction pipeline.
//!
//! A transfer carries one v9 transfer proof for all note equations and the
//! Path-A range/balance checks. Input notes are referenced by Merkle leaf;
//! validators look up `(cv, cm, pk)` from the ledger and verify the proof
//! against the looked-up statement plus the wire serials.
//!
//! This module is the default `tx`; frozen v8 code lives under
//! [`crate::v8_tx`].

#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(clippy::nursery)]
#![deny(clippy::cargo)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::panic)]
#![deny(clippy::todo)]
#![deny(clippy::unimplemented)]
#![deny(clippy::unreachable)]
#![deny(clippy::as_conversions)]
#![deny(clippy::cast_lossless)]
#![deny(clippy::cast_possible_truncation)]
#![deny(clippy::cast_possible_wrap)]
#![deny(clippy::float_arithmetic)]
#![deny(clippy::missing_inline_in_public_items)]
#![deny(clippy::exhaustive_structs)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::as_conversions,
        clippy::cast_lossless,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::many_single_char_names
    )
)]

use std::collections::HashSet;

use sq_pq::error::Error as SqError;
use sq_pq::v9::commit::Commitment;
use sq_pq::v9::mixed::{StmtIn, StmtOut};
use sq_pq::v9::transfer::{TransferProof, TransferStmt};

use crate::merkle::{verify_path, MerklePath};
use crate::v9::{
    cm_leaf, serial_id_v9, tx_ctx, V9OutputNote, V9Serial, V9Tx, V9TxError, V9TxInput, V9_MAX_FEE,
    V9_MAX_IN, V9_MAX_OUT,
};
use crate::TREE_DEPTH;

const MAGIC: &[u8; 9] = b"0l0v9tx01";
const POLY_LEN: usize = 64;

/// One spent note reference.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TxInput {
    /// Merkle leaf `BLAKE3(flat(cm))`.
    pub leaf: [u8; 32],
    /// Serial (public nullifier material, bound by the transfer proof).
    pub serial: V9Serial,
    /// Inclusion path for `leaf` at the tx root.
    pub path: MerklePath,
}

/// Public note body stored by validators and looked up by leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NoteRecord {
    /// Value commitment.
    pub cv: Commitment,
    /// Note commitment (leaf preimage).
    pub cm: Commitment,
    /// Owner/recipient address commitment.
    pub pk: Commitment,
}

impl NoteRecord {
    /// Build a note body.
    #[must_use]
    #[inline]
    pub const fn new(cv: Commitment, cm: Commitment, pk: Commitment) -> Self {
        Self { cv, cm, pk }
    }
}

/// One created note on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TxOutput {
    /// Value commitment.
    pub cv: Commitment,
    /// Note commitment.
    pub cm: Commitment,
    /// Recipient address commitment.
    pub recipient: Commitment,
    /// Amount label for wallets (the proof binds the committed amount).
    pub amount: u32,
}

/// A v9 confidential transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransferTx {
    /// Chain id bytes.
    pub cid: Vec<u8>,
    /// Merkle root the inputs prove against.
    pub root: [u8; 32],
    /// Spent note references (1–8).
    pub inputs: Vec<TxInput>,
    /// Created notes (1–8).
    pub outputs: Vec<TxOutput>,
    /// Transparent fee.
    pub fee: u32,
    /// Single transfer proof covering all note and range equations.
    pub proof: TransferProof,
}

/// Ledger view needed by v9 validation.
pub trait LedgerView {
    /// Current tree root.
    fn root(&self) -> [u8; 32];
    /// Spent-set membership.
    fn contains_serial(&self, id: &crate::nullifier::SerialId) -> bool;
    /// Note body by leaf.
    fn get_note(&self, leaf: &[u8; 32]) -> Option<NoteRecord>;
}

/// v9 transaction validation failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxError {
    /// Shape/count/fee failure.
    Shape,
    /// Amount label out of range.
    AmountOutOfRange,
    /// Tx root differs from the ledger root.
    StaleRoot,
    /// Merkle path failure.
    BadMembership,
    /// Membership-proven leaf has no body.
    UnknownNote,
    /// Serial already spent.
    DoubleSpend,
    /// Duplicate serial within the tx.
    DuplicateSerial,
    /// Transfer proof/statement failure.
    Proof(SqError),
    /// Wire encoding failure.
    MalformedEncoding,
}

impl core::fmt::Display for TxError {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Shape => f.write_str("bad tx shape"),
            Self::AmountOutOfRange => f.write_str("amount out of range"),
            Self::StaleRoot => f.write_str("stale root"),
            Self::BadMembership => f.write_str("bad membership"),
            Self::UnknownNote => f.write_str("unknown note"),
            Self::DoubleSpend => f.write_str("double spend"),
            Self::DuplicateSerial => f.write_str("duplicate serial"),
            Self::Proof(e) => write!(f, "proof: {e}"),
            Self::MalformedEncoding => f.write_str("malformed encoding"),
        }
    }
}

impl From<SqError> for TxError {
    #[inline]
    fn from(e: SqError) -> Self {
        Self::Proof(e)
    }
}

impl TxInput {
    /// Build an input reference.
    #[must_use]
    #[inline]
    pub const fn new(leaf: [u8; 32], serial: V9Serial, path: MerklePath) -> Self {
        Self { leaf, serial, path }
    }
}

impl TxOutput {
    /// Build an output note.
    #[must_use]
    #[inline]
    pub const fn new(cv: Commitment, cm: Commitment, recipient: Commitment, amount: u32) -> Self {
        Self {
            cv,
            cm,
            recipient,
            amount,
        }
    }
}

impl TransferTx {
    /// Build a wire tx from a proved v9 model tx.
    #[must_use]
    #[inline]
    pub fn from_v9(tx: &V9Tx, cid: &[u8], root: [u8; 32]) -> Self {
        let inputs: Vec<TxInput> = tx
            .inputs
            .iter()
            .map(|i| TxInput::new(cm_leaf(&i.note.cm), i.note.serial, i.path.clone()))
            .collect();
        let outputs: Vec<TxOutput> = tx
            .outputs
            .iter()
            .map(|o| TxOutput::new(o.cv, o.cm, o.recipient, o.amount))
            .collect();
        Self {
            cid: cid.to_vec(),
            root,
            inputs,
            outputs,
            fee: tx.fee,
            proof: tx.proof.clone(),
        }
    }

    /// Prove a transfer from full input/output notes and return the wire tx.
    ///
    /// # Errors
    /// * Shape/relation/sampling/entropy/matrix failures.
    #[inline]
    pub fn prove(
        inputs: Vec<V9TxInput>,
        outputs: Vec<V9OutputNote>,
        fee: u32,
        cid: &[u8],
        root: &[u8; 32],
        salt: &[u8; 32],
        entropy: &[u8; 32],
    ) -> Result<Self, TxError> {
        let tx =
            V9Tx::prove(inputs, outputs, fee, cid, root, salt, entropy).map_err(|e| match e {
                V9TxError::Shape => TxError::Shape,
                V9TxError::Proof(err) => TxError::Proof(err),
                V9TxError::Membership => TxError::BadMembership,
                V9TxError::DuplicateNullifier => TxError::DuplicateSerial,
                V9TxError::SpentNullifier => TxError::DoubleSpend,
            })?;
        Ok(Self::from_v9(&tx, cid, *root))
    }

    /// Transfer statement implied by the tx and looked-up note bodies.
    ///
    /// # Errors
    /// * Shape or unknown-note failures.
    #[inline]
    pub fn statement(&self, ledger: &dyn LedgerView) -> Result<TransferStmt, TxError> {
        if self.inputs.is_empty()
            || self.inputs.len() > V9_MAX_IN
            || self.outputs.is_empty()
            || self.outputs.len() > V9_MAX_OUT
            || self.fee > V9_MAX_FEE
        {
            return Err(TxError::Shape);
        }
        let mut ins: Vec<StmtIn> = Vec::with_capacity(self.inputs.len());
        for input in &self.inputs {
            let rec = ledger.get_note(&input.leaf).ok_or(TxError::UnknownNote)?;
            if cm_leaf(&rec.cm) != input.leaf {
                return Err(TxError::BadMembership);
            }
            ins.push(StmtIn::new(rec.cv, rec.cm, rec.pk, input.serial.0));
        }
        let outs: Vec<StmtOut> = self
            .outputs
            .iter()
            .map(|o| StmtOut::new(o.cv, o.cm, o.recipient))
            .collect();
        Ok(TransferStmt::new(ins, outs, self.fee))
    }

    /// Validate against the ledger and chain id.
    ///
    /// # Errors
    /// * First failing shape, root, membership, serial, or proof check.
    #[inline]
    pub fn validate(&self, ledger: &dyn LedgerView) -> Result<(), TxError> {
        if self.inputs.is_empty()
            || self.inputs.len() > V9_MAX_IN
            || self.outputs.is_empty()
            || self.outputs.len() > V9_MAX_OUT
            || self.fee > V9_MAX_FEE
        {
            return Err(TxError::Shape);
        }
        for out in &self.outputs {
            if out.amount >= crate::v9::V9_MAX_AMOUNT {
                return Err(TxError::AmountOutOfRange);
            }
        }
        if self.root != ledger.root() {
            return Err(TxError::StaleRoot);
        }
        for input in &self.inputs {
            if !verify_path(&input.leaf, &input.path, &self.root) {
                return Err(TxError::BadMembership);
            }
        }
        let mut seen: HashSet<crate::nullifier::SerialId> =
            HashSet::with_capacity(self.inputs.len());
        for input in &self.inputs {
            let sid = serial_id_v9(&input.serial);
            if ledger.contains_serial(&sid) {
                return Err(TxError::DoubleSpend);
            }
            if !seen.insert(sid) {
                return Err(TxError::DuplicateSerial);
            }
        }
        let stmt = self.statement(ledger)?;
        let ctx = tx_ctx(&self.cid, &self.root);
        crate::v9::verify_transfer_model(&self.cid, &stmt, &self.proof, &ctx)
            .map_err(TxError::Proof)
    }

    /// Canonical body bytes (proof excluded).
    #[must_use]
    #[inline]
    pub fn body_bytes(&self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(MAGIC);
        put_bytes(
            &mut out,
            &u32::try_from(self.cid.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(&self.cid);
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.fee.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(self.inputs.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(
            &u32::try_from(self.outputs.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for input in &self.inputs {
            out.extend_from_slice(&input.leaf);
            put_serial(&mut out, &input.serial);
            put_path(&mut out, &input.path);
        }
        for output in &self.outputs {
            put_commitment(&mut out, &output.cv);
            put_commitment(&mut out, &output.cm);
            put_commitment(&mut out, &output.recipient);
            out.extend_from_slice(&output.amount.to_le_bytes());
        }
        out
    }

    /// Full wire bytes: body length + body + proof length + proof.
    #[must_use]
    #[inline]
    pub fn to_bytes(&self) -> Vec<u8> {
        let body = self.body_bytes();
        let proof = self.proof.to_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(4 + body.len() + 4 + proof.len());
        out.extend_from_slice(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_le_bytes());
        out.extend_from_slice(&body);
        out.extend_from_slice(&u32::try_from(proof.len()).unwrap_or(u32::MAX).to_le_bytes());
        out.extend_from_slice(proof);
        out
    }

    /// Parse canonical wire bytes.
    ///
    /// # Errors
    /// * [`TxError::MalformedEncoding`] on truncation, magic, or proof
    ///   shape mismatch.
    #[inline]
    pub fn from_slice(raw: &[u8]) -> Result<Self, TxError> {
        let mut pos: usize = 0;
        let body_len = get_u32(raw, &mut pos)?;
        let body_len_usize = usize::try_from(body_len).map_err(|_| TxError::MalformedEncoding)?;
        let body_end = pos
            .checked_add(body_len_usize)
            .ok_or(TxError::MalformedEncoding)?;
        let body = raw.get(pos..body_end).ok_or(TxError::MalformedEncoding)?;
        pos = body_end;
        let proof_len = get_u32(raw, &mut pos)?;
        let proof_len_usize = usize::try_from(proof_len).map_err(|_| TxError::MalformedEncoding)?;
        let proof_end = pos
            .checked_add(proof_len_usize)
            .ok_or(TxError::MalformedEncoding)?;
        let proof_raw = raw.get(pos..proof_end).ok_or(TxError::MalformedEncoding)?;
        if proof_end != raw.len() {
            return Err(TxError::MalformedEncoding);
        }
        let proof = TransferProof::from_slice(proof_raw).map_err(|_| TxError::MalformedEncoding)?;
        let (cid, root, inputs, outputs, fee) = Self::parse_body(body)?;
        if inputs.len() != proof.n_in() || outputs.len() != proof.n_out() {
            return Err(TxError::MalformedEncoding);
        }
        Ok(Self {
            cid,
            root,
            inputs,
            outputs,
            fee,
            proof,
        })
    }

    #[allow(clippy::type_complexity)]
    fn parse_body(
        body: &[u8],
    ) -> Result<(Vec<u8>, [u8; 32], Vec<TxInput>, Vec<TxOutput>, u32), TxError> {
        let mut pos: usize = 0;
        if body.get(..MAGIC.len()) != Some(MAGIC) {
            return Err(TxError::MalformedEncoding);
        }
        pos += MAGIC.len();
        let cid_len =
            usize::try_from(get_u32(body, &mut pos)?).map_err(|_| TxError::MalformedEncoding)?;
        let cid_end = pos.checked_add(cid_len).ok_or(TxError::MalformedEncoding)?;
        let cid = body
            .get(pos..cid_end)
            .ok_or(TxError::MalformedEncoding)?
            .to_vec();
        pos = cid_end;
        let mut root: [u8; 32] = [0; 32];
        root.copy_from_slice(body.get(pos..pos + 32).ok_or(TxError::MalformedEncoding)?);
        pos += 32;
        let fee = get_u32(body, &mut pos)?;
        let nin =
            usize::try_from(get_u32(body, &mut pos)?).map_err(|_| TxError::MalformedEncoding)?;
        let nout =
            usize::try_from(get_u32(body, &mut pos)?).map_err(|_| TxError::MalformedEncoding)?;
        if nin == 0 || nin > V9_MAX_IN || nout == 0 || nout > V9_MAX_OUT {
            return Err(TxError::MalformedEncoding);
        }
        let mut inputs: Vec<TxInput> = Vec::with_capacity(nin);
        for _ in 0..nin {
            let mut leaf: [u8; 32] = [0; 32];
            leaf.copy_from_slice(body.get(pos..pos + 32).ok_or(TxError::MalformedEncoding)?);
            pos += 32;
            let serial = get_serial(body, &mut pos)?;
            let path = get_path(body, &mut pos)?;
            inputs.push(TxInput::new(leaf, serial, path));
        }
        let mut outputs: Vec<TxOutput> = Vec::with_capacity(nout);
        for _ in 0..nout {
            let cv = get_commitment(body, &mut pos)?;
            let cm = get_commitment(body, &mut pos)?;
            let recipient = get_commitment(body, &mut pos)?;
            let amount = get_u32(body, &mut pos)?;
            outputs.push(TxOutput::new(cv, cm, recipient, amount));
        }
        if pos != body.len() {
            return Err(TxError::MalformedEncoding);
        }
        Ok((cid, root, inputs, outputs, fee))
    }
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes);
}

fn put_commitment(out: &mut Vec<u8>, c: &Commitment) {
    for poly in c {
        for v in poly {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
}

fn get_commitment(raw: &[u8], pos: &mut usize) -> Result<Commitment, TxError> {
    let mut out: Commitment = [[0; POLY_LEN]; 20];
    for poly in &mut out {
        for v in poly {
            *v = get_u32(raw, pos)?;
        }
    }
    Ok(out)
}

fn put_serial(out: &mut Vec<u8>, s: &V9Serial) {
    put_commitment(out, &s.0);
}

fn get_serial(raw: &[u8], pos: &mut usize) -> Result<V9Serial, TxError> {
    Ok(V9Serial(get_commitment(raw, pos)?))
}

fn put_path(out: &mut Vec<u8>, path: &MerklePath) {
    let mut bits: u32 = 0;
    for (shift, (sib, left)) in (0_u32..).zip(path.siblings.iter().zip(path.is_left.iter())) {
        out.extend_from_slice(sib);
        bits |= u32::from(*left) << shift;
    }
    out.extend_from_slice(&bits.to_le_bytes());
}

fn get_path(raw: &[u8], pos: &mut usize) -> Result<MerklePath, TxError> {
    let mut siblings: [[u8; 32]; TREE_DEPTH] = [[0; 32]; TREE_DEPTH];
    for sib in &mut siblings {
        sib.copy_from_slice(raw.get(*pos..*pos + 32).ok_or(TxError::MalformedEncoding)?);
        *pos += 32;
    }
    let bits = get_u32(raw, pos)?;
    let mut word = bits;
    let mut is_left: [bool; TREE_DEPTH] = [false; TREE_DEPTH];
    for left in &mut is_left {
        *left = word & 1 == 1;
        word >>= 1;
    }
    Ok(MerklePath { siblings, is_left })
}

fn get_u32(raw: &[u8], pos: &mut usize) -> Result<u32, TxError> {
    let end = pos.checked_add(4).ok_or(TxError::MalformedEncoding)?;
    let bytes = raw.get(*pos..end).ok_or(TxError::MalformedEncoding)?;
    let mut word: [u8; 4] = [0; 4];
    word.copy_from_slice(bytes);
    *pos = end;
    Ok(u32::from_le_bytes(word))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::many_single_char_names
)]
mod edge_tests {
    use super::*;
    use crate::merkle::MerklePath;
    use crate::v9::{build_note, build_output, V9Serial, V9Tx, V9TxInput};
    use sq_pq::v9::transfer::TransferProof;
    use std::sync::OnceLock;

    fn run_big(f: fn()) {
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(f)
            .expect("thread")
            .join()
            .expect("join");
    }

    fn valid_proof() -> TransferProof {
        static P: OnceLock<TransferProof> = OnceLock::new();
        P.get_or_init(|| {
            let note = build_note(1000, &[51; 32], &[52; 32], b"shape").expect("note");
            let out = build_output(993, &note.pk.0, &[53; 32]).expect("output");
            let path = MerklePath {
                siblings: [[0; 32]; TREE_DEPTH],
                is_left: [false; TREE_DEPTH],
            };
            for i in 0..200u32 {
                let mut salt = [0x61; 32];
                salt[..4].copy_from_slice(&i.to_le_bytes());
                if let Ok(tx) = V9Tx::prove(
                    vec![V9TxInput::new(note.clone(), path.clone())],
                    vec![out.clone()],
                    7,
                    b"shape",
                    &[0; 32],
                    &salt,
                    &[0x62; 32],
                ) {
                    return tx.proof;
                }
            }
            panic!("no proof");
        })
        .clone()
    }

    struct EmptyLedger;

    impl LedgerView for EmptyLedger {
        fn root(&self) -> [u8; 32] {
            [0; 32]
        }
        fn contains_serial(&self, _id: &crate::nullifier::SerialId) -> bool {
            false
        }
        fn get_note(&self, _leaf: &[u8; 32]) -> Option<NoteRecord> {
            None
        }
    }

    fn path() -> MerklePath {
        MerklePath {
            siblings: [[0; 32]; TREE_DEPTH],
            is_left: [false; TREE_DEPTH],
        }
    }

    fn zero() -> Commitment {
        [[0; POLY_LEN]; 20]
    }

    fn input() -> TxInput {
        TxInput::new([0; 32], V9Serial(zero()), path())
    }

    fn output() -> TxOutput {
        TxOutput::new(zero(), zero(), zero(), 0)
    }

    fn tx(n_in: usize, n_out: usize, fee: u32) -> TransferTx {
        TransferTx {
            cid: vec![1, 2, 3],
            root: [0; 32],
            inputs: vec![input(); n_in],
            outputs: vec![output(); n_out],
            fee,
            proof: valid_proof(),
        }
    }

    #[test]
    fn shape_boundaries_are_exact() {
        run_big(shape_boundaries_body);
    }

    fn shape_boundaries_body() {
        let ledger = EmptyLedger;
        for (n_in, n_out) in [(0, 1), (9, 1), (1, 0), (1, 9)] {
            let t = tx(n_in, n_out, 0);
            assert!(matches!(t.statement(&ledger), Err(TxError::Shape)));
            assert_eq!(t.validate(&ledger), Err(TxError::Shape));
        }
        let t = tx(1, 1, V9_MAX_FEE + 1);
        assert!(matches!(t.statement(&ledger), Err(TxError::Shape)));
        assert_eq!(t.validate(&ledger), Err(TxError::Shape));
        // Exact caps are shape-valid; they fail later on unknown notes.
        let t = tx(8, 8, V9_MAX_FEE);
        assert!(!matches!(t.statement(&ledger), Err(TxError::Shape)));
        assert_ne!(t.validate(&ledger), Err(TxError::Shape));
    }

    #[test]
    fn body_shape_boundaries_are_exact() {
        run_big(body_shape_boundaries_body);
    }

    fn body_shape_boundaries_body() {
        for (n_in, n_out) in [(0, 1), (9, 1), (1, 0), (1, 9)] {
            let body = tx(n_in, n_out, 0).body_bytes();
            assert!(TransferTx::parse_body(&body).is_err(), "{n_in}x{n_out}");
        }
        let body = tx(8, 8, 0).body_bytes();
        assert!(TransferTx::parse_body(&body).is_ok());
    }

    #[test]
    fn proof_counts_must_match_body_counts() {
        run_big(proof_counts_body);
    }

    fn proof_counts_body() {
        let t = tx(1, 1, 0);
        let mut one_two = t.clone();
        one_two.outputs.push(output());
        let encoded = one_two.to_bytes();
        assert!(TransferTx::from_slice(&encoded).is_err());
        let mut two_one = t;
        two_one.inputs.push(input());
        let encoded = two_one.to_bytes();
        assert!(TransferTx::from_slice(&encoded).is_err());
    }
}
