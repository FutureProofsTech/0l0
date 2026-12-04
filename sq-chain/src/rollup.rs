// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! On-chain rollup settlement skeleton.
//!
//! The L1 stores compact state diffs: spent serial ids and created note
//! ids, both 32 B, plus a batch header committing to data availability.
//! Full v9 note bodies and proofs stay off-chain; a fraud/validity proof
//! can be attached at settlement. This module validates the L1 batch
//! chain and state-root transition, not the off-chain proof itself.
//!
//! This is the basis for an optimistic rollup (v9 proof used as the fraud
//! proof). It is not yet a bridge, sequencer, challenge game or DA layer.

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

use sq_pq::hash::hash;

use crate::merkle::MerkleTree;

/// Batch version.
pub const ROLLUP_VERSION: u8 = 1;
/// Maximum compact transactions per batch (sanity bound).
pub const MAX_BATCH_TXS: usize = 1_000_000;
/// Maximum spent+created entries per batch.
pub const MAX_DIFF_ENTRIES: usize = 3 * MAX_BATCH_TXS;

/// A 32-byte state key (note id, serial id or DA commitment).
pub type StateId = [u8; 32];

/// Per-batch state diff: spent serials and created note ids.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StateDiff {
    /// Spent serial ids.
    pub spent: Vec<StateId>,
    /// Created note ids.
    pub created: Vec<StateId>,
}

/// Compact on-chain batch header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BatchHeader {
    /// Version.
    pub version: u8,
    /// Previous L1 state root.
    pub prev_root: StateId,
    /// Post-batch L1 state root.
    pub post_root: StateId,
    /// Hash of the off-chain data-availability blob.
    pub da_root: StateId,
    /// Number of off-chain transactions in the batch.
    pub tx_count: u32,
    /// Total transparent fee (base units).
    pub fee: u64,
    /// Sequencer identity (public key/hash).
    pub sequencer: StateId,
}

/// A batch: header + compact state diff.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Batch {
    /// Header.
    pub header: BatchHeader,
    /// State diff.
    pub diff: StateDiff,
}

/// Rollup settlement errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollupError {
    /// Wrong batch version.
    BadVersion,
    /// Header does not extend the current state.
    BadPrevRoot,
    /// State-root transition mismatch.
    BadPostRoot,
    /// DA root does not match the diff blob.
    BadDaRoot,
    /// Shape/count failure.
    BadShape,
    /// Duplicate or already-spent serial.
    DoubleSpend,
    /// Duplicate created note.
    DuplicateNote,
    /// Merkle tree refusal.
    Tree(sq_pq::error::Error),
    /// Wire encoding failure.
    MalformedEncoding,
}

impl core::fmt::Display for RollupError {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadVersion => f.write_str("bad rollup version"),
            Self::BadPrevRoot => f.write_str("bad previous root"),
            Self::BadPostRoot => f.write_str("bad post root"),
            Self::BadDaRoot => f.write_str("bad DA root"),
            Self::BadShape => f.write_str("bad batch shape"),
            Self::DoubleSpend => f.write_str("double spend"),
            Self::DuplicateNote => f.write_str("duplicate note"),
            Self::Tree(e) => write!(f, "merkle: {e:?}"),
            Self::MalformedEncoding => f.write_str("malformed encoding"),
        }
    }
}

impl From<sq_pq::error::Error> for RollupError {
    #[inline]
    fn from(e: sq_pq::error::Error) -> Self {
        Self::Tree(e)
    }
}

impl StateDiff {
    /// Build a diff.
    #[must_use]
    #[inline]
    pub const fn new(spent: Vec<StateId>, created: Vec<StateId>) -> Self {
        Self { spent, created }
    }

    /// Canonical DA blob for this diff.
    #[must_use]
    #[inline]
    pub fn da_bytes(&self) -> Vec<u8> {
        let mut out: Vec<u8> =
            Vec::with_capacity(8 + 32 * self.spent.len() + 32 * self.created.len());
        out.extend_from_slice(
            &u32::try_from(self.spent.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for id in &self.spent {
            out.extend_from_slice(id);
        }
        out.extend_from_slice(
            &u32::try_from(self.created.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for id in &self.created {
            out.extend_from_slice(id);
        }
        out
    }

    /// DA commitment.
    #[must_use]
    #[inline]
    pub fn da_root(&self) -> StateId {
        hash(&self.da_bytes())
    }
}

impl BatchHeader {
    /// Build a header.
    #[must_use]
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        prev_root: StateId,
        post_root: StateId,
        da_root: StateId,
        tx_count: u32,
        fee: u64,
        sequencer: StateId,
    ) -> Self {
        Self {
            version: ROLLUP_VERSION,
            prev_root,
            post_root,
            da_root,
            tx_count,
            fee,
            sequencer,
        }
    }
}

impl Batch {
    /// Build a batch from a diff and header fields; computes `da_root`.
    #[must_use]
    #[inline]
    pub fn new(
        prev_root: StateId,
        post_root: StateId,
        diff: StateDiff,
        tx_count: u32,
        fee: u64,
        sequencer: StateId,
    ) -> Self {
        let da_root = diff.da_root();
        Self {
            header: BatchHeader::new(prev_root, post_root, da_root, tx_count, fee, sequencer),
            diff,
        }
    }

    /// Header validation independent of state.
    ///
    /// # Errors
    /// * [`RollupError::BadVersion`] / [`RollupError::BadShape`] /
    ///   [`RollupError::BadDaRoot`].
    #[inline]
    pub fn check_header(&self) -> Result<(), RollupError> {
        if self.header.version != ROLLUP_VERSION {
            return Err(RollupError::BadVersion);
        }
        let notes = self.diff.spent.len() + self.diff.created.len();
        if self.header.tx_count == 0
            || usize::try_from(self.header.tx_count).unwrap_or(usize::MAX) > MAX_BATCH_TXS
            || notes == 0
            || notes > MAX_DIFF_ENTRIES
        {
            return Err(RollupError::BadShape);
        }
        if self.diff.da_root() != self.header.da_root {
            return Err(RollupError::BadDaRoot);
        }
        Ok(())
    }

    /// Canonical compact wire bytes.
    #[must_use]
    #[inline]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out: Vec<u8> =
            Vec::with_capacity(256 + 32 * (self.diff.spent.len() + self.diff.created.len()));
        out.push(self.header.version);
        out.extend_from_slice(&self.header.prev_root);
        out.extend_from_slice(&self.header.post_root);
        out.extend_from_slice(&self.header.da_root);
        out.extend_from_slice(&self.header.tx_count.to_le_bytes());
        out.extend_from_slice(&self.header.fee.to_le_bytes());
        out.extend_from_slice(&self.header.sequencer);
        let da = self.diff.da_bytes();
        out.extend_from_slice(&da);
        out
    }

    /// Parse compact wire bytes.
    ///
    /// # Errors
    /// * [`RollupError::MalformedEncoding`] on truncation.
    #[inline]
    pub fn from_slice(raw: &[u8]) -> Result<Self, RollupError> {
        let mut pos: usize = 0;
        let version = *raw.first().ok_or(RollupError::MalformedEncoding)?;
        pos += 1;
        let prev_root = get32(raw, &mut pos)?;
        let post_root = get32(raw, &mut pos)?;
        let da_root = get32(raw, &mut pos)?;
        let tx_count = get_u32(raw, &mut pos)?;
        let fee = get_u64(raw, &mut pos)?;
        let sequencer = get32(raw, &mut pos)?;
        let spent_len =
            usize::try_from(get_u32(raw, &mut pos)?).map_err(|_| RollupError::MalformedEncoding)?;
        if spent_len > MAX_DIFF_ENTRIES || spent_len > raw.len() / 32 {
            return Err(RollupError::MalformedEncoding);
        }
        let mut spent: Vec<StateId> = Vec::with_capacity(spent_len);
        for _ in 0..spent_len {
            spent.push(get32(raw, &mut pos)?);
        }
        let created_len =
            usize::try_from(get_u32(raw, &mut pos)?).map_err(|_| RollupError::MalformedEncoding)?;
        if created_len > MAX_DIFF_ENTRIES
            || created_len > raw.len() / 32
            || spent_len + created_len > MAX_DIFF_ENTRIES
        {
            return Err(RollupError::MalformedEncoding);
        }
        let mut created: Vec<StateId> = Vec::with_capacity(created_len);
        for _ in 0..created_len {
            created.push(get32(raw, &mut pos)?);
        }
        if pos != raw.len() {
            return Err(RollupError::MalformedEncoding);
        }
        Ok(Self {
            header: BatchHeader {
                version,
                prev_root,
                post_root,
                da_root,
                tx_count,
                fee,
                sequencer,
            },
            diff: StateDiff { spent, created },
        })
    }
}

/// In-memory L1 rollup settlement state.
#[derive(Debug, Clone)]
pub struct RollupState {
    notes: MerkleTree,
    spent: MerkleTree,
    note_ids: HashSet<StateId>,
    spent_ids: HashSet<StateId>,
    root: StateId,
}

impl RollupState {
    /// Empty state.
    #[must_use]
    #[inline]
    pub fn new() -> Self {
        let notes = MerkleTree::new();
        let spent = MerkleTree::new();
        let root = state_root(&notes.root(), &spent.root());
        Self {
            notes,
            spent,
            note_ids: HashSet::new(),
            spent_ids: HashSet::new(),
            root,
        }
    }

    /// Current state root.
    #[must_use]
    #[inline]
    pub const fn root(&self) -> StateId {
        self.root
    }

    /// Apply a batch after checking header, DA root, spends and root
    /// transition. The batch is committed only if all checks pass.
    ///
    /// # Errors
    /// * Any [`RollupError`] from header/state validation.
    #[inline]
    pub fn apply(&mut self, batch: &Batch) -> Result<(), RollupError> {
        batch.check_header()?;
        if batch.header.prev_root != self.root {
            return Err(RollupError::BadPrevRoot);
        }
        let mut seen: HashSet<StateId> = HashSet::with_capacity(batch.diff.spent.len());
        for id in &batch.diff.spent {
            if self.spent_ids.contains(id) || !seen.insert(*id) {
                return Err(RollupError::DoubleSpend);
            }
        }
        let mut seen_notes: HashSet<StateId> = HashSet::with_capacity(batch.diff.created.len());
        for id in &batch.diff.created {
            if self.note_ids.contains(id) || !seen_notes.insert(*id) {
                return Err(RollupError::DuplicateNote);
            }
        }
        let mut notes = self.notes.clone();
        let mut spent = self.spent.clone();
        for id in &batch.diff.created {
            notes.insert(*id)?;
        }
        for id in &batch.diff.spent {
            spent.insert(*id)?;
        }
        let post = state_root(&notes.root(), &spent.root());
        if post != batch.header.post_root {
            return Err(RollupError::BadPostRoot);
        }
        self.notes = notes;
        self.spent = spent;
        for id in &batch.diff.created {
            let _ = self.note_ids.insert(*id);
        }
        for id in &batch.diff.spent {
            let _ = self.spent_ids.insert(*id);
        }
        self.root = post;
        Ok(())
    }
}

impl Default for RollupState {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
fn state_root(notes: &StateId, spent: &StateId) -> StateId {
    let mut buf: [u8; 64] = [0; 64];
    buf[..32].copy_from_slice(notes);
    buf[32..].copy_from_slice(spent);
    hash(&buf)
}

fn get32(raw: &[u8], pos: &mut usize) -> Result<StateId, RollupError> {
    let end = pos.checked_add(32).ok_or(RollupError::MalformedEncoding)?;
    let src = raw.get(*pos..end).ok_or(RollupError::MalformedEncoding)?;
    let mut out: StateId = [0; 32];
    out.copy_from_slice(src);
    *pos = end;
    Ok(out)
}

fn get_u32(raw: &[u8], pos: &mut usize) -> Result<u32, RollupError> {
    let end = pos.checked_add(4).ok_or(RollupError::MalformedEncoding)?;
    let src = raw.get(*pos..end).ok_or(RollupError::MalformedEncoding)?;
    let mut word: [u8; 4] = [0; 4];
    word.copy_from_slice(src);
    *pos = end;
    Ok(u32::from_le_bytes(word))
}

fn get_u64(raw: &[u8], pos: &mut usize) -> Result<u64, RollupError> {
    let end = pos.checked_add(8).ok_or(RollupError::MalformedEncoding)?;
    let src = raw.get(*pos..end).ok_or(RollupError::MalformedEncoding)?;
    let mut word: [u8; 8] = [0; 8];
    word.copy_from_slice(src);
    *pos = end;
    Ok(u64::from_le_bytes(word))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn id(n: u8) -> StateId {
        [n; 32]
    }

    fn batch(state: &RollupState, n: u8) -> Batch {
        let diff = StateDiff::new(
            vec![id(n)],
            vec![
                id(n.wrapping_mul(2).wrapping_add(100)),
                id(n.wrapping_mul(2).wrapping_add(101)),
            ],
        );
        // Compute post root by applying to a clone to mirror the state transition.
        let mut probe = RollupState {
            notes: state.notes.clone(),
            spent: state.spent.clone(),
            note_ids: state.note_ids.clone(),
            spent_ids: state.spent_ids.clone(),
            root: state.root,
        };
        let mut header = BatchHeader::new(state.root, [0; 32], diff.da_root(), 1, 7, id(9));
        let mut tmp = Batch { header, diff };
        // Apply with a placeholder post root to compute it, then reseal.
        let mut notes = probe.notes.clone();
        let mut spent = probe.spent.clone();
        for x in &tmp.diff.created {
            notes.insert(*x).expect("note");
        }
        for x in &tmp.diff.spent {
            spent.insert(*x).expect("spent");
        }
        header.post_root = state_root(&notes.root(), &spent.root());
        tmp.header = header;
        probe.root = state.root;
        tmp
    }

    #[test]
    fn batches_extend_and_commit_state() {
        let mut state = RollupState::new();
        let b1 = batch(&state, 1);
        state.apply(&b1).expect("b1");
        let b2 = batch(&state, 2);
        state.apply(&b2).expect("b2");
        assert_ne!(state.root(), [0; 32]);
    }

    #[test]
    fn wrong_prev_root_and_post_root_reject() {
        let mut state = RollupState::new();
        let mut b = batch(&state, 1);
        b.header.prev_root = [9; 32];
        assert_eq!(state.clone().apply(&b), Err(RollupError::BadPrevRoot));
        let mut b = batch(&state, 1);
        b.header.post_root = [9; 32];
        assert_eq!(state.apply(&b), Err(RollupError::BadPostRoot));
    }

    #[test]
    fn da_tamper_and_double_spend_reject() {
        let mut state = RollupState::new();
        let mut b = batch(&state, 1);
        b.diff.created.push(id(77));
        assert_eq!(state.apply(&b), Err(RollupError::BadDaRoot));
        let b = batch(&state, 1);
        state.apply(&b).expect("first");
        let mut b2 = batch(&state, 2);
        b2.diff.spent = vec![id(1)];
        // Recompute DA/post for the malformed diff.
        b2.header.da_root = b2.diff.da_root();
        assert_eq!(state.apply(&b2), Err(RollupError::DoubleSpend));
    }

    #[test]
    fn oversized_lengths_fail_before_allocation() {
        let state = RollupState::new();
        let mut raw = batch(&state, 1).to_bytes();
        // spent_len follows the 141-byte header; set it to u32::MAX.
        raw[141..145].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(Batch::from_slice(&raw), Err(RollupError::MalformedEncoding));
    }

    #[test]
    fn duplicate_created_note_rejects() {
        let mut state = RollupState::new();
        let mut b = batch(&state, 1);
        b.diff.created[1] = b.diff.created[0];
        b.header.da_root = b.diff.da_root();
        assert_eq!(state.apply(&b), Err(RollupError::DuplicateNote));
    }

    #[test]
    fn wire_roundtrip() {
        let state = RollupState::new();
        let b = batch(&state, 1);
        let raw = b.to_bytes();
        assert_eq!(Batch::from_slice(&raw), Ok(b));
        assert!(Batch::from_slice(&raw[..raw.len() - 1]).is_err());
    }
}
