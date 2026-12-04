// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! Persistent v9 ledger backend.
//!
//! Stores v9 note bodies by Merkle leaf, the spent-serial set, and rebuilds
//! the in-memory Merkle tree on open. Files are append-only, length-checked
//! and fsynced; torn tails fail closed. This is the live `ledger`; frozen
//! v8 storage is under [`crate::v8_ledger`].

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

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use sq_pq::v9::commit::Commitment;

use crate::merkle::MerkleTree;
use crate::nullifier::SerialId;
use crate::tx::{LedgerView, NoteRecord};
use crate::v9::{cm_leaf, serial_id_v9, V9Serial};

const NOTES_FILE: &str = "v9_notes.dat";
const SPENT_FILE: &str = "v9_spent.dat";
const POLY_LEN: usize = 64;
const COMMITMENT_LEN: usize = 20 * POLY_LEN * 4;
const NOTE_RECORD_LEN: usize = 32 + 3 * COMMITMENT_LEN;
const SERIAL_ID_LEN: usize = 32;

/// v9 ledger failures (fail closed).
#[derive(Debug)]
pub enum LedgerError {
    /// Filesystem failure.
    Io(std::io::Error),
    /// Torn/foreign file length.
    TornFile {
        /// File name.
        file: String,
        /// Offending length.
        len: usize,
    },
    /// Merkle tree refusal.
    Tree(sq_pq::error::Error),
    /// Duplicate note leaf.
    DuplicateNote,
    /// Unknown note leaf.
    UnknownNote,
}

impl core::fmt::Display for LedgerError {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "v9 ledger I/O: {e}"),
            Self::TornFile { file, len } => write!(f, "v9 ledger {file} torn ({len} bytes)"),
            Self::Tree(e) => write!(f, "v9 ledger tree: {e:?}"),
            Self::DuplicateNote => f.write_str("duplicate v9 note"),
            Self::UnknownNote => f.write_str("unknown v9 note"),
        }
    }
}

impl From<std::io::Error> for LedgerError {
    #[inline]
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// File-backed v9 ledger.
#[derive(Debug)]
pub struct FileLedger {
    dir: PathBuf,
    notes: HashMap<[u8; 32], NoteRecord>,
    order: Vec<[u8; 32]>,
    tree: MerkleTree,
    spent: HashSet<SerialId>,
    note_file: File,
    spent_file: File,
}

impl FileLedger {
    /// Open or create a v9 ledger directory.
    ///
    /// # Errors
    /// * [`LedgerError::Io`] on filesystem failure.
    /// * [`LedgerError::TornFile`] on a non-record-aligned file.
    /// * [`LedgerError::Tree`] if replaying the notes exceeds the tree.
    #[inline]
    pub fn open(dir: &Path) -> Result<Self, LedgerError> {
        fs::create_dir_all(dir)?;
        let notes_raw: Vec<u8> = read_or_empty(&dir.join(NOTES_FILE))?;
        if !notes_raw.len().is_multiple_of(NOTE_RECORD_LEN) {
            return Err(LedgerError::TornFile {
                file: NOTES_FILE.to_owned(),
                len: notes_raw.len(),
            });
        }
        let spent_raw: Vec<u8> = read_or_empty(&dir.join(SPENT_FILE))?;
        if !spent_raw.len().is_multiple_of(SERIAL_ID_LEN) {
            return Err(LedgerError::TornFile {
                file: SPENT_FILE.to_owned(),
                len: spent_raw.len(),
            });
        }
        let mut notes: HashMap<[u8; 32], NoteRecord> =
            HashMap::with_capacity(notes_raw.len() / NOTE_RECORD_LEN);
        let mut order: Vec<[u8; 32]> = Vec::with_capacity(notes.len());
        let mut tree = MerkleTree::new();
        for record in notes_raw.as_chunks::<NOTE_RECORD_LEN>().0 {
            let (leaf, rec) = decode_note(record);
            if notes.insert(leaf, rec).is_some() {
                return Err(LedgerError::DuplicateNote);
            }
            order.push(leaf);
            tree.insert(leaf).map_err(LedgerError::Tree)?;
        }
        let mut spent: HashSet<SerialId> = HashSet::with_capacity(spent_raw.len() / SERIAL_ID_LEN);
        for chunk in spent_raw.as_chunks::<SERIAL_ID_LEN>().0 {
            let mut id = [0u8; 32];
            id.copy_from_slice(chunk);
            spent.insert(SerialId(id));
        }
        let note_file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(dir.join(NOTES_FILE))?;
        let spent_file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(dir.join(SPENT_FILE))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            notes,
            order,
            tree,
            spent,
            note_file,
            spent_file,
        })
    }

    /// Directory backing this ledger.
    #[must_use]
    #[inline]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Current root.
    #[must_use]
    #[inline]
    pub fn root(&self) -> [u8; 32] {
        self.tree.root()
    }

    /// Number of notes.
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.order.len()
    }

    /// True iff no notes.
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// Append a note; returns its leaf.
    ///
    /// # Errors
    /// * [`LedgerError::DuplicateNote`] if the leaf already exists.
    /// * [`LedgerError::Tree`] if the tree is full.
    /// * [`LedgerError::Io`] on write/sync failure.
    #[inline]
    pub fn insert_note(&mut self, rec: &NoteRecord) -> Result<[u8; 32], LedgerError> {
        let leaf = cm_leaf(&rec.cm);
        if self.notes.contains_key(&leaf) {
            return Err(LedgerError::DuplicateNote);
        }
        self.tree.insert(leaf).map_err(LedgerError::Tree)?;
        let mut raw = [0u8; NOTE_RECORD_LEN];
        encode_note(&mut raw, leaf, rec);
        self.note_file.write_all(&raw)?;
        self.note_file.sync_all()?;
        self.notes.insert(leaf, *rec);
        self.order.push(leaf);
        Ok(leaf)
    }

    /// Mark a serial id spent; `false` if already present.
    ///
    /// # Errors
    /// * [`LedgerError::Io`] on write/sync failure.
    #[inline]
    pub fn mark_spent(&mut self, id: &SerialId) -> Result<bool, LedgerError> {
        if self.spent.contains(id) {
            return Ok(false);
        }
        self.spent_file.write_all(&id.0)?;
        self.spent_file.sync_all()?;
        self.spent.insert(*id);
        Ok(true)
    }

    /// Mark a wire serial spent.
    ///
    /// # Errors
    /// * [`LedgerError::Io`] on write/sync failure.
    #[inline]
    pub fn mark_serial(&mut self, serial: &V9Serial) -> Result<bool, LedgerError> {
        self.mark_spent(&serial_id_v9(serial))
    }

    /// Inclusion path for a leaf.
    ///
    /// # Errors
    /// * [`LedgerError::UnknownNote`] if the leaf is unknown.
    /// * [`LedgerError::Tree`] if the tree index is inconsistent.
    #[inline]
    pub fn path(&self, leaf: &[u8; 32]) -> Result<crate::merkle::MerklePath, LedgerError> {
        let index = self
            .order
            .iter()
            .position(|x| x == leaf)
            .ok_or(LedgerError::UnknownNote)?;
        let index_u64 = u64::try_from(index).map_err(|_| LedgerError::UnknownNote)?;
        self.tree.path(index_u64).map_err(LedgerError::Tree)
    }
}

impl LedgerView for FileLedger {
    #[inline]
    fn root(&self) -> [u8; 32] {
        Self::root(self)
    }

    #[inline]
    fn contains_serial(&self, id: &SerialId) -> bool {
        self.spent.contains(id)
    }

    #[inline]
    fn get_note(&self, leaf: &[u8; 32]) -> Option<NoteRecord> {
        self.notes.get(leaf).copied()
    }
}

fn encode_note(raw: &mut [u8; NOTE_RECORD_LEN], leaf: [u8; 32], rec: &NoteRecord) {
    if let Some(slot) = raw.get_mut(..32) {
        slot.copy_from_slice(&leaf);
    }
    put_commitment(raw, 32, &rec.cv);
    put_commitment(raw, 32 + COMMITMENT_LEN, &rec.cm);
    put_commitment(raw, 32 + 2 * COMMITMENT_LEN, &rec.pk);
}

fn decode_note(raw: &[u8; NOTE_RECORD_LEN]) -> ([u8; 32], NoteRecord) {
    let mut leaf = [0u8; 32];
    if let Some(src) = raw.get(..32) {
        leaf.copy_from_slice(src);
    }
    let cv = get_commitment(raw, 32);
    let cm = get_commitment(raw, 32 + COMMITMENT_LEN);
    let pk = get_commitment(raw, 32 + 2 * COMMITMENT_LEN);
    (leaf, NoteRecord { cv, cm, pk })
}

fn read_or_empty(path: &Path) -> Result<Vec<u8>, LedgerError> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(LedgerError::Io(e)),
    }
}

fn put_commitment(raw: &mut [u8], offset: usize, c: &Commitment) {
    let mut pos = offset;
    for poly in c {
        for v in poly {
            if let Some(slot) = raw.get_mut(pos..pos + 4) {
                slot.copy_from_slice(&v.to_le_bytes());
            }
            pos += 4;
        }
    }
}

fn get_commitment(raw: &[u8], offset: usize) -> Commitment {
    let mut out: Commitment = [[0; POLY_LEN]; 20];
    let mut pos = offset;
    for poly in &mut out {
        for v in poly {
            let mut word: [u8; 4] = [0; 4];
            if let Some(src) = raw.get(pos..pos + 4) {
                word.copy_from_slice(src);
            }
            *v = u32::from_le_bytes(word);
            pos += 4;
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "sq-chain-v9-ledger-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        p
    }

    fn rec(seed: u8) -> NoteRecord {
        NoteRecord {
            cv: [[u32::from(seed); POLY_LEN]; 20],
            cm: [[u32::from(seed) + 1; POLY_LEN]; 20],
            pk: [[u32::from(seed) + 2; POLY_LEN]; 20],
        }
    }

    #[test]
    fn notes_and_spent_persist() {
        let dir = scratch("persist");
        let leaf;
        {
            let mut ledger = FileLedger::open(&dir).expect("open");
            assert!(ledger.is_empty());
            leaf = ledger.insert_note(&rec(1)).expect("note");
            assert!(ledger.mark_spent(&SerialId([9; 32])).expect("spent"));
            assert!(!ledger.mark_spent(&SerialId([9; 32])).expect("dup"));
            assert!(ledger.path(&leaf).is_ok());
        }
        let ledger = FileLedger::open(&dir).expect("reopen");
        assert_eq!(ledger.len(), 1);
        assert!(ledger.get_note(&leaf).is_some());
        assert!(ledger.contains_serial(&SerialId([9; 32])));
        assert!(ledger.root() != [0; 32]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn torn_files_fail_closed() {
        let dir = scratch("torn");
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join(NOTES_FILE), [0u8; 3]).expect("write");
        assert!(matches!(
            FileLedger::open(&dir),
            Err(LedgerError::TornFile { .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod edge_tests {
    use super::*;
    use crate::merkle::verify_path;

    fn scratch(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "sq-chain-v9-ledger-edge-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        p
    }

    fn rec(seed: u32) -> NoteRecord {
        NoteRecord::new(
            [[seed; POLY_LEN]; 20],
            [[seed + 1; POLY_LEN]; 20],
            [[seed + 2; POLY_LEN]; 20],
        )
    }

    #[test]
    fn record_layout_and_len_are_exact() {
        assert_eq!(POLY_LEN, 64);
        assert_eq!(COMMITMENT_LEN, 5_120);
        assert_eq!(NOTE_RECORD_LEN, 15_392);
        let dir = scratch("len");
        let mut ledger = FileLedger::open(&dir).expect("open");
        assert_eq!(ledger.len(), 0);
        assert!(ledger.is_empty());
        let _ = ledger.insert_note(&rec(1)).expect("insert");
        assert_eq!(ledger.len(), 1);
        assert!(!ledger.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_fields_roundtrip_exactly() {
        let dir = scratch("fields");
        let r = rec(41);
        let leaf;
        {
            let mut ledger = FileLedger::open(&dir).expect("open");
            leaf = ledger.insert_note(&r).expect("insert");
            assert_eq!(LedgerView::root(&ledger), FileLedger::root(&ledger));
        }
        let ledger = FileLedger::open(&dir).expect("reopen");
        assert_eq!(ledger.get_note(&leaf), Some(r));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_and_unknown_are_rejected() {
        let dir = scratch("dup");
        let mut ledger = FileLedger::open(&dir).expect("open");
        let r = rec(7);
        let leaf = ledger.insert_note(&r).expect("first");
        assert!(matches!(
            ledger.insert_note(&r),
            Err(LedgerError::DuplicateNote)
        ));
        assert!(matches!(
            ledger.path(&[0xAA; 32]),
            Err(LedgerError::UnknownNote)
        ));
        assert!(ledger.get_note(&leaf).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn torn_spent_fails_closed() {
        let dir = scratch("torn-spent");
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join(SPENT_FILE), [0u8; 3]).expect("write");
        assert!(matches!(
            FileLedger::open(&dir),
            Err(LedgerError::TornFile { .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_note_paths_survive_reopen() {
        let dir = scratch("multi");
        let mut leaves = Vec::new();
        {
            let mut ledger = FileLedger::open(&dir).expect("open");
            for seed in 1..=3 {
                leaves.push(ledger.insert_note(&rec(seed)).expect("note"));
            }
            let root = ledger.root();
            for leaf in &leaves {
                let path = ledger.path(leaf).expect("path");
                assert!(verify_path(leaf, &path, &root));
            }
        }
        let ledger = FileLedger::open(&dir).expect("reopen");
        let root = ledger.root();
        for leaf in &leaves {
            assert!(ledger.get_note(leaf).is_some());
            let path = ledger.path(leaf).expect("path after reopen");
            assert!(verify_path(leaf, &path, &root));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
