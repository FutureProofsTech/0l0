// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE (in sq-pq).

//! Persistent ledger backend: the production [`crate::tx::LedgerView`].
//!
//! [`FileLedger`] keeps the three pieces of consensus state every validator
//! needs — the note Merkle tree, the note bodies by leaf, and the
//! spent-nullifier set — in an append-only directory (`leaves.dat`, 32 B
//! per note leaf; `notes.dat`, 5408 B per note body; `spent.dat`,
//! 32 B per serial id). Mutations append + `fsync` before returning, so a
//! crash loses at most un-`fsync`ed tail bytes, and [`FileLedger::open`]
//! refuses to open torn files (fail-closed: lengths must be multiples of
//! the record size — operator intervention, never silent truncation).
//!
//! Crash model: each record is one small `write` + `sync_all`; a torn
//! tail can only come from a crash mid-flush, and open rejects it. No
//! compaction, no locking (single writer — run one validator process per
//! directory; concurrent writers corrupt the append offset and fail the
//! length check on next open, loudly).
//!
//! Nothing here is consensus-critical cryptography (roots and serials are
//! recomputed from zero on open and checked by [`crate::tx::validate`]);
//! a corrupt ledger can halt a node but can never forge validity.

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::keys::{Address, ADDR_POLYS};
use crate::merkle::{MerklePath, MerkleTree};
use crate::nullifier::SerialId;
use crate::tx::{LedgerView, NoteRecord};
use sq_pq::commit::Commitment;
use sq_pq::params::N_ROWS;
use sq_pq::ring::{Poly, NCOEFFS};

const LEAVES_FILE: &str = "leaves.dat";
const NOTES_FILE: &str = "notes.dat";
const SPENT_FILE: &str = "spent.dat";
const RECORD_LEN: usize = 32;
/// `leaf (32) ‖ cv ‖ cm ‖ pk` (flat LE32; lengths from consensus params,
/// currently 5408 — pinned by `note_record_len_pins_params`).
const NOTE_RECORD_LEN: usize =
    32 + N_ROWS * NCOEFFS * 4 + N_ROWS * NCOEFFS * 4 + ADDR_POLYS * NCOEFFS * 4;

/// Ledger failures (all fail-closed; no panics on any input or I/O state).
#[derive(Debug)]
pub enum LedgerError {
    /// Filesystem failure (permissions, full disk, missing dir mid-run).
    Io(std::io::Error),
    /// Torn tail (file length not a multiple of 32 — crash mid-flush or
    /// foreign writer; repair by hand, never auto-truncated).
    TornFile {
        /// Which file failed the length check.
        file: &'static str,
        /// Offending length in bytes.
        len: usize,
    },
    /// Merkle engine refusal (propagated `sq-pq` error, e.g. full tree).
    Tree(sq_pq::error::Error),
}

impl core::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "ledger I/O: {e}"),
            Self::TornFile { file, len } => {
                write!(f, "ledger {file} torn tail ({len} bytes)")
            }
            Self::Tree(e) => write!(f, "ledger tree: {e:?}"),
        }
    }
}

impl From<std::io::Error> for LedgerError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// File-backed validator ledger (single writer, crash-consistent).
#[derive(Debug)]
pub struct FileLedger {
    dir: PathBuf,
    tree: MerkleTree,
    leaves: u64,
    notes: HashMap<[u8; 32], NoteRecord>,
    spent: HashSet<SerialId>,
}

fn read_records(dir: &Path, file: &'static str) -> Result<Vec<[u8; 32]>, LedgerError> {
    let path: PathBuf = dir.join(file);
    // Missing journal on first open is normal (empty ledger); any other
    // I/O state propagates, and torn tails always fail below.
    let bytes: Vec<u8> = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(LedgerError::Io(e)),
    };
    if !bytes.len().is_multiple_of(RECORD_LEN) {
        return Err(LedgerError::TornFile {
            file,
            len: bytes.len(),
        });
    }
    let mut out: Vec<[u8; 32]> = Vec::with_capacity(bytes.len() / RECORD_LEN);
    for chunk in bytes.as_chunks::<RECORD_LEN>().0 {
        out.push(*chunk);
    }
    Ok(out)
}

fn append_record(dir: &Path, file: &'static str, rec: &[u8; 32]) -> Result<(), LedgerError> {
    let mut f: fs::File = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(file))?;
    f.write_all(rec)?;
    f.sync_all()?;
    Ok(())
}

/// Read + decode the note journal (fail-closed on torn tails).
fn read_note_records(dir: &Path) -> Result<Vec<([u8; 32], NoteRecord)>, LedgerError> {
    let path: PathBuf = dir.join(NOTES_FILE);
    let bytes: Vec<u8> = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(LedgerError::Io(e)),
    };
    if !bytes.len().is_multiple_of(NOTE_RECORD_LEN) {
        return Err(LedgerError::TornFile {
            file: NOTES_FILE,
            len: bytes.len(),
        });
    }
    let mut out: Vec<([u8; 32], NoteRecord)> =
        Vec::with_capacity(bytes.len() / NOTE_RECORD_LEN);
    for chunk in bytes.chunks_exact(NOTE_RECORD_LEN) {
        out.push(decode_note(chunk)?);
    }
    Ok(out)
}

/// Flat-encode a note record (`leaf ‖ cv ‖ cm ‖ pk`, LE32 polys).
fn encode_note(leaf: &[u8; 32], rec: &NoteRecord) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::with_capacity(NOTE_RECORD_LEN);
    v.extend_from_slice(leaf);
    for poly in rec.cv.iter().chain(rec.cm.iter()).chain(rec.pk.0.iter()) {
        for c in poly {
            v.extend_from_slice(&c.to_le_bytes());
        }
    }
    v
}

/// Decode [`encode_note`] output (length-checked by the caller via the
/// torn-tail gate; malformed lengths fail closed here too).
fn decode_note(raw: &[u8]) -> Result<([u8; 32], NoteRecord), LedgerError> {
    fn get_polys<const N: usize>(
        raw: &[u8],
        pos: &mut usize,
    ) -> Result<[Poly; N], LedgerError> {
        let mut out: [Poly; N] = [[0; NCOEFFS]; N];
        for poly in &mut out {
            for c in poly.iter_mut() {
                if *pos + 4 > raw.len() {
                    return Err(LedgerError::TornFile {
                        file: NOTES_FILE,
                        len: raw.len(),
                    });
                }
                let mut b: [u8; 4] = [0; 4];
                b.copy_from_slice(&raw[*pos..*pos + 4]);
                *pos += 4;
                *c = u32::from_le_bytes(b);
            }
        }
        Ok(out)
    }
    if raw.len() != NOTE_RECORD_LEN {
        return Err(LedgerError::TornFile {
            file: NOTES_FILE,
            len: raw.len(),
        });
    }
    let mut leaf: [u8; 32] = [0; 32];
    leaf.copy_from_slice(&raw[..32]);
    let mut pos: usize = 32;
    let cv: Commitment = get_polys(raw, &mut pos)?;
    let cm: Commitment = get_polys(raw, &mut pos)?;
    let pk: [Poly; ADDR_POLYS] = get_polys(raw, &mut pos)?;
    Ok((leaf, NoteRecord { cv, cm, pk: Address(pk) }))
}

impl FileLedger {
    /// Open (or create) the ledger directory, replaying all journals.
    ///
    /// # Errors
    /// * [`LedgerError::Io`] if the directory/files are unreadable.
    /// * [`LedgerError::TornFile`] on a torn tail (fail-closed).
    /// * [`LedgerError::Tree`] if leaf replay overflows the tree.
    pub fn open(dir: &Path) -> Result<Self, LedgerError> {
        fs::create_dir_all(dir)?;
        let mut tree: MerkleTree = MerkleTree::new();
        let mut leaves: u64 = 0;
        for leaf in read_records(dir, LEAVES_FILE)? {
            tree.insert(leaf).map_err(LedgerError::Tree)?;
            leaves += 1;
        }
        let mut notes: HashMap<[u8; 32], NoteRecord> = HashMap::new();
        for (leaf, rec) in read_note_records(dir)? {
            // First body wins (same leaf = same note — a conflicting
            // body needs a hash break; replay keeps the earliest).
            notes.entry(leaf).or_insert(rec);
        }
        let mut spent: HashSet<SerialId> = HashSet::new();
        for rec in read_records(dir, SPENT_FILE)? {
            spent.insert(SerialId(rec));
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            tree,
            leaves,
            notes,
            spent,
        })
    }

    /// Append a note leaf; returns its index. Durable on return (`fsync`).
    ///
    /// # Errors
    /// * [`LedgerError::Io`] on write/sync failure (state unchanged —
    ///   the in-memory tree updates only after the journal lands).
    /// * [`LedgerError::Tree`] if the tree is full.
    pub fn insert_leaf(&mut self, leaf: [u8; 32]) -> Result<u64, LedgerError> {
        append_record(&self.dir, LEAVES_FILE, &leaf)?;
        let idx: u64 = self.tree.insert(leaf).map_err(LedgerError::Tree)?;
        self.leaves = idx + 1;
        Ok(idx)
    }

    /// Index a note body by leaf (called as outputs land — validators
    /// need every live note's body for future input lookups). Durable on
    /// return (`fsync`). Returns `false` (no write) if the leaf is already
    /// indexed — first body wins (same leaf = same note).
    ///
    /// # Errors
    /// * [`LedgerError::Io`] on write/sync failure (state unchanged).
    pub fn insert_note(
        &mut self,
        leaf: [u8; 32],
        cv: Commitment,
        cm: Commitment,
        pk: Address,
    ) -> Result<bool, LedgerError> {
        if self.notes.contains_key(&leaf) {
            return Ok(false);
        }
        let rec: NoteRecord = NoteRecord { cv, cm, pk };
        let bytes: Vec<u8> = encode_note(&leaf, &rec);
        let mut f: fs::File = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join(NOTES_FILE))?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        self.notes.insert(leaf, rec);
        Ok(true)
    }

    /// Membership path for a leaf index.
    ///
    /// # Errors
    /// * [`LedgerError::Tree`] on unknown index (propagated engine error).
    pub fn path(&self, index: u64) -> Result<MerklePath, LedgerError> {
        self.tree.path(index).map_err(LedgerError::Tree)
    }

    /// Mark a serial spent. Returns `false` (no write) if already spent —
    /// callers treat that as double-spend rejection, not an error.
    ///
    /// # Errors
    /// * [`LedgerError::Io`] on write/sync failure.
    pub fn mark_spent(&mut self, id: &SerialId) -> Result<bool, LedgerError> {
        if self.spent.contains(id) {
            return Ok(false);
        }
        append_record(&self.dir, SPENT_FILE, &id.0)?;
        self.spent.insert(*id);
        Ok(true)
    }

    /// Committed leaf count (replay-verified on open).
    #[must_use]
    pub const fn leaf_count(&self) -> u64 {
        self.leaves
    }
}

impl LedgerView for FileLedger {
    fn root(&self) -> [u8; 32] {
        self.tree.root()
    }
    fn contains_serial(&self, id: &SerialId) -> bool {
        self.spent.contains(id)
    }
    fn get_note(&self, leaf: &[u8; 32]) -> Option<NoteRecord> {
        self.notes.get(leaf).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::{FileLedger, LedgerError};
    use crate::merkle::verify_path;
    use crate::nullifier::SerialId;
    use crate::tx::LedgerView;
    use std::fs;
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    static LEDGER_SEQ: AtomicU64 = AtomicU64::new(0);

    fn scratch_dir() -> std::path::PathBuf {
        let id: u64 = LEDGER_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir: std::path::PathBuf = std::env::temp_dir().join(format!(
            "sq-chain-ledger-test-{}-{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn persist_reopen_roundtrip() {
        let dir = scratch_dir();
        let mut led = FileLedger::open(&dir).expect("open");
        assert_eq!(led.leaf_count(), 0);
        let mut leaves: Vec<[u8; 32]> = Vec::new();
        for i in 0..16u8 {
            let mut leaf: [u8; 32] = [0; 32];
            leaf[0] = i;
            leaf[1] = 0xA5;
            let idx: u64 = led.insert_leaf(leaf).expect("insert");
            assert_eq!(idx, u64::from(i));
            leaves.push(leaf);
        }
        let root: [u8; 32] = led.root();
        for (i, leaf) in leaves.iter().enumerate() {
            let path = led.path(i as u64).expect("path");
            assert!(verify_path(leaf, &path, &root));
        }
        assert!(led.mark_spent(&SerialId([7; 32])).expect("spend"));
        assert!(!led.mark_spent(&SerialId([7; 32])).expect("re-spend"));
        assert!(led.contains_serial(&SerialId([7; 32])));
        assert!(!led.contains_serial(&SerialId([8; 32])));
        drop(led);
        // Reopen: roots, paths, and spent set survive.
        let led2 = FileLedger::open(&dir).expect("reopen");
        assert_eq!(led2.leaf_count(), 16);
        assert_eq!(led2.root(), root);
        for (i, leaf) in leaves.iter().enumerate() {
            let path = led2.path(i as u64).expect("path");
            assert!(verify_path(leaf, &path, &root));
        }
        assert!(led2.contains_serial(&SerialId([7; 32])));
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn torn_tail_fails_closed() {
        let dir = scratch_dir();
        let mut led = FileLedger::open(&dir).expect("open");
        led.insert_leaf([1; 32]).expect("insert");
        drop(led);
        // Simulate crash mid-flush: one stray byte past a record boundary.
        let mut f: fs::File = fs::OpenOptions::new()
            .append(true)
            .open(dir.join("leaves.dat"))
            .expect("open journal");
        f.write_all(&[0xFF]).expect("write");
        drop(f);
        match FileLedger::open(&dir) {
            Err(LedgerError::TornFile { file, len }) => {
                assert_eq!(file, "leaves.dat");
                assert_eq!(len, 33);
            }
            other => panic!("must fail closed, got {other:?}"),
        }
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn note_record_len_pins_params() {
        // 32 + 9·64·4 + 9·64·4 + 3·64·4 = 5408. If params change, the
        // journal format version must change with them (not silently).
        assert_eq!(super::NOTE_RECORD_LEN, 5408);
    }

    #[test]
    fn note_index_roundtrip_and_persist() {
        use crate::tx::NoteRecord;
        let dir = scratch_dir();
        let mut led = FileLedger::open(&dir).expect("open");
        let cv = [[7u32; 64]; 9];
        let cm = [[9u32; 64]; 9];
        let pk = crate::keys::Address([[3u32; 64]; 3]);
        assert!(led.insert_note([0xAA; 32], cv, cm, pk).expect("insert"));
        // Idempotent re-insert (first wins, no duplicate write).
        assert!(!led.insert_note([0xAA; 32], cv, cm, pk).expect("re-insert"));
        assert_eq!(
            led.get_note(&[0xAA; 32]),
            Some(NoteRecord { cv, cm, pk })
        );
        assert_eq!(led.get_note(&[0xBB; 32]), None);
        drop(led);
        let led2 = FileLedger::open(&dir).expect("reopen");
        assert_eq!(
            led2.get_note(&[0xAA; 32]),
            Some(NoteRecord { cv, cm, pk })
        );
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn torn_notes_tail_fails_closed() {
        let dir = scratch_dir();
        let mut led = FileLedger::open(&dir).expect("open");
        let pk = crate::keys::Address([[3u32; 64]; 3]);
        led.insert_note([0xAA; 32], [[7u32; 64]; 9], [[9u32; 64]; 9], pk)
            .expect("insert");
        drop(led);
        let mut f: fs::File = fs::OpenOptions::new()
            .append(true)
            .open(dir.join("notes.dat"))
            .expect("open journal");
        f.write_all(&[0xFF]).expect("write");
        drop(f);
        match FileLedger::open(&dir) {
            Err(LedgerError::TornFile { file, len }) => {
                assert_eq!(file, "notes.dat");
                assert_eq!(len, super::NOTE_RECORD_LEN + 1);
            }
            other => panic!("must fail closed, got {other:?}"),
        }
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn empty_ledger_opens_with_genesis_root() {
        let dir = scratch_dir();
        let led = FileLedger::open(&dir).expect("open");
        assert_eq!(led.root(), crate::merkle::MerkleTree::new().root());
        assert_eq!(led.leaf_count(), 0);
        fs::remove_dir_all(&dir).expect("cleanup");
    }
}
