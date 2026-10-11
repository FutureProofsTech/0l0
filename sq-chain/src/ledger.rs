// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE (in sq-pq).

//! Persistent ledger backend: the production [`crate::tx::LedgerView`].
//!
//! [`FileLedger`] keeps the consensus state every validator needs — the
//! note Merkle tree (file-backed levels, zero RAM), the note bodies by
//! leaf, and the spent-nullifier set — in a directory (`levels/` per-level
//! node files, `roots.dat` commit journal, `notes.dat` bodies,
//! `spent.dat` serial ids).
//!
//! Crash model: the root journal (`roots.dat`, one 40 B record per insert,
//! `fsync`ed last) is the commit point. A crash can only leave torn tails
//! past the committed leaf count, and [`FileLedger::open`] truncates every
//! level file to its deterministic length — torn tails self-repair at any
//! length instead of failing closed. The root journal (no deterministic
//! length) still fails closed on non-multiple lengths, as do level files
//! SHORTER than committed state (manual deletion): garbage, never silent
//! repair. Storage writes are single small
//! record writes + `sync_all`, same threat model as the original journals.
//!
//! No compaction, no locking (single writer — run one validator process per
//! directory; concurrent writers corrupt offsets and fail the length checks
//! on next open, loudly). `leaves.dat` (v1 journal) is gone: leaves are
//! recoverable from `notes.dat` via `cm`, and the tree no longer needs a
//! leaf log (reads are positional by index).
//!
//! Nothing here is consensus-critical cryptography (roots and serials are
//! checked by [`crate::tx::validate`]); a corrupt ledger can halt a node
//! but can never forge validity.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::keys::{Address, ADDR_POLYS};
use crate::merkle::{default_hash, genesis_root, hash_pair, MerklePath};
use crate::nullifier::SerialId;
use crate::tx::{LedgerView, NoteRecord};
use crate::TREE_DEPTH;
use sq_pq::commit::Commitment;
use sq_pq::params::N_ROWS;
use sq_pq::ring::{Poly, NCOEFFS};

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
        file: String,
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
    tree: LevelStore,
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
            file: file.to_owned(),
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
            file: NOTES_FILE.to_owned(),
            len: bytes.len(),
        });
    }
    let mut out: Vec<([u8; 32], NoteRecord)> = Vec::with_capacity(bytes.len() / NOTE_RECORD_LEN);
    for chunk in bytes.as_chunks::<NOTE_RECORD_LEN>().0 {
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
    fn get_polys<const N: usize>(raw: &[u8], pos: &mut usize) -> Result<[Poly; N], LedgerError> {
        let mut out: [Poly; N] = [[0; NCOEFFS]; N];
        for poly in &mut out {
            for c in poly.iter_mut() {
                if *pos + 4 > raw.len() {
                    return Err(LedgerError::TornFile {
                        file: NOTES_FILE.to_owned(),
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
            file: NOTES_FILE.to_owned(),
            len: raw.len(),
        });
    }
    let mut leaf: [u8; 32] = [0; 32];
    leaf.copy_from_slice(&raw[..32]);
    let mut pos: usize = 32;
    let cv: Commitment = get_polys(raw, &mut pos)?;
    let cm: Commitment = get_polys(raw, &mut pos)?;
    let pk: [Poly; ADDR_POLYS] = get_polys(raw, &mut pos)?;
    Ok((
        leaf,
        NoteRecord {
            cv,
            cm,
            pk: Address(pk),
        },
    ))
}

const LEVELS_DIR: &str = "levels";
const ROOTS_FILE: &str = "roots.dat";
/// `root (32) ‖ leaf-count u64 LE` commit record.
const ROOT_RECORD_LEN: usize = 40;

/// Deterministic slot count at `level` for `count` leaves (level files
/// always hold exactly this many 32 B slots after open).
const fn level_slots(count: u64, level: usize) -> u64 {
    count.div_ceil(1u64 << level)
}

/// File-backed Merkle levels: the zero-RAM tree backend (see
/// `../0l0_chain/pruning.md` P1a).
///
/// Dense positional files (`levels/00.dat` … `levels/31.dat`: slot `i`
/// at byte `i*32`, every slot written including defaults) plus the
/// append-only root journal (`roots.dat`, the commit point). Reads past
/// the committed length return the level default — exact
/// [`crate::merkle::MerkleTree`] node semantics, including
/// default-sibling paths on odd counts. File handles stay open
/// (`RefCell`: single-writer process, `&self` API preserved — no
/// reentrant borrows anywhere below). Every insert writes levels, then
/// the root record, `fsync`ing levels-before-root, so a crash can only
/// leave a torn tail past the committed count (repaired by truncation
/// on open, deterministically).
#[derive(Debug)]
struct LevelStore {
    /// Level files `0..32` then the root journal (index 32).
    files: RefCell<Vec<fs::File>>,
    count: u64,
    root: [u8; 32],
}

fn level_file_name(level: usize) -> String {
    format!("{LEVELS_DIR}/{level:02}.dat")
}

impl LevelStore {
    /// Open (or create) the level store, repairing torn tails.
    ///
    /// Reads the last root-journal record as the commit point, truncates
    /// every level file to its deterministic length, and caches root and
    /// count (no rehashing — open cost is O(levels), not O(leaves)).
    ///
    /// # Errors
    /// * [`LedgerError::Io`] if the directory/files are unreadable.
    /// * [`LedgerError::TornFile`] on non-multiple lengths, level files
    ///   shorter than committed state, or data without a root journal
    ///   (fail-closed: garbage or manual deletion, never silent repair).
    fn open(dir: &Path) -> Result<Self, LedgerError> {
        let ldir: PathBuf = dir.join(LEVELS_DIR);
        fs::create_dir_all(&ldir)?;
        let rbytes: Vec<u8> = match fs::read(dir.join(ROOTS_FILE)) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(LedgerError::Io(e)),
        };
        if !rbytes.len().is_multiple_of(ROOT_RECORD_LEN) {
            return Err(LedgerError::TornFile {
                file: ROOTS_FILE.to_owned(),
                len: rbytes.len(),
            });
        }
        let (root, count): ([u8; 32], u64) =
            rbytes.as_chunks::<ROOT_RECORD_LEN>().0.last().map_or_else(
                || (genesis_root(), 0),
                |rec| {
                    let mut r: [u8; 32] = [0; 32];
                    r.copy_from_slice(&rec[..32]);
                    let mut c: [u8; 8] = [0; 8];
                    c.copy_from_slice(&rec[32..]);
                    (r, u64::from_le_bytes(c))
                },
            );
        // Metadata lengths are `u64`; `TornFile.len` is `usize` (a file
        // bigger than the address space is corrupt-or-hostile by
        // definition — fail closed as I/O, not truncation).
        fn len_usize(len: u64) -> Result<usize, LedgerError> {
            usize::try_from(len).map_err(|_| {
                LedgerError::Io(std::io::Error::new(
                    std::io::ErrorKind::FileTooLarge,
                    "ledger file exceeds address space",
                ))
            })
        }
        let mut files: Vec<fs::File> = Vec::with_capacity(TREE_DEPTH + 1);
        for level in 0..TREE_DEPTH {
            let f: fs::File = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(ldir.join(format!("{level:02}.dat")))
                .map_err(LedgerError::Io)?;
            let len: u64 = f.metadata().map_err(LedgerError::Io)?.len();
            if rbytes.is_empty() && len > 0 {
                // Data without a commit point: manual deletion of the
                // journal (or a foreign writer) — fail closed.
                return Err(LedgerError::TornFile {
                    file: level_file_name(level),
                    len: len_usize(len)?,
                });
            }
            files.push(f);
        }
        let roots: fs::File = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(dir.join(ROOTS_FILE))
            .map_err(LedgerError::Io)?;
        files.push(roots);
        let store: Self = Self {
            files: RefCell::new(files),
            count,
            root,
        };
        // Deterministic torn-tail repair (see module docs).
        for level in 0..TREE_DEPTH {
            let want: u64 = level_slots(count, level) * 32;
            let len: u64 = store.file_len(level)?;
            if len < want {
                return Err(LedgerError::TornFile {
                    file: level_file_name(level),
                    len: len_usize(len)?,
                });
            }
            if len > want {
                store.files.borrow_mut()[level]
                    .set_len(want)
                    .map_err(LedgerError::Io)?;
            }
        }
        Ok(store)
    }

    fn file_len(&self, index: usize) -> Result<u64, LedgerError> {
        self.files.borrow()[index]
            .metadata()
            .map_err(LedgerError::Io)
            .map(|m| m.len())
    }

    /// Read slot `(level, index)`, or the level default past committed
    /// data (exact `MerkleTree::node` semantics).
    fn read_or_default(&self, level: usize, index: u64) -> Result<[u8; 32], LedgerError> {
        if index >= level_slots(self.count, level) {
            return Ok(default_hash(level));
        }
        let mut slot: [u8; 32] = [0; 32];
        let mut files = self.files.borrow_mut();
        files[level]
            .seek(SeekFrom::Start(index * 32))
            .map_err(LedgerError::Io)?;
        files[level]
            .read_exact(&mut slot)
            .map_err(LedgerError::Io)?;
        Ok(slot)
    }

    /// Write slot `(level, index)` (append or in-place overwrite —
    /// interior nodes mutate until their subtree fills; single-sector,
    /// root-commit-ordered, same threat model as the journals).
    fn write_slot(&self, level: usize, index: u64, hash: &[u8; 32]) -> Result<(), LedgerError> {
        let mut files = self.files.borrow_mut();
        files[level]
            .seek(SeekFrom::Start(index * 32))
            .map_err(LedgerError::Io)?;
        files[level].write_all(hash).map_err(LedgerError::Io)?;
        Ok(())
    }

    /// Append a leaf; returns its index. Durable on return: levels, then
    /// the root record, `fsync`ed in that order (root is the commit point).
    ///
    /// # Errors
    /// * [`LedgerError::Io`] on write/sync failure.
    /// * [`LedgerError::Tree`] if the tree is full (2^32 leaves).
    fn insert(&mut self, leaf: [u8; 32]) -> Result<u64, LedgerError> {
        if self.count >= (1u64 << 32) {
            return Err(LedgerError::Tree(sq_pq::error::Error::InvalidParams));
        }
        let idx: u64 = self.count;
        self.write_slot(0, idx, &leaf)?;
        // Mirror `MerkleTree::insert` level walk exactly (dense writes:
        // every slot, including defaults, so files stay positional).
        let mut h: [u8; 32] = leaf;
        let mut i: u64 = idx;
        for level in 1..TREE_DEPTH {
            let (l, r): ([u8; 32], [u8; 32]) = if i.is_multiple_of(2) {
                (h, self.read_or_default(level - 1, i + 1)?)
            } else {
                (self.read_or_default(level - 1, i - 1)?, h)
            };
            h = hash_pair(&l, &r);
            self.write_slot(level, i / 2, &h)?;
            i /= 2;
        }
        let root: [u8; 32] = {
            // Count first: post-insert reads describe the new slots
            // (a root-write failure below rolls this back exactly).
            self.count += 1;
            hash_pair(
                &self.read_or_default(TREE_DEPTH - 1, 0)?,
                &self.read_or_default(TREE_DEPTH - 1, 1)?,
            )
        };
        let mut rec: [u8; ROOT_RECORD_LEN] = [0; ROOT_RECORD_LEN];
        rec[..32].copy_from_slice(&root);
        rec[32..].copy_from_slice(&self.count.to_le_bytes());
        let committed: Result<(), LedgerError> = (|| {
            let mut files = self.files.borrow_mut();
            files[TREE_DEPTH].write_all(&rec).map_err(LedgerError::Io)?;
            // Levels before root (commit order); then the root record.
            for f in files.iter_mut().take(TREE_DEPTH) {
                f.sync_all().map_err(LedgerError::Io)?;
            }
            files[TREE_DEPTH].sync_all().map_err(LedgerError::Io)?;
            Ok(())
        })();
        if committed.is_err() {
            self.count -= 1;
            return committed.map(|()| idx);
        }
        self.root = root;
        Ok(idx)
    }

    /// Current root (cached on insert — no I/O).
    #[must_use]
    pub const fn root(&self) -> [u8; 32] {
        self.root
    }

    /// Inclusion path for a stored leaf index.
    ///
    /// # Errors
    /// * [`LedgerError::Tree`] on unknown index (same contract as
    ///   `MerkleTree::path`).
    fn path(&self, index: u64) -> Result<MerklePath, LedgerError> {
        if index >= self.count {
            return Err(LedgerError::Tree(sq_pq::error::Error::InvalidParams));
        }
        let mut siblings: [[u8; 32]; TREE_DEPTH] = [[0; 32]; TREE_DEPTH];
        let mut is_left: [bool; TREE_DEPTH] = [false; TREE_DEPTH];
        let mut i: u64 = index;
        for level in 0..TREE_DEPTH {
            if i.is_multiple_of(2) {
                siblings[level] = self.read_or_default(level, i + 1)?;
                is_left[level] = true;
            } else {
                siblings[level] = self.read_or_default(level, i - 1)?;
                is_left[level] = false;
            }
            i /= 2;
        }
        Ok(MerklePath { siblings, is_left })
    }
}

impl FileLedger {
    /// Open (or create) the ledger directory: level store (torn tails
    /// repaired deterministically), note journal replay, spent journal
    /// replay.
    ///
    /// # Errors
    /// * [`LedgerError::Io`] if the directory/files are unreadable.
    /// * [`LedgerError::TornFile`] on garbage lengths or data without a
    ///   root journal (fail-closed).
    pub fn open(dir: &Path) -> Result<Self, LedgerError> {
        fs::create_dir_all(dir)?;
        let tree: LevelStore = LevelStore::open(dir)?;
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
            notes,
            spent,
        })
    }

    /// Append a note leaf; returns its index. Durable on return (levels,
    /// then the root record, `fsync`ed in that order).
    ///
    /// # Errors
    /// * [`LedgerError::Io`] on write/sync failure (in-memory count rolls
    ///   back exactly; files self-repair on next open).
    /// * [`LedgerError::Tree`] if the tree is full.
    pub fn insert_leaf(&mut self, leaf: [u8; 32]) -> Result<u64, LedgerError> {
        self.tree.insert(leaf)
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
    /// * [`LedgerError::Tree`] on unknown index (same contract as the
    ///   in-RAM tree).
    pub fn path(&self, index: u64) -> Result<MerklePath, LedgerError> {
        self.tree.path(index)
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

    /// Committed leaf count (from the root journal — no replay cost).
    #[must_use]
    pub fn leaf_count(&self) -> u64 {
        self.tree.count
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
    fn torn_roots_tail_fails_closed() {
        // The root journal is the commit point: a torn tail means the
        // commit record itself is garbage — fail closed (no truncation).
        let dir = scratch_dir();
        let mut led = FileLedger::open(&dir).expect("open");
        led.insert_leaf([1; 32]).expect("insert");
        drop(led);
        let mut f: fs::File = fs::OpenOptions::new()
            .append(true)
            .open(dir.join("roots.dat"))
            .expect("open journal");
        f.write_all(&[0xFF]).expect("write");
        drop(f);
        match FileLedger::open(&dir) {
            Err(LedgerError::TornFile { file, len }) => {
                assert_eq!(file, "roots.dat");
                assert_eq!(len, 41);
            }
            other => panic!("must fail closed, got {other:?}"),
        }
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn torn_level_tail_self_repairs() {
        // Crash mid-insert leaves a torn tail past the committed count:
        // open truncates deterministically and root/paths are intact.
        let dir = scratch_dir();
        let mut led = FileLedger::open(&dir).expect("open");
        let mut leaves: Vec<[u8; 32]> = Vec::new();
        for i in 0..5u8 {
            let mut leaf: [u8; 32] = [0; 32];
            leaf[0] = i;
            led.insert_leaf(leaf).expect("insert");
            leaves.push(leaf);
        }
        let root: [u8; 32] = led.root();
        drop(led);
        // Simulate crash mid-flush: 33 stray bytes past level-0 data
        // (5 slots = 160 B → 193 B, not a multiple of 32 either way).
        let mut f: fs::File = fs::OpenOptions::new()
            .append(true)
            .open(dir.join("levels").join("00.dat"))
            .expect("open level");
        f.write_all(&[0xFF; 33]).expect("write");
        drop(f);
        let led2 = FileLedger::open(&dir).expect("reopen repairs");
        assert_eq!(led2.root(), root);
        assert_eq!(led2.leaf_count(), 5);
        for (i, leaf) in leaves.iter().enumerate() {
            let path = led2.path(i as u64).expect("path");
            assert!(verify_path(leaf, &path, &root));
        }
        // Repaired on disk, not just in memory.
        let len: u64 = fs::metadata(dir.join("levels").join("00.dat"))
            .expect("stat")
            .len();
        assert_eq!(len, 5 * 32);
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn data_without_journal_fails_closed() {
        // Level data with no root journal (deleted journal / foreign
        // writer): no commit point exists — fail closed.
        let dir = scratch_dir();
        fs::create_dir_all(dir.join("levels")).expect("mkdir");
        fs::write(dir.join("levels").join("00.dat"), [9; 32]).expect("write");
        match FileLedger::open(&dir) {
            Err(LedgerError::TornFile { file, len }) => {
                assert_eq!(file, "levels/00.dat");
                assert_eq!(len, 32);
            }
            other => panic!("must fail closed, got {other:?}"),
        }
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn file_tree_matches_mem_tree() {
        use crate::merkle::MerkleTree;
        // Differential: file-backed levels agree with the in-RAM tree on
        // roots and every path, across default-sibling edges (odd counts,
        // powers of two ± 1). Deterministic LCG leaves (no RNG dep).
        let dir = scratch_dir();
        let mut file = FileLedger::open(&dir).expect("open");
        let mut mem: MerkleTree = MerkleTree::new();
        assert_eq!(file.root(), mem.root(), "genesis roots match");
        let mut s: u64 = 0x1234_5678_9ABC_DEF0;
        let mut leaves: Vec<[u8; 32]> = Vec::new();
        for n in 1..=100u64 {
            s = s
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let mut leaf: [u8; 32] = [0; 32];
            leaf[..8].copy_from_slice(&s.to_le_bytes());
            leaf[8..16].copy_from_slice(&(s ^ 0x9E37_79B9_7F4A_7C15).to_le_bytes());
            let i_file: u64 = file.insert_leaf(leaf).expect("file insert");
            let i_mem: u64 = mem
                .insert(leaf)
                .map_err(|_| "mem full")
                .expect("mem insert");
            assert_eq!(i_file, i_mem);
            leaves.push(leaf);
            if matches!(n, 1 | 2 | 3 | 5 | 8 | 9 | 17 | 100) {
                let root: [u8; 32] = mem.root();
                assert_eq!(file.root(), root, "root matches at {n} leaves");
                assert_eq!(file.leaf_count(), n);
                for (k, lf) in leaves.iter().enumerate() {
                    let pf = file.path(k as u64).expect("file path");
                    let pm = mem.path(k as u64).expect("mem path");
                    assert_eq!(pf, pm, "path matches at leaf {k} ({n} total)");
                    assert!(verify_path(lf, &pf, &root));
                }
            }
        }
        drop(file);
        // Persistence: reopened backend serves identical roots/paths.
        let file2 = FileLedger::open(&dir).expect("reopen");
        assert_eq!(file2.root(), mem.root());
        assert_eq!(file2.leaf_count(), 100);
        for (k, lf) in leaves.iter().enumerate() {
            let p = file2.path(k as u64).expect("path");
            assert!(verify_path(lf, &p, &mem.root()));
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
        assert_eq!(led.get_note(&[0xAA; 32]), Some(NoteRecord { cv, cm, pk }));
        assert_eq!(led.get_note(&[0xBB; 32]), None);
        drop(led);
        let led2 = FileLedger::open(&dir).expect("reopen");
        assert_eq!(led2.get_note(&[0xAA; 32]), Some(NoteRecord { cv, cm, pk }));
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
