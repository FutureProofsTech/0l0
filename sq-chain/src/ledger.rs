// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! Persistent ledger backend: the production [`crate::v8_tx::LedgerView`].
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
//! checked by [`crate::v8_tx::validate`]); a corrupt ledger can halt a node
//! but can never forge validity.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::keys::{Address, ADDR_POLYS};
use crate::merkle::{default_hash, genesis_root, hash_pair, MerklePath};
use crate::nullifier::SerialId;
use crate::v8_tx::{LedgerView, NoteRecord};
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
        // Metadata lengths are `u64`; `TornFile.len` is `usize` (see
        // module-level `len_usize`).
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

/// File-backed validator ledger (single writer, crash-consistent).
#[derive(Debug)]
pub struct FileLedger {
    dir: PathBuf,
    tree: LevelStore,
    notes: NotesStore,
    spent: SpentStore,
    tip: u64,
}

/// Chain tip journal (`meta.dat`): one u64 LE height. Torn (≠8 B) fails
/// closed — an unknown tip would silently stall pruning.
const META_FILE: &str = "meta.dat";
/// Spend-height journal (`spend_heights.dat`): `leaf (32) ‖ spend height
/// u64 LE` (40 B) per spend. Rewritten compacted on every finalize that
/// prunes (steady size = the unpruned window); torn tails truncate like
/// every journal here.
const HEIGHTS_FILE: &str = "spend_heights.dat";
const HEIGHT_RECORD_LEN: usize = 40;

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

fn notes_idx_name(part: usize) -> String {
    format!("{NOTES_DIR}/idx_{part:02x}.dat")
}

/// Tail record: `leaf (32) ‖ body offset u64 LE` (40 B).
const NOTE_TAIL_LEN: usize = 40;
/// Tombstone offset: pruned bodies point nowhere. Never written to an
/// index base (merges drop tombstoned leaves); only tail journals carry
/// it, always superseded-or-equal by position (latest wins).
const TOMBSTONE: u64 = u64::MAX;
/// Free-slot stack (`notes_free.dat`): pruned body offsets available for
/// reuse, LIFO, u64 LE each. Slots are uniform (5408 B) so reuse never
/// fragments. Crash-torn tails truncate like every journal.
const FREE_FILE: &str = "notes_free.dat";
/// Merge I/O chunk (records per streaming read — bounds transient RAM
/// regardless of partition size).
const MERGE_CHUNK_RECORDS: usize = 4096;

const SPENT_DIR: &str = "spent";
const NOTES_DIR: &str = "notesidx";
/// Merge threshold: per-partition unmerged entries that trigger a merge.
/// Tails live on disk (journals); RAM holds only Bloom filters, so this
/// bounds rewrite bandwidth, not RAM: sustained rewrite ≈ S×R/B with
/// B = 256×threshold (≈10 MB/s at a 200 GB set — multi-year horizon;
/// LSM retrofit trigger in `../0l0_chain/pruning.md`).
const PART_TAIL_MAX: usize = 16384;
/// Bloom sizing: 10 bits per entry at capacity, 7 probes (~1% FP).
/// 256 filters × 20 KB ≈ 5 MB per store, constant at any chain height.
const BLOOM_BITS_PER_ENTRY: usize = 10;
const BLOOM_PROBES: usize = 7;
/// File length as `usize` (files bigger than the address space fail
/// closed as I/O — same rule as the level store).
fn file_len_usize(f: &fs::File) -> Result<usize, LedgerError> {
    let len: u64 = f.metadata().map_err(LedgerError::Io)?.len();
    usize::try_from(len).map_err(|_| {
        LedgerError::Io(std::io::Error::new(
            std::io::ErrorKind::FileTooLarge,
            "ledger file exceeds address space",
        ))
    })
}

/// `u64` length as `usize` for error reports (same fail-closed rule).
fn len_usize(len: u64) -> Result<usize, LedgerError> {
    usize::try_from(len).map_err(|_| {
        LedgerError::Io(std::io::Error::new(
            std::io::ErrorKind::FileTooLarge,
            "ledger file exceeds address space",
        ))
    })
}

/// Tiny Bloom filter: membership pre-check for unmerged tails.
///
/// Non-crypto double hashing over the key bytes: keys are uniform hashes
/// already, so hash-flooding buys an attacker nothing (and a false
/// positive only costs a wasted tail scan — never a wrong answer).
/// Sized for `PART_TAIL_MAX` entries (~1% FP at capacity); cleared on
/// merge, rebuilt from the tail journal on open.
#[derive(Debug)]
struct Bloom {
    bits: Vec<u64>,
}

impl Bloom {
    fn new() -> Self {
        Self {
            bits: vec![0; PART_TAIL_MAX * BLOOM_BITS_PER_ENTRY / 64],
        }
    }

    fn probe_positions(key: &[u8; 32], m: u64) -> [usize; BLOOM_PROBES] {
        let mut h1: [u8; 8] = [0; 8];
        let mut h2: [u8; 8] = [0; 8];
        h1.copy_from_slice(&key[..8]);
        h2.copy_from_slice(&key[8..16]);
        let (a, b): (u64, u64) = (u64::from_le_bytes(h1), u64::from_le_bytes(h2));
        // Positions are `< m ≤ 163840 « 2^32`: truncation impossible on any
        // target that can hold the table (16-bit address spaces cannot).
        #[allow(clippy::cast_possible_truncation)]
        std::array::from_fn(|i| (a.wrapping_add((i as u64).wrapping_mul(b)) % m) as usize)
    }

    fn insert(&mut self, key: &[u8; 32]) {
        let m: u64 = self.bits.len() as u64 * 64;
        for bit in Self::probe_positions(key, m) {
            self.bits[bit / 64] |= 1u64 << (bit % 64);
        }
    }

    #[must_use]
    fn contains(&self, key: &[u8; 32]) -> bool {
        let m: u64 = self.bits.len() as u64 * 64;
        Self::probe_positions(key, m)
            .into_iter()
            .all(|bit| self.bits[bit / 64] & (1u64 << (bit % 64)) != 0)
    }

    fn clear(&mut self) {
        self.bits.fill(0);
    }
}

/// Body cache: 512 recent note bodies (~3 MB), tick-evicted.
///
/// Correctness never depends on it (pure read-through); spend locality
/// (notes spent soon after creation) makes it hit often.
const BODY_CACHE_MAX: usize = 512;

#[derive(Debug)]
struct BodyCache {
    map: HashMap<[u8; 32], (NoteRecord, u64)>,
    tick: u64,
}

impl BodyCache {
    fn get(&mut self, leaf: &[u8; 32]) -> Option<NoteRecord> {
        let tick: u64 = self.tick.wrapping_add(1);
        self.tick = tick;
        self.map.get_mut(leaf).map(|(rec, t)| {
            *t = tick;
            *rec
        })
    }

    fn insert(&mut self, leaf: [u8; 32], rec: &NoteRecord) {
        let tick: u64 = self.tick.wrapping_add(1);
        self.tick = tick;
        if self.map.len() >= BODY_CACHE_MAX && !self.map.contains_key(&leaf) {
            let mut oldest: u64 = tick;
            let mut victim: Option<[u8; 32]> = None;
            for (k, (_, t)) in &self.map {
                if *t <= oldest {
                    oldest = *t;
                    victim = Some(*k);
                }
            }
            if let Some(k) = victim {
                self.map.remove(&k);
            }
        }
        self.map.insert(leaf, (*rec, tick));
    }
}

/// Disk-backed spent-nullifier set (P1b — RAM stays ~5 MB constant).
///
/// 256 hash-partitioned sorted base files (`spent/base_XX.dat`, 32 B ids
/// — uniform ids stay balanced) plus journaled per-partition tails
/// (`spent/tail_XX.dat`, ≤16384 ids each). `contains_serial` = Bloom
/// hit → tail scan, else one file binary search. Merge (per partition,
/// at threshold): sort-merge base + tail with dedup → tmp → fsync →
/// atomic rename → reopen handle → truncate tail → clear Bloom.
/// Crash anywhere: duplicates possible (deduped next merge), losses
/// impossible (tail cleared only after rename+fsync). Sustained rewrite
/// ≈ S×R/B (B = 256×16384); LSM retrofit trigger documented in
/// `../0l0_chain/pruning.md` — the merge path is isolated per partition
/// for exactly that retrofit.
///
/// I/O failure inside a membership check has no `Result` channel (trait
/// returns `bool`), so it fails closed toward spent/reject — a dying
/// disk halts the node, never admits a double-spend. Documented, not
/// silent: a healthy disk never takes this path.
#[derive(Debug)]
struct SpentStore {
    dir: PathBuf,
    blooms: RefCell<[Bloom; 256]>,
}

fn spent_base_name(part: usize) -> String {
    format!("{SPENT_DIR}/base_{part:02x}.dat")
}

impl SpentStore {
    fn open(dir: &Path) -> Result<Self, LedgerError> {
        let sdir: PathBuf = dir.join(SPENT_DIR);
        fs::create_dir_all(&sdir)?;
        let mut blooms: [Bloom; 256] = [(); 256].map(|()| Bloom::new());
        // Handles stay closed: partition bases open on demand per lookup
        // or merge (fd budget — ~550 open handles EMFILEs the 1024 default
        // under parallel tests; see the `open_file_handles_bounded` pin).
        // Open-time validation stats every base for torn lengths instead.
        for (part, bloom) in blooms.iter_mut().enumerate() {
            let bpath: PathBuf = sdir.join(format!("base_{part:02x}.dat"));
            match fs::metadata(&bpath) {
                Ok(m) if m.len() % 32 != 0 => {
                    return Err(LedgerError::TornFile {
                        file: spent_base_name(part),
                        len: len_usize(m.len())?,
                    });
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(LedgerError::Io(e)),
            }
            // Tail replay (torn tails truncate deterministically — a
            // partial last id is unusable garbage, all complete ids intact).
            let tpath: PathBuf = sdir.join(format!("tail_{part:02x}.dat"));
            let mut tail: Vec<u8> = match fs::read(&tpath) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(e) => return Err(LedgerError::Io(e)),
            };
            if !tail.len().is_multiple_of(32) {
                tail.truncate(tail.len() - tail.len() % 32);
                fs::write(&tpath, &tail).map_err(LedgerError::Io)?;
            }
            for id in tail.as_chunks::<32>().0 {
                let mut key: [u8; 32] = [0; 32];
                key.copy_from_slice(id);
                bloom.insert(&key);
            }
        }
        let store: Self = Self {
            dir: sdir,
            blooms: RefCell::new(blooms),
        };
        Self::migrate_legacy(dir, &store)?;
        Ok(store)
    }

    /// Open one partition base (missing = caller decides: empty for
    /// search, created for merge).
    fn base_file(&self, part: usize, create: bool) -> Result<Option<fs::File>, LedgerError> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        if create {
            opts.create(true);
        }
        match opts.open(self.dir.join(format!("base_{part:02x}.dat"))) {
            Ok(f) => Ok(Some(f)),
            Err(e) if !create && e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(LedgerError::Io(e)),
        }
    }

    /// One-time migration from the v1 single-file journal (`spent.dat`).
    ///
    /// Imports every id through the tail path (merges fire at thresholds
    /// per touched partition at the end), then renames the legacy file
    /// aside so re-open never re-imports. Crash between import and rename
    /// re-imports on next open — duplicates dedup in merges, membership
    /// unaffected, so the retry is harmless. A torn legacy file fails
    /// closed (spends must never silently drop).
    ///
    /// # Errors
    /// * [`LedgerError::Io`] on read/write/rename failure.
    /// * [`LedgerError::TornFile`] on a torn legacy journal.
    fn migrate_legacy(dir: &Path, store: &Self) -> Result<(), LedgerError> {
        let legacy: PathBuf = dir.join(SPENT_FILE);
        if !legacy.exists() {
            return Ok(());
        }
        let ids: Vec<[u8; 32]> = read_records(dir, SPENT_FILE)?;
        let mut touched: [bool; 256] = [false; 256];
        for id in &ids {
            let part: usize = id[0] as usize;
            append_bytes(&store.dir.join(format!("tail_{part:02x}.dat")), id)?;
            store.blooms.borrow_mut()[part].insert(id);
            touched[part] = true;
        }
        for (part, t) in touched.iter().enumerate() {
            if *t {
                store.merge_partition(part)?;
            }
        }
        fs::rename(&legacy, dir.join("spent.dat.imported")).map_err(LedgerError::Io)?;
        Ok(())
    }

    /// Tail entry count (from the journal length — always exact).
    fn tail_len(&self, part: usize) -> Result<u64, LedgerError> {
        let path: PathBuf = self.dir.join(format!("tail_{part:02x}.dat"));
        let len: u64 = match fs::metadata(&path) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(LedgerError::Io(e)),
        };
        Ok(len / 32)
    }

    /// Membership, fail-closed toward spent on I/O failure (see struct docs).
    fn contains(&self, id: &SerialId) -> bool {
        self.contains_inner(id).unwrap_or(true)
    }

    fn contains_inner(&self, id: &SerialId) -> Result<bool, LedgerError> {
        let part: usize = id.0[0] as usize;
        if self.blooms.borrow()[part].contains(&id.0) && self.scan_tail(part, &id.0)? {
            return Ok(true);
        }
        self.base_file(part, false)?
            .map_or(Ok(false), |mut f| sorted_file_contains(&mut f, &id.0, 32))
    }

    /// Linear scan of one bounded tail journal (Bloom-gated: only on hits).
    fn scan_tail(&self, part: usize, key: &[u8; 32]) -> Result<bool, LedgerError> {
        let bytes: Vec<u8> = match fs::read(self.dir.join(format!("tail_{part:02x}.dat"))) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(LedgerError::Io(e)),
        };
        Ok(bytes.as_chunks::<32>().0.iter().any(|rec| rec == key))
    }

    /// Mark spent; `false` (no write) if already present.
    fn mark(&self, id: &SerialId) -> Result<bool, LedgerError> {
        if self.contains(id) {
            return Ok(false);
        }
        let part: usize = id.0[0] as usize;
        append_bytes(&self.dir.join(format!("tail_{part:02x}.dat")), &id.0)?;
        self.blooms.borrow_mut()[part].insert(&id.0);
        if self.tail_len(part)? >= PART_TAIL_MAX as u64 {
            self.merge_partition(part)?;
        }
        Ok(true)
    }

    /// Sort-merge one partition's tail into its base (crash-safe ordering —
    /// see struct docs). Streams the base in chunks (never fully resident);
    /// the tail (threshold-bounded in steady state) sorts in RAM. Errors
    /// leave tail+base intact for retry.
    fn merge_partition(&self, part: usize) -> Result<(), LedgerError> {
        let tail: Vec<u8> =
            fs::read(self.dir.join(format!("tail_{part:02x}.dat"))).map_err(LedgerError::Io)?;
        let mut fresh: Vec<[u8; 32]> = Vec::with_capacity(tail.len() / 32);
        for rec in tail.as_chunks::<32>().0 {
            let mut id: [u8; 32] = [0; 32];
            id.copy_from_slice(rec);
            fresh.push(id);
        }
        fresh.sort_unstable();
        fresh.dedup();
        let tmp: PathBuf = self.dir.join(format!("base_{part:02x}.tmp"));
        {
            let mut out: fs::File = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)
                .map_err(LedgerError::Io)?;
            // Base opened fresh per merge (no stored handles — renames
            // never stale anything).
            let mut base: fs::File = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(self.dir.join(format!("base_{part:02x}.dat")))
                .map_err(LedgerError::Io)?;
            let f: &mut fs::File = &mut base;
            let n: usize = file_len_usize(f)? / 32;
            let mut chunk: Vec<u8> = vec![0; MERGE_CHUNK_RECORDS * 32];
            // Streaming two-pointer join over ascending streams; equal
            // keys emitted once. `(bi, cpos, clen)` tracks the base side,
            // `ti` the tail side, `cur` the staged base record.
            let (mut bi, mut ti): (usize, usize) = (0, 0);
            let (mut cpos, mut clen): (usize, usize) = (0, 0);
            let mut cur: [u8; 32] = [0; 32];
            let mut have_cur: bool = false;
            loop {
                if !have_cur && cpos < clen {
                    cur.copy_from_slice(&chunk[cpos * 32..(cpos + 1) * 32]);
                    have_cur = true;
                }
                if !have_cur && bi < n {
                    let take: usize = MERGE_CHUNK_RECORDS.min(n - bi);
                    f.seek(SeekFrom::Start(bi as u64 * 32))
                        .map_err(LedgerError::Io)?;
                    f.read_exact(&mut chunk[..take * 32])
                        .map_err(LedgerError::Io)?;
                    bi += take;
                    cpos = 0;
                    clen = take;
                    cur.copy_from_slice(&chunk[..32]);
                    have_cur = true;
                }
                match (have_cur, ti < fresh.len()) {
                    (false, false) => break,
                    (true, false) => {
                        out.write_all(&cur).map_err(LedgerError::Io)?;
                        cpos += 1;
                        have_cur = false;
                    }
                    (false, true) => {
                        out.write_all(&fresh[ti]).map_err(LedgerError::Io)?;
                        ti += 1;
                    }
                    (true, true) => match cur.cmp(&fresh[ti]) {
                        std::cmp::Ordering::Less => {
                            out.write_all(&cur).map_err(LedgerError::Io)?;
                            cpos += 1;
                            have_cur = false;
                        }
                        std::cmp::Ordering::Greater => {
                            out.write_all(&fresh[ti]).map_err(LedgerError::Io)?;
                            ti += 1;
                        }
                        std::cmp::Ordering::Equal => {
                            out.write_all(&cur).map_err(LedgerError::Io)?;
                            cpos += 1;
                            have_cur = false;
                            ti += 1;
                        }
                    },
                }
            }
            out.sync_all().map_err(LedgerError::Io)?;
        }
        fs::rename(&tmp, self.dir.join(format!("base_{part:02x}.dat"))).map_err(LedgerError::Io)?;
        // No handle refresh needed (nothing stored — next lookup opens fresh).
        // Tail cleared only after the rename landed (crash before this
        // leaves duplicates across base+tail — membership unaffected).
        let tpath: PathBuf = self.dir.join(format!("tail_{part:02x}.dat"));
        {
            let f: fs::File = OpenOptions::new()
                .write(true)
                .open(&tpath)
                .map_err(LedgerError::Io)?;
            f.set_len(0).map_err(LedgerError::Io)?;
            f.sync_all().map_err(LedgerError::Io)?;
        }
        self.blooms.borrow_mut()[part].clear();
        Ok(())
    }
}

/// Binary search for a 32 B key in a fixed-stride sorted file
/// (`stride` 32 for id sets, 40 for leaf→offset indexes with the key first).
/// The caller opens the file (missing = empty is handled by the caller).
fn sorted_file_contains(
    f: &mut fs::File,
    key: &[u8; 32],
    stride: usize,
) -> Result<bool, LedgerError> {
    let n: usize = file_len_usize(f)? / stride;
    let (mut lo, mut hi): (usize, usize) = (0, n);
    let mut slot: [u8; 32] = [0; 32];
    while lo < hi {
        let mid: usize = lo + (hi - lo) / 2;
        f.seek(SeekFrom::Start(mid as u64 * stride as u64))
            .map_err(LedgerError::Io)?;
        f.read_exact(&mut slot).map_err(LedgerError::Io)?;
        match slot.cmp(key) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => return Ok(true),
        }
    }
    Ok(false)
}

/// Append bytes + `fsync` (tail journals, crash-durable on return).
fn append_bytes(path: &Path, bytes: &[u8]) -> Result<(), LedgerError> {
    let mut f: fs::File = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(LedgerError::Io)?;
    f.write_all(bytes).map_err(LedgerError::Io)?;
    f.sync_all().map_err(LedgerError::Io)?;
    Ok(())
}

/// Disk-backed note bodies with a partitioned offset index (P1b).
///
/// `notes.dat` stays the append-only body journal (offsets stable
/// forever — P2 compaction rebuilds the index, never the journal
/// in place). `notes/idx_XX.dat` maps `leaf → u64 offset` (sorted 40 B
/// records, 256 hash partitions); `notes/tail_XX.dat` journals
/// unmerged `(leaf, offset)` pairs (≤16384 each) with per-partition
/// Blooms + a 512-body LRU in RAM (~8 MB constant).
///
/// Tail-first ordering (the orphan argument): the tail record is
/// appended + `fsync`ed BEFORE its body, so a body without a tail entry
/// is unreachable by construction — open never scans for orphans; it
/// only drops tail entries dangling past EOF (crash between the two
/// appends). Reads always verify the decoded leaf (operator corruption
/// fails closed to `None`, never to a wrong body). Merge (per
/// partition, at threshold) indexes verified entries only.
#[derive(Debug)]
struct NotesStore {
    bodies: RefCell<fs::File>,
    dir: PathBuf,
    blooms: RefCell<[Bloom; 256]>,
    cache: RefCell<BodyCache>,
    notes_len: u64,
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

impl NotesStore {
    fn open(dir: &Path) -> Result<Self, LedgerError> {
        let ndir: PathBuf = dir.join(NOTES_DIR);
        fs::create_dir_all(&ndir)?;
        // Body journal: torn tails truncate deterministically (fixed
        // 5408 B records; a partial last body is unusable garbage and
        // nothing references it — tail offsets are verified below).
        // NOTE: read+write, NOT append-only — body writes are positional
        // (O_APPEND would silently ignore the seek).
        let bodies: fs::File = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(NOTES_FILE))
            .map_err(LedgerError::Io)?;
        let raw_len: u64 = file_len_usize(&bodies)? as u64;
        let notes_len: u64 = raw_len - raw_len % NOTE_RECORD_LEN as u64;
        if notes_len != raw_len {
            bodies.set_len(notes_len).map_err(LedgerError::Io)?;
            bodies.sync_all().map_err(LedgerError::Io)?;
        }
        let mut blooms: [Bloom; 256] = [(); 256].map(|()| Bloom::new());
        // Index handles stay closed (opened on demand like spent bases —
        // same fd budget; torn lengths validated here by stat instead).
        for (part, bloom) in blooms.iter_mut().enumerate() {
            let ipath: PathBuf = ndir.join(format!("idx_{part:02x}.dat"));
            match fs::metadata(&ipath) {
                Ok(m) if m.len() % NOTE_TAIL_LEN as u64 != 0 => {
                    return Err(LedgerError::TornFile {
                        file: notes_idx_name(part),
                        len: len_usize(m.len())?,
                    });
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(LedgerError::Io(e)),
            }
            // Tail replay: torn tails truncate; entries dangling past EOF
            // are dropped (crash between tail and body appends).
            let tpath: PathBuf = ndir.join(format!("tail_{part:02x}.dat"));
            let mut tail: Vec<u8> = match fs::read(&tpath) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(e) => return Err(LedgerError::Io(e)),
            };
            if !tail.len().is_multiple_of(NOTE_TAIL_LEN) {
                tail.truncate(tail.len() - tail.len() % NOTE_TAIL_LEN);
                fs::write(&tpath, &tail).map_err(LedgerError::Io)?;
            }
            for rec in tail.as_chunks::<NOTE_TAIL_LEN>().0 {
                let mut leaf: [u8; 32] = [0; 32];
                leaf.copy_from_slice(&rec[..32]);
                let mut ob: [u8; 8] = [0; 8];
                ob.copy_from_slice(&rec[32..]);
                let offset: u64 = u64::from_le_bytes(ob);
                // Tombstones (u64::MAX, no arithmetic) and verified live
                // entries join the Bloom; dangling crash-window entries are
                // dropped (bound check, no pread needed).
                if offset == TOMBSTONE || offset.saturating_add(NOTE_RECORD_LEN as u64) <= notes_len
                {
                    bloom.insert(&leaf);
                }
            }
        }
        let store: Self = Self {
            bodies: RefCell::new(bodies),
            dir: ndir,
            blooms: RefCell::new(blooms),
            cache: RefCell::new(BodyCache {
                map: HashMap::new(),
                tick: 0,
            }),
            notes_len,
        };
        Self::backfill_index(&store)?;
        Ok(store)
    }

    /// One-time backfill: v1 bodies exist in `notes.dat` but the offset
    /// index is fresh — index every body through the tail path, then merge
    /// touched partitions. Runs ONLY on pure-v1 state (all indexes AND all
    /// tails empty — otherwise tails are the coverage record and every
    /// body is either indexed, tailed, or a hand-crafted orphan that stays
    /// invisible by construction). Skipped otherwise. Crash mid-backfill
    /// retries idempotently (re-appended tail entries dedup in merges).
    ///
    /// # Errors
    /// * [`LedgerError::Io`] on read/write failure.
    /// * [`LedgerError::TornFile`] on merge I/O failure (state intact).
    fn backfill_index(store: &Self) -> Result<(), LedgerError> {
        for part in 0..256 {
            if store.idx_file(part, false)?.is_some() {
                return Ok(());
            }
            let tpath: PathBuf = store.dir.join(format!("tail_{part:02x}.dat"));
            match fs::metadata(&tpath) {
                Ok(m) if m.len() > 0 => return Ok(()),
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(LedgerError::Io(e)),
            }
        }
        if store.notes_len == 0 {
            return Ok(());
        }
        let mut touched: [bool; 256] = [false; 256];
        let mut off: u64 = 0;
        let mut leaf: [u8; 32] = [0; 32];
        while off + NOTE_RECORD_LEN as u64 <= store.notes_len {
            {
                let mut bodies = store.bodies.borrow_mut();
                bodies.seek(SeekFrom::Start(off)).map_err(LedgerError::Io)?;
                bodies.read_exact(&mut leaf).map_err(LedgerError::Io)?;
            }
            let part: usize = leaf[0] as usize;
            let mut trec: [u8; NOTE_TAIL_LEN] = [0; NOTE_TAIL_LEN];
            trec[..32].copy_from_slice(&leaf);
            trec[32..].copy_from_slice(&off.to_le_bytes());
            append_bytes(&store.dir.join(format!("tail_{part:02x}.dat")), &trec)?;
            store.blooms.borrow_mut()[part].insert(&leaf);
            touched[part] = true;
            off += NOTE_RECORD_LEN as u64;
        }
        for (part, t) in touched.iter().enumerate() {
            if *t {
                store.merge_partition(part)?;
            }
        }
        Ok(())
    }

    /// Read one body at an absolute offset (leaf-verified).
    fn read_body(&self, offset: u64, leaf: &[u8; 32]) -> Result<Option<NoteRecord>, LedgerError> {
        let mut raw: Vec<u8> = vec![0; NOTE_RECORD_LEN];
        {
            let mut bodies = self.bodies.borrow_mut();
            bodies
                .seek(SeekFrom::Start(offset))
                .map_err(LedgerError::Io)?;
            if bodies.read_exact(&mut raw).is_err() {
                return Ok(None);
            }
        }
        let (got, rec): ([u8; 32], NoteRecord) = decode_note(&raw)?;
        if &got != leaf {
            return Ok(None);
        }
        Ok(Some(rec))
    }

    /// Scan one bounded tail journal for `leaf` (Bloom-gated).
    /// Latest tail entry for `leaf` (reverse scan — tail appends are
    /// chronological, so the LAST match wins: an insert after a prune
    /// (`tombstone`, then new offset) resolves to the new body, and a
    /// trailing tombstone resolves to pruned).
    fn scan_tail(&self, part: usize, leaf: &[u8; 32]) -> Result<Option<u64>, LedgerError> {
        let bytes: Vec<u8> = match fs::read(self.dir.join(format!("tail_{part:02x}.dat"))) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(LedgerError::Io(e)),
        };
        for rec in bytes.as_chunks::<NOTE_TAIL_LEN>().0.iter().rev() {
            if &rec[..32] == leaf {
                let mut ob: [u8; 8] = [0; 8];
                ob.copy_from_slice(&rec[32..]);
                return Ok(Some(u64::from_le_bytes(ob)));
            }
        }
        Ok(None)
    }

    fn tail_len(&self, part: usize) -> Result<u64, LedgerError> {
        let path: PathBuf = self.dir.join(format!("tail_{part:02x}.dat"));
        let len: u64 = match fs::metadata(&path) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(LedgerError::Io(e)),
        };
        Ok(len / NOTE_TAIL_LEN as u64)
    }

    /// Lookup, fail-closed to `None` on any I/O failure or leaf mismatch
    /// (surfaces as `UnknownNote` — a dying disk halts, never substitutes).
    fn get(&self, leaf: &[u8; 32]) -> Option<NoteRecord> {
        self.get_inner(leaf).unwrap_or(None)
    }

    fn get_inner(&self, leaf: &[u8; 32]) -> Result<Option<NoteRecord>, LedgerError> {
        if let Some(rec) = self.cache.borrow_mut().get(leaf) {
            return Ok(Some(rec));
        }
        let part: usize = leaf[0] as usize;
        if self.blooms.borrow()[part].contains(leaf) {
            match self.scan_tail(part, leaf)? {
                // Trailing tombstone: pruned — stop here (never consult
                // the index; the body is dead regardless of what it holds).
                Some(offset) if offset == TOMBSTONE => return Ok(None),
                Some(offset) => {
                    if let Some(rec) = self.read_body(offset, leaf)? {
                        self.cache.borrow_mut().insert(*leaf, &rec);
                        return Ok(Some(rec));
                    }
                }
                None => {}
            }
        }
        if let Some(mut f) = self.idx_file(part, false)? {
            if sorted_file_contains(&mut f, leaf, NOTE_TAIL_LEN)? {
                drop(f);
                if let Some(offset) = self.find_offset(part, leaf)? {
                    if let Some(rec) = self.read_body(offset, leaf)? {
                        self.cache.borrow_mut().insert(*leaf, &rec);
                        return Ok(Some(rec));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Open one index partition (missing = caller decides: empty for
    /// search, created for merge).
    fn idx_file(&self, part: usize, create: bool) -> Result<Option<fs::File>, LedgerError> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        if create {
            opts.create(true);
        }
        match opts.open(self.dir.join(format!("idx_{part:02x}.dat"))) {
            Ok(f) => Ok(Some(f)),
            Err(e) if !create && e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(LedgerError::Io(e)),
        }
    }

    /// Exact offset for a leaf believed indexed (`None` = missing file,
    /// raced or corrupt index entry — caller fails closed to `None`).
    fn find_offset(&self, part: usize, leaf: &[u8; 32]) -> Result<Option<u64>, LedgerError> {
        let mut f: fs::File = match self.idx_file(part, false)? {
            Some(f) => f,
            None => return Ok(None),
        };
        let n: usize = file_len_usize(&f)? / NOTE_TAIL_LEN;
        let (mut lo, mut hi): (usize, usize) = (0, n);
        let mut slot: [u8; 32] = [0; 32];
        while lo < hi {
            let mid: usize = lo + (hi - lo) / 2;
            f.seek(SeekFrom::Start(mid as u64 * NOTE_TAIL_LEN as u64))
                .map_err(LedgerError::Io)?;
            f.read_exact(&mut slot).map_err(LedgerError::Io)?;
            match slot.cmp(leaf) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    let mut ob: [u8; 8] = [0; 8];
                    f.read_exact(&mut ob).map_err(LedgerError::Io)?;
                    return Ok(Some(u64::from_le_bytes(ob)));
                }
            }
        }
        Ok(None)
    }

    /// Index a note body (`false`, no write, if already indexed).
    fn insert(
        &mut self,
        leaf: [u8; 32],
        cv: &Commitment,
        cm: &Commitment,
        pk: &Address,
    ) -> Result<bool, LedgerError> {
        if self.get(&leaf).is_some() {
            return Ok(false);
        }
        let part: usize = leaf[0] as usize;
        // Reuse a pruned slot when available (uniform slots: zero
        // fragmentation, ever); otherwise append. `notes_len` advances
        // only on append — reuse keeps the journal bounded by max-live.
        let offset: u64 = match self.pop_free()? {
            Some(slot) => slot,
            None => self.notes_len,
        };
        // Tail FIRST (orphan argument — see struct docs), then the body.
        let mut trec: [u8; NOTE_TAIL_LEN] = [0; NOTE_TAIL_LEN];
        trec[..32].copy_from_slice(&leaf);
        trec[32..].copy_from_slice(&offset.to_le_bytes());
        append_bytes(&self.dir.join(format!("tail_{part:02x}.dat")), &trec)?;
        let rec: NoteRecord = NoteRecord {
            cv: *cv,
            cm: *cm,
            pk: *pk,
        };
        let bytes: Vec<u8> = encode_note(&leaf, &rec);
        {
            let mut bodies = self.bodies.borrow_mut();
            bodies
                .seek(SeekFrom::Start(offset))
                .map_err(LedgerError::Io)?;
            bodies.write_all(&bytes).map_err(LedgerError::Io)?;
            bodies.sync_all().map_err(LedgerError::Io)?;
        }
        if offset == self.notes_len {
            self.notes_len += NOTE_RECORD_LEN as u64;
        }
        self.blooms.borrow_mut()[part].insert(&leaf);
        self.cache.borrow_mut().insert(leaf, &rec);
        if self.tail_len(part)? >= PART_TAIL_MAX as u64 {
            self.merge_partition(part)?;
        }
        Ok(true)
    }

    /// Pop a reusable pruned slot (`None` = free-list empty → append).
    fn pop_free(&self) -> Result<Option<u64>, LedgerError> {
        let path: PathBuf = self.dir.join(FREE_FILE);
        let len: u64 = match fs::metadata(&path) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(LedgerError::Io(e)),
        };
        if len == 0 {
            return Ok(None);
        }
        if !len.is_multiple_of(8) {
            return Err(LedgerError::TornFile {
                file: FREE_FILE.to_owned(),
                len: len_usize(len)?,
            });
        }
        let mut f: fs::File = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(LedgerError::Io)?;
        let mut ob: [u8; 8] = [0; 8];
        f.seek(SeekFrom::Start(len - 8)).map_err(LedgerError::Io)?;
        f.read_exact(&mut ob).map_err(LedgerError::Io)?;
        f.set_len(len - 8).map_err(LedgerError::Io)?;
        f.sync_all().map_err(LedgerError::Io)?;
        Ok(Some(u64::from_le_bytes(ob)))
    }

    /// Prune a spent body: tombstone (tail), invalidate cache, free the
    /// slot. Idempotent (`false` = unknown or already pruned — never
    /// double-frees: the latest-tail check sees the existing tombstone).
    /// Tombstone append precedes the free-list push, so a crash leaks at
    /// most (reuse is guarded by the leaf check at read time in all cases).
    fn prune(&self, leaf: &[u8; 32]) -> Result<bool, LedgerError> {
        let part: usize = leaf[0] as usize;
        // Latest-first: a trailing tombstone means already pruned.
        let offset: u64 = match self.scan_tail(part, leaf)? {
            Some(off) if off == TOMBSTONE => return Ok(false),
            Some(off) => off,
            None => match self.find_offset(part, leaf)? {
                Some(off) => off,
                None => return Ok(false),
            },
        };
        self.cache.borrow_mut().map.remove(leaf);
        let mut trec: [u8; NOTE_TAIL_LEN] = [0; NOTE_TAIL_LEN];
        trec[..32].copy_from_slice(leaf);
        trec[32..].copy_from_slice(&TOMBSTONE.to_le_bytes());
        append_bytes(&self.dir.join(format!("tail_{part:02x}.dat")), &trec)?;
        // Tombstone must be Bloom-visible: otherwise a Bloom miss skips
        // the tail scan and an indexed body would still resolve.
        self.blooms.borrow_mut()[part].insert(leaf);
        let mut f: fs::File = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join(FREE_FILE))
            .map_err(LedgerError::Io)?;
        f.write_all(&offset.to_le_bytes())
            .map_err(LedgerError::Io)?;
        f.sync_all().map_err(LedgerError::Io)?;
        if self.tail_len(part)? >= PART_TAIL_MAX as u64 {
            self.merge_partition(part)?;
        }
        Ok(true)
    }

    /// Sort-merge one partition's tail into its index (verified entries
    /// only; crash-safe ordering mirrors `SpentStore::merge_partition`).
    /// Tail folds last-wins (chronological; `None` = tombstoned → dropped
    /// from the index); the base streams in chunks (never fully resident).
    fn merge_partition(&self, part: usize) -> Result<(), LedgerError> {
        let tail: Vec<u8> =
            fs::read(self.dir.join(format!("tail_{part:02x}.dat"))).map_err(LedgerError::Io)?;
        let fresh: Vec<([u8; 32], u64)> = Self::fold_tail(&tail, self.notes_len);
        let tmp: PathBuf = self.dir.join(format!("idx_{part:02x}.tmp"));
        {
            let mut out: fs::File = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)
                .map_err(LedgerError::Io)?;
            // Index opened fresh per merge (no stored handles — renames
            // never stale anything); created if missing (empty base).
            let mut base: fs::File = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(self.dir.join(format!("idx_{part:02x}.dat")))
                .map_err(LedgerError::Io)?;
            let n: usize = file_len_usize(&base)? / NOTE_TAIL_LEN;
            Self::join_runs(&mut base, n, &fresh, &mut out)?;
            out.sync_all().map_err(LedgerError::Io)?;
        }
        fs::rename(&tmp, self.dir.join(format!("idx_{part:02x}.dat"))).map_err(LedgerError::Io)?;
        // No handle refresh needed (nothing stored — next lookup opens fresh).
        let tpath: PathBuf = self.dir.join(format!("tail_{part:02x}.dat"));
        {
            let f: fs::File = OpenOptions::new()
                .write(true)
                .open(&tpath)
                .map_err(LedgerError::Io)?;
            f.set_len(0).map_err(LedgerError::Io)?;
            f.sync_all().map_err(LedgerError::Io)?;
        }
        self.blooms.borrow_mut()[part].clear();
        Ok(())
    }

    /// Fold a tail journal last-wins (chronological; tombstones drop the
    /// leaf entirely), verified against `notes_len`, sorted ascending.
    /// Pure function of bytes — unit-tested directly (tombstone +
    /// re-insert + dangling cases).
    fn fold_tail(tail: &[u8], notes_len: u64) -> Vec<([u8; 32], u64)> {
        let mut folded: HashMap<[u8; 32], Option<u64>> = HashMap::new();
        for rec in tail.as_chunks::<NOTE_TAIL_LEN>().0 {
            let mut leaf: [u8; 32] = [0; 32];
            leaf.copy_from_slice(&rec[..32]);
            let mut ob: [u8; 8] = [0; 8];
            ob.copy_from_slice(&rec[32..]);
            let offset: u64 = u64::from_le_bytes(ob);
            // Verified entries only (dangling crash-window entries are
            // re-verified, never indexed blind).
            if offset == TOMBSTONE || offset + NOTE_RECORD_LEN as u64 <= notes_len {
                folded.insert(leaf, (offset != TOMBSTONE).then_some(offset));
            }
        }
        let mut fresh: Vec<([u8; 32], u64)> = folded
            .into_iter()
            .filter_map(|(leaf, off)| off.map(|o| (leaf, o)))
            .collect();
        fresh.sort_unstable_by_key(|entry| entry.0);
        fresh
    }

    /// Streaming two-pointer join over ascending runs: sorted base chunks
    /// (read from `f`, `n` records) against `fresh`. Base-only leaves pass
    /// through; folded leaves win (tail is newer by construction).
    /// Emits ascending, deduped. RAM: one chunk + slices.
    fn join_runs(
        f: &mut fs::File,
        n: usize,
        fresh: &[([u8; 32], u64)],
        out: &mut fs::File,
    ) -> Result<(), LedgerError> {
        let mut chunk: Vec<u8> = vec![0; MERGE_CHUNK_RECORDS * NOTE_TAIL_LEN];
        let (mut bi, mut ti): (usize, usize) = (0, 0);
        let (mut cpos, mut clen): (usize, usize) = (0, 0);
        let mut cur_leaf: [u8; 32] = [0; 32];
        let mut cur_off: u64 = 0;
        let mut have_cur: bool = false;
        let emit = |leaf: &[u8; 32], offset: u64, out: &mut fs::File| -> Result<(), LedgerError> {
            out.write_all(leaf).map_err(LedgerError::Io)?;
            out.write_all(&offset.to_le_bytes())
                .map_err(LedgerError::Io)?;
            Ok(())
        };
        loop {
            if !have_cur && cpos < clen {
                cur_leaf.copy_from_slice(&chunk[cpos * NOTE_TAIL_LEN..cpos * NOTE_TAIL_LEN + 32]);
                let mut ob: [u8; 8] = [0; 8];
                ob.copy_from_slice(&chunk[cpos * NOTE_TAIL_LEN + 32..(cpos + 1) * NOTE_TAIL_LEN]);
                cur_off = u64::from_le_bytes(ob);
                have_cur = true;
            }
            if !have_cur && bi < n {
                let take: usize = MERGE_CHUNK_RECORDS.min(n - bi);
                f.seek(SeekFrom::Start(bi as u64 * NOTE_TAIL_LEN as u64))
                    .map_err(LedgerError::Io)?;
                f.read_exact(&mut chunk[..take * NOTE_TAIL_LEN])
                    .map_err(LedgerError::Io)?;
                bi += take;
                cpos = 0;
                clen = take;
                cur_leaf.copy_from_slice(&chunk[..32]);
                let mut ob: [u8; 8] = [0; 8];
                ob.copy_from_slice(&chunk[32..40]);
                cur_off = u64::from_le_bytes(ob);
                have_cur = true;
            }
            match (have_cur, ti < fresh.len()) {
                (false, false) => break,
                (true, false) => {
                    emit(&cur_leaf, cur_off, out)?;
                    cpos += 1;
                    have_cur = false;
                }
                (false, true) => {
                    let (leaf, off) = fresh[ti];
                    emit(&leaf, off, out)?;
                    ti += 1;
                }
                (true, true) => match cur_leaf.cmp(&fresh[ti].0) {
                    std::cmp::Ordering::Less => {
                        emit(&cur_leaf, cur_off, out)?;
                        cpos += 1;
                        have_cur = false;
                    }
                    std::cmp::Ordering::Greater => {
                        let (leaf, off) = fresh[ti];
                        emit(&leaf, off, out)?;
                        ti += 1;
                    }
                    // Tail wins (newer); tombstoned leaves never
                    // reach here (filtered from `fresh`).
                    std::cmp::Ordering::Equal => {
                        let (leaf, off) = fresh[ti];
                        emit(&leaf, off, out)?;
                        cpos += 1;
                        have_cur = false;
                        ti += 1;
                    }
                },
            }
        }
        Ok(())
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
        let notes: NotesStore = NotesStore::open(dir)?;
        let spent: SpentStore = SpentStore::open(dir)?;
        let tip: u64 = match fs::read(dir.join(META_FILE)) {
            Ok(b) => {
                if b.len() != 8 {
                    return Err(LedgerError::TornFile {
                        file: META_FILE.to_owned(),
                        len: b.len(),
                    });
                }
                let mut h: [u8; 8] = [0; 8];
                h.copy_from_slice(&b);
                u64::from_le_bytes(h)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(LedgerError::Io(e)),
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            tree,
            notes,
            spent,
            tip,
        })
    }

    /// Ledger directory (heights journal + tip file live at the root).
    fn dir(&self) -> PathBuf {
        self.dir.clone()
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
    /// return. Returns `false` (no write) if the leaf is already indexed.
    ///
    /// # Errors
    /// * [`LedgerError::Io`] on write/sync failure.
    /// * [`LedgerError::TornFile`] on merge I/O failure (tail+base intact,
    ///   retried on the next insert to a full partition).
    pub fn insert_note(
        &mut self,
        leaf: [u8; 32],
        cv: Commitment,
        cm: Commitment,
        pk: Address,
    ) -> Result<bool, LedgerError> {
        self.notes.insert(leaf, &cv, &cm, &pk)
    }

    /// Membership path for a leaf index.
    ///
    /// # Errors
    /// * [`LedgerError::Tree`] on unknown index (same contract as the
    ///   in-RAM tree).
    pub fn path(&self, index: u64) -> Result<MerklePath, LedgerError> {
        self.tree.path(index)
    }

    /// Mark a serial spent, linking the spent note's body for future
    /// pruning. Returns `false` (no write) if already spent — callers
    /// treat that as double-spend rejection, not an error. Durable on
    /// return. The spend height recorded is the current tip (advance it
    /// with [`Self::set_height`] as blocks land — an unset tip pins
    /// heights at genesis, which only delays pruning, never wrongly
    /// prunes).
    ///
    /// # Errors
    /// * [`LedgerError::Io`] on write/sync failure (a spent mark without
    ///   its height record leaks one body forever — bounded, crash-window
    ///   only; the nullifier itself is always recorded first).
    /// * [`LedgerError::TornFile`] on merge I/O failure (state intact).
    pub fn mark_spent(&self, id: &SerialId, leaf: &[u8; 32]) -> Result<bool, LedgerError> {
        if !self.spent.mark(id)? {
            return Ok(false);
        }
        let mut rec: [u8; HEIGHT_RECORD_LEN] = [0; HEIGHT_RECORD_LEN];
        rec[..32].copy_from_slice(leaf);
        rec[32..].copy_from_slice(&self.tip.to_le_bytes());
        append_bytes(&self.dir().join(HEIGHTS_FILE), &rec)?;
        Ok(true)
    }

    /// Advance the chain tip (called as blocks land). Persists `meta.dat`.
    ///
    /// # Errors
    /// * [`LedgerError::Io`] on write/sync failure.
    pub fn set_height(&mut self, height: u64) -> Result<(), LedgerError> {
        self.tip = height;
        let mut f: fs::File = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(self.dir().join(META_FILE))
            .map_err(LedgerError::Io)?;
        f.write_all(&height.to_le_bytes())
            .map_err(LedgerError::Io)?;
        f.sync_all().map_err(LedgerError::Io)?;
        Ok(())
    }

    /// Prune spent bodies confirmed `PRUNE_DEPTH` deep: every tracked
    /// `(leaf, Hs)` with `Hs + PRUNE_DEPTH ≤ tip` loses its body
    /// (tombstone + cache invalidate + slot freed) and leaves the heights
    /// journal, which is rewritten compacted iff anything pruned.
    /// Returns the pruned count (0 = nothing due — the common case).
    /// Idempotent: re-running prunes nothing new (tombstones make repeat
    /// prunes no-ops; the journal no longer lists them).
    ///
    /// # Errors
    /// * [`LedgerError::Io`] on read/write/sync failure (bodies already
    ///   tombstoned stay tombstoned — retry is safe).
    /// * [`LedgerError::TornFile`] on merge I/O failure (state intact).
    pub fn finalize(&self) -> Result<u64, LedgerError> {
        let dir: PathBuf = self.dir();
        let mut bytes: Vec<u8> = match fs::read(dir.join(HEIGHTS_FILE)) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(LedgerError::Io(e)),
        };
        // Torn tails truncate deterministically (partial last height is
        // unusable; the body it names stays unpruned — safe direction).
        if !bytes.len().is_multiple_of(HEIGHT_RECORD_LEN) {
            bytes.truncate(bytes.len() - bytes.len() % HEIGHT_RECORD_LEN);
            fs::write(dir.join(HEIGHTS_FILE), &bytes).map_err(LedgerError::Io)?;
        }
        let mut live: Vec<([u8; 32], u64)> = Vec::new();
        let mut pruned: u64 = 0;
        for rec in bytes.as_chunks::<HEIGHT_RECORD_LEN>().0 {
            let mut leaf: [u8; 32] = [0; 32];
            leaf.copy_from_slice(&rec[..32]);
            let mut hb: [u8; 8] = [0; 8];
            hb.copy_from_slice(&rec[32..]);
            let hs: u64 = u64::from_le_bytes(hb);
            // `saturating_add`: operator-crafted giant heights prune only
            // at a giant tip (never by wraparound).
            if hs.saturating_add(crate::PRUNE_DEPTH) <= self.tip {
                if self.notes.prune(&leaf)? {
                    pruned += 1;
                }
            } else {
                live.push((leaf, hs));
            }
        }
        if pruned > 0 {
            let tmp: PathBuf = dir.join("spend_heights.tmp");
            {
                let mut f: fs::File = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&tmp)
                    .map_err(LedgerError::Io)?;
                for (leaf, hs) in &live {
                    f.write_all(leaf).map_err(LedgerError::Io)?;
                    f.write_all(&hs.to_le_bytes()).map_err(LedgerError::Io)?;
                }
                f.sync_all().map_err(LedgerError::Io)?;
            }
            fs::rename(&tmp, dir.join(HEIGHTS_FILE)).map_err(LedgerError::Io)?;
        }
        Ok(pruned)
    }

    /// Committed leaf count (from the root journal — no replay cost).
    #[must_use]
    pub const fn leaf_count(&self) -> u64 {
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
        self.notes.get(leaf)
    }
}

#[cfg(test)]
mod tests {
    use super::{FileLedger, LedgerError};
    use crate::merkle::verify_path;
    use crate::nullifier::SerialId;
    use crate::v8_tx::LedgerView;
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
        assert!(led.mark_spent(&SerialId([7; 32]), &[7; 32]).expect("spend"));
        assert!(!led
            .mark_spent(&SerialId([7; 32]), &[7; 32])
            .expect("re-spend"));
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
        use crate::v8_tx::NoteRecord;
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
    fn torn_notes_tail_self_repairs() {
        // notes.dat has fixed 5408 B records: a torn tail is a partial
        // last body — unusable garbage nothing references (tail offsets
        // are verified) — so open truncates deterministically instead of
        // failing closed (same repair class as level files; the root
        // journal stays fail-closed as the commit point).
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
        let led2 = FileLedger::open(&dir).expect("reopen repairs");
        let rec = led2
            .get_note(&[0xAA; 32])
            .expect("complete body survives repair");
        assert_eq!(rec.cv, [[7u32; 64]; 9]);
        let len: u64 = fs::metadata(dir.join("notes.dat")).expect("stat").len();
        assert_eq!(len, super::NOTE_RECORD_LEN as u64);
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    fn test_id(part: u8, n: u32) -> SerialId {
        let mut id: [u8; 32] = [0; 32];
        id[0] = part;
        id[1..5].copy_from_slice(&n.to_le_bytes());
        id[5] = 0x5A;
        SerialId(id)
    }

    #[test]
    fn spent_merge_fires_and_survives_reopen() {
        // 16384 marks to one partition fire a real merge (threshold, not
        // a hook): base holds all ids, tail is empty, reopen agrees.
        let dir = scratch_dir();
        let led = FileLedger::open(&dir).expect("open");
        for n in 0..16_400u32 {
            assert!(led
                .mark_spent(&test_id(0x42, n), &test_id(0x42, n).0)
                .expect("mark"));
        }
        assert!(!led
            .mark_spent(&test_id(0x42, 7), &test_id(0x42, 7).0)
            .expect("dup"));
        for n in 0..16_400u32 {
            assert!(led.contains_serial(&test_id(0x42, n)), "id {n} missing");
        }
        assert!(!led.contains_serial(&test_id(0x42, 99_999)));
        assert!(!led.contains_serial(&test_id(0x43, 0)));
        // Merge fired: tail journal empty, base holds 16384+16 ids.
        let tail_len: u64 = fs::metadata(dir.join("spent").join("tail_42.dat"))
            .expect("stat")
            .len();
        assert_eq!(tail_len, 16 * 32, "tail holds only post-merge marks");
        drop(led);
        let led2 = FileLedger::open(&dir).expect("reopen");
        for n in 0..16_400u32 {
            assert!(led2.contains_serial(&test_id(0x42, n)), "id {n} lost");
        }
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn spent_matches_hashset_oracle() {
        // Differential: file backend agrees with a HashSet model on
        // random mark/contains sequences, across partitions, over reopen.
        use std::collections::HashSet;
        let dir = scratch_dir();
        let led = FileLedger::open(&dir).expect("open");
        let mut model: HashSet<[u8; 32]> = HashSet::new();
        let mut s: u64 = 0xABCD_EF01_2345_6789;
        let mut ids: Vec<SerialId> = Vec::new();
        for _ in 0..2000 {
            s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let mut id: [u8; 32] = [0; 32];
            id[..8].copy_from_slice(&s.to_le_bytes());
            id[8..16].copy_from_slice(&(s ^ 0x9E37_79B9_7F4A_7C15).to_le_bytes());
            ids.push(SerialId(id));
        }
        for id in &ids {
            let want: bool = model.insert(id.0);
            assert_eq!(led.mark_spent(id, &id.0).expect("mark"), want);
        }
        for id in ids.iter().step_by(2) {
            assert!(!led.mark_spent(id, &id.0).expect("re-mark"), "dup accepted");
        }
        for id in &ids {
            assert!(led.contains_serial(id), "missing");
        }
        assert!(!led.contains_serial(&SerialId([0xFF; 32])));
        drop(led);
        let led2 = FileLedger::open(&dir).expect("reopen");
        for id in &ids {
            assert_eq!(led2.contains_serial(id), model.contains(&id.0));
        }
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn spent_legacy_import_and_rename() {
        // v1 `spent.dat` imports through the tail path on first open,
        // then renames aside (idempotent: re-open never re-imports).
        let dir = scratch_dir();
        fs::create_dir_all(&dir).expect("mkdir");
        let mut legacy: Vec<u8> = Vec::new();
        for n in 0..3u32 {
            legacy.extend_from_slice(&test_id(0x11, n).0);
        }
        fs::write(dir.join("spent.dat"), &legacy).expect("write legacy");
        let led = FileLedger::open(&dir).expect("open imports");
        for n in 0..3u32 {
            assert!(
                led.contains_serial(&test_id(0x11, n)),
                "imported id missing"
            );
        }
        assert!(!dir.join("spent.dat").exists(), "legacy renamed");
        assert!(dir.join("spent.dat.imported").exists());
        drop(led);
        let led2 = FileLedger::open(&dir).expect("reopen");
        for n in 0..3u32 {
            assert!(led2.contains_serial(&test_id(0x11, n)));
        }
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn spent_torn_legacy_fails_closed() {
        // Torn legacy journal: spends must never silently drop.
        let dir = scratch_dir();
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("spent.dat"), [0xAA; 33]).expect("write legacy");
        match FileLedger::open(&dir) {
            Err(LedgerError::TornFile { file, len }) => {
                assert_eq!(file, "spent.dat");
                assert_eq!(len, 33);
            }
            other => panic!("must fail closed, got {other:?}"),
        }
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    fn test_note(leaf_byte: u8, n: u32) -> ([u8; 32], crate::v8_tx::NoteRecord) {
        let mut leaf: [u8; 32] = [0; 32];
        leaf[0] = leaf_byte;
        leaf[1..5].copy_from_slice(&n.to_le_bytes());
        let mut cv = [[0u32; 64]; 9];
        cv[0][0] = n;
        let rec = crate::v8_tx::NoteRecord {
            cv,
            cm: [[1u32; 64]; 9],
            pk: crate::keys::Address([[2u32; 64]; 3]),
        };
        (leaf, rec)
    }

    #[test]
    fn notes_merge_and_reopen() {
        // 16384 bodies to one partition fire a real index merge.
        let dir = scratch_dir();
        let mut led = FileLedger::open(&dir).expect("open");
        for n in 0..16_400u32 {
            let (leaf, rec) = test_note(0x33, n);
            assert!(led
                .insert_note(leaf, rec.cv, rec.cm, rec.pk)
                .expect("insert"));
        }
        let (leaf0, rec0) = test_note(0x33, 7);
        assert!(!led
            .insert_note(leaf0, rec0.cv, rec0.cm, rec0.pk)
            .expect("dup"));
        for n in 0..16_400u32 {
            let (leaf, rec) = test_note(0x33, n);
            assert_eq!(led.get_note(&leaf), Some(rec), "note {n} missing");
        }
        drop(led);
        let led2 = FileLedger::open(&dir).expect("reopen");
        for n in (0..16_400u32).step_by(97) {
            let (leaf, rec) = test_note(0x33, n);
            assert_eq!(led2.get_note(&leaf), Some(rec), "note {n} lost");
        }
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn notes_orphan_body_invisible() {
        // Tail-first ordering invariant: a body WITHOUT a tail entry is
        // unreachable — open never rescans bodies once tails exist (the
        // only scan is the one-time v1 backfill on pure-v1 state).
        // Hand-appended here AFTER a real insert, so backfill stays off.
        let dir = scratch_dir();
        let mut led = FileLedger::open(&dir).expect("open");
        let pk = crate::keys::Address([[3u32; 64]; 3]);
        led.insert_note([0xAA; 32], [[7u32; 64]; 9], [[9u32; 64]; 9], pk)
            .expect("insert");
        drop(led);
        let (leaf, rec) = test_note(0x44, 1);
        let bytes: Vec<u8> = super::encode_note(&leaf, &rec);
        {
            use std::io::Write as _;
            let mut f: fs::File = fs::OpenOptions::new()
                .append(true)
                .open(dir.join("notes.dat"))
                .expect("open bodies");
            f.write_all(&bytes).expect("write orphan");
            f.sync_all().expect("sync");
        }
        let led2 = FileLedger::open(&dir).expect("reopen");
        assert_eq!(
            led2.get_note(&leaf),
            None,
            "orphan body must stay invisible"
        );
        assert!(
            led2.get_note(&[0xAA; 32]).is_some(),
            "tailed body still resolves"
        );
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn notes_dangling_tail_dropped() {
        // Crash between tail and body appends: the tail entry dangles
        // past EOF — open drops it (bound check), `get_note` is None,
        // and the store still opens (no crash-loop).
        let dir = scratch_dir();
        let led = FileLedger::open(&dir).expect("open");
        drop(led);
        let mut trec: [u8; 40] = [0; 40];
        trec[0] = 0x45;
        trec[32..].copy_from_slice(&99_999_999u64.to_le_bytes());
        fs::create_dir_all(dir.join("notesidx")).expect("mkdir");
        fs::write(dir.join("notesidx").join("tail_45.dat"), trec).expect("write tail");
        let led2 = FileLedger::open(&dir).expect("reopen");
        let mut leaf: [u8; 32] = [0; 32];
        leaf[0] = 0x45;
        assert_eq!(led2.get_note(&leaf), None, "dangling tail must drop");
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn notes_backfill_from_v1_journal() {
        // Upgrade path: v1 bodies in `notes.dat` with a fresh (empty)
        // index — open indexes every body, then behaves normally.
        let dir = scratch_dir();
        let led = FileLedger::open(&dir).expect("open");
        drop(led);
        let (leaf_a, rec_a) = test_note(0x46, 10);
        let (leaf_b, rec_b) = test_note(0x47, 20);
        {
            use std::io::Write as _;
            let mut f: fs::File = fs::OpenOptions::new()
                .append(true)
                .open(dir.join("notes.dat"))
                .expect("open bodies");
            f.write_all(&super::encode_note(&leaf_a, &rec_a))
                .expect("write");
            f.write_all(&super::encode_note(&leaf_b, &rec_b))
                .expect("write");
            f.sync_all().expect("sync");
        }
        let led2 = FileLedger::open(&dir).expect("reopen backfills");
        assert_eq!(led2.get_note(&leaf_a), Some(rec_a));
        assert_eq!(led2.get_note(&leaf_b), Some(rec_b));
        drop(led2);
        let led3 = FileLedger::open(&dir).expect("reopen again");
        assert_eq!(led3.get_note(&leaf_a), Some(rec_a), "backfill persists");
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn notes_matches_hashmap_oracle() {
        // Differential: disk index agrees with a HashMap model on random
        // insert/get/dup sequences, over reopen.
        use std::collections::HashMap;
        let dir = scratch_dir();
        let mut led = FileLedger::open(&dir).expect("open");
        let mut model: HashMap<[u8; 32], crate::v8_tx::NoteRecord> = HashMap::new();
        let mut s: u64 = 0x0BAD_F00D_CAFE_1234;
        let mut leaves: Vec<[u8; 32]> = Vec::new();
        for _ in 0..500 {
            s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let mut leaf: [u8; 32] = [0; 32];
            leaf[..8].copy_from_slice(&s.to_le_bytes());
            leaf[8..16].copy_from_slice(&(s >> 32).to_le_bytes());
            let mut cv = [[0u32; 64]; 9];
            cv[0][0] = u32::try_from(s & 0xFFFF_FFFF).expect("test counter fits");
            let rec = crate::v8_tx::NoteRecord {
                cv,
                cm: [[1u32; 64]; 9],
                pk: crate::keys::Address([[2u32; 64]; 3]),
            };
            let want: bool = model.insert(leaf, rec).is_none();
            assert_eq!(
                led.insert_note(leaf, rec.cv, rec.cm, rec.pk)
                    .expect("insert"),
                want
            );
            leaves.push(leaf);
        }
        for _ in 0..100 {
            s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let mut leaf: [u8; 32] = [0; 32];
            leaf[..8].copy_from_slice(&s.to_le_bytes());
            assert_eq!(led.get_note(&leaf), model.get(&leaf).copied());
        }
        for leaf in &leaves {
            assert_eq!(led.get_note(leaf), model.get(leaf).copied());
        }
        drop(led);
        let led2 = FileLedger::open(&dir).expect("reopen");
        for leaf in &leaves {
            assert_eq!(
                led2.get_note(leaf),
                model.get(leaf).copied(),
                "lost on reopen"
            );
        }
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn bloom_no_false_negatives_and_bounded_fp() {
        // Bloom contract: members always hit; non-member FP rate stays
        // under 5% at capacity (correctness never depends on it — a FP
        // only costs a wasted tail scan).
        let mut b = super::Bloom::new();
        let mut s: u64 = 0xB100_0000_0000_0001;
        let mut members: Vec<[u8; 32]> = Vec::new();
        for _ in 0..1000 {
            s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let mut k: [u8; 32] = [0; 32];
            k[..8].copy_from_slice(&s.to_le_bytes());
            k[8..16].copy_from_slice(&(s >> 16).to_le_bytes());
            b.insert(&k);
            members.push(k);
        }
        for k in &members {
            assert!(b.contains(k), "false negative");
        }
        let mut fp: u32 = 0;
        for _ in 0..10_000 {
            s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(3);
            let mut k: [u8; 32] = [0; 32];
            k[..8].copy_from_slice(&s.to_le_bytes());
            k[8..16].copy_from_slice(&(s >> 16).to_le_bytes());
            if members.contains(&k) {
                continue;
            }
            if b.contains(&k) {
                fp += 1;
            }
        }
        assert!(fp < 500, "FP rate too high: {fp}/10000");
    }

    #[test]
    fn empty_ledger_opens_with_genesis_root() {
        let dir = scratch_dir();
        let led = FileLedger::open(&dir).expect("open");
        assert_eq!(led.root(), crate::merkle::MerkleTree::new().root());
        assert_eq!(led.leaf_count(), 0);
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    fn p2_note(byte: u8) -> ([u8; 32], crate::v8_tx::NoteRecord) {
        let mut leaf: [u8; 32] = [0; 32];
        leaf[0] = byte;
        let rec = crate::v8_tx::NoteRecord {
            cv: [[7u32; 64]; 9],
            cm: [[9u32; 64]; 9],
            pk: crate::keys::Address([[3u32; 64]; 3]),
        };
        (leaf, rec)
    }

    #[test]
    fn prune_lifecycle_and_boundary() {
        use crate::PRUNE_DEPTH;
        // Fund 3 notes; spend 2 at height H. Finalize at H+K-1 prunes
        // nothing; at H+K prunes exactly the spent bodies; the live body
        // and both nullifiers are untouched.
        let dir = scratch_dir();
        let mut led = FileLedger::open(&dir).expect("open");
        let (la, ra) = p2_note(0xA0);
        let (lb, rb) = p2_note(0xB0);
        let (lc, rc) = p2_note(0xC0);
        for (leaf, rec) in [(&la, &ra), (&lb, &rb), (&lc, &rc)] {
            assert!(led
                .insert_note(*leaf, rec.cv, rec.cm, rec.pk)
                .expect("insert"));
        }
        let h: u64 = 500;
        led.set_height(h).expect("tip");
        assert!(led.mark_spent(&SerialId([0xA1; 32]), &la).expect("spend a"));
        assert!(led.mark_spent(&SerialId([0xB1; 32]), &lb).expect("spend b"));
        led.set_height(h + PRUNE_DEPTH - 1).expect("tip-1");
        assert_eq!(led.finalize().expect("finalize"), 0, "too early");
        assert!(led.get_note(&la).is_some(), "unripe prune");
        led.set_height(h + PRUNE_DEPTH).expect("tip+K");
        assert_eq!(led.finalize().expect("finalize"), 2, "both spent prune");
        assert_eq!(led.get_note(&la), None, "a pruned");
        assert_eq!(led.get_note(&lb), None, "b pruned");
        assert_eq!(led.get_note(&lc), Some(rc), "live intact");
        assert!(
            led.contains_serial(&SerialId([0xA1; 32])),
            "nullifier persists"
        );
        assert!(
            led.contains_serial(&SerialId([0xB1; 32])),
            "nullifier persists"
        );
        // Idempotent: re-finalize prunes nothing new.
        assert_eq!(led.finalize().expect("finalize"), 0);
        drop(led);
        let led2 = FileLedger::open(&dir).expect("reopen");
        assert_eq!(led2.get_note(&la), None);
        assert_eq!(led2.get_note(&lc), Some(rc));
        assert!(led2.contains_serial(&SerialId([0xA1; 32])));
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn prune_frees_slots_for_reuse() {
        // Pruned body bytes return to the free-list: a later insert
        // reuses the slot instead of growing the journal (exact length
        // pin — disk bounded by max-live, not history).
        let dir = scratch_dir();
        let mut led = FileLedger::open(&dir).expect("open");
        let (la, ra) = p2_note(0xA0);
        assert!(led.insert_note(la, ra.cv, ra.cm, ra.pk).expect("insert"));
        let len1: u64 = fs::metadata(dir.join("notes.dat")).expect("stat").len();
        assert_eq!(len1, super::NOTE_RECORD_LEN as u64);
        led.set_height(0).expect("tip");
        assert!(led.mark_spent(&SerialId([1; 32]), &la).expect("spend"));
        led.set_height(crate::PRUNE_DEPTH).expect("tip+K");
        assert_eq!(led.finalize().expect("finalize"), 1);
        let (lb, rb) = p2_note(0xB0);
        assert!(led.insert_note(lb, rb.cv, rb.cm, rb.pk).expect("re-insert"));
        let len2: u64 = fs::metadata(dir.join("notes.dat")).expect("stat").len();
        assert_eq!(len2, len1, "reused slot — journal did not grow");
        assert_eq!(led.get_note(&lb), Some(rb));
        assert_eq!(led.get_note(&la), None);
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn prune_then_reinsert_resolves_new_body() {
        // Latest-wins across prune: insert, prune, re-insert the same
        // leaf — get returns the NEW body, never the tombstone or stale.
        let dir = scratch_dir();
        let mut led = FileLedger::open(&dir).expect("open");
        let (leaf, ra) = p2_note(0xA0);
        assert!(led.insert_note(leaf, ra.cv, ra.cm, ra.pk).expect("insert"));
        led.set_height(0).expect("tip");
        assert!(led.mark_spent(&SerialId([2; 32]), &leaf).expect("spend"));
        led.set_height(crate::PRUNE_DEPTH).expect("tip+K");
        assert_eq!(led.finalize().expect("finalize"), 1);
        assert_eq!(led.get_note(&leaf), None);
        let mut rb = ra;
        rb.cv[0][0] = 4242;
        assert!(led
            .insert_note(leaf, rb.cv, rb.cm, rb.pk)
            .expect("re-insert"));
        assert_eq!(led.get_note(&leaf), Some(rb), "new body wins");
        drop(led);
        let led2 = FileLedger::open(&dir).expect("reopen");
        assert_eq!(led2.get_note(&leaf), Some(rb));
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn prune_indexed_body_stays_pruned() {
        // The latent-Bloom regression pin: body merged into the index
        // FIRST, then pruned. Without the prune-time Bloom insert, the
        // tail scan is skipped and the indexed body wrongly resolves.
        let dir = scratch_dir();
        let mut led = FileLedger::open(&dir).expect("open");
        let (leaf, rec) = p2_note(0xD0);
        assert!(led
            .insert_note(leaf, rec.cv, rec.cm, rec.pk)
            .expect("insert"));
        led.notes
            .merge_partition(leaf[0] as usize)
            .expect("merge to index");
        assert_eq!(led.get_note(&leaf), Some(rec), "indexed resolves");
        led.set_height(0).expect("tip");
        assert!(led.mark_spent(&SerialId([3; 32]), &leaf).expect("spend"));
        led.set_height(crate::PRUNE_DEPTH).expect("tip+K");
        assert_eq!(led.finalize().expect("finalize"), 1);
        assert_eq!(led.get_note(&leaf), None, "pruned indexed body stays gone");
        drop(led);
        let led2 = FileLedger::open(&dir).expect("reopen");
        assert_eq!(led2.get_note(&leaf), None, "still gone after reopen");
        assert!(led2.contains_serial(&SerialId([3; 32])));
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn fold_tail_last_wins_and_drops_tombstones() {
        use super::{NotesStore, TOMBSTONE};
        fn rec(leaf_byte: u8, off: u64) -> [u8; 40] {
            let mut r: [u8; 40] = [0; 40];
            r[0] = leaf_byte;
            r[32..].copy_from_slice(&off.to_le_bytes());
            r
        }
        let mut tail: Vec<u8> = Vec::new();
        tail.extend_from_slice(&rec(0x01, 100)); // insert
        tail.extend_from_slice(&rec(0x02, 200)); // insert
        tail.extend_from_slice(&rec(0x01, TOMBSTONE)); // prune 0x01
        tail.extend_from_slice(&rec(0x03, 999_999_999)); // dangling (past EOF)
        tail.extend_from_slice(&rec(0x01, 300)); // re-insert 0x01
        tail.extend_from_slice(&rec(0x02, TOMBSTONE)); // prune 0x02
        let folded = NotesStore::fold_tail(&tail, 100_000);
        // 0x01 → 300 (latest wins over tombstone), 0x02 dropped,
        // 0x03 dropped (dangling), sorted ascending.
        assert_eq!(folded.len(), 1);
        assert_eq!(folded[0].0[0], 0x01);
        assert_eq!(folded[0].1, 300);
    }

    /// File-descriptor budget: one open ledger must stay far below the
    /// 1024 default (the P1b design held ~550 open handles and `EMFILE`d
    /// under parallel tests on CI — this pin fails the build if the
    /// footprint regresses past 40). Counts held handles via the Debug
    /// representation (deterministic, parallel-safe — unlike `/proc`
    /// process-wide counting). Unix-only (`File` debug format).
    #[cfg(unix)]
    #[test]
    fn open_file_handles_bounded() {
        let dir = scratch_dir();
        let led = FileLedger::open(&dir).expect("open");
        let dbg: String = format!("{led:?}");
        // Each held `File` debugs as `File { fd: N, ... }`.
        let held: usize = dbg.matches("fd:").count();
        drop(led);
        fs::remove_dir_all(&dir).expect("cleanup");
        assert!(
            held <= 40,
            "fd footprint regressed: {held} open handles for one ledger"
        );
    }

    #[test]
    fn tip_persists_and_torn_meta_fails_closed() {
        let dir = scratch_dir();
        let mut led = FileLedger::open(&dir).expect("open");
        led.set_height(12345).expect("tip");
        drop(led);
        let led2 = FileLedger::open(&dir).expect("reopen");
        assert_eq!(led2.finalize().expect("finalize at tip"), 0);
        drop(led2);
        fs::write(dir.join("meta.dat"), [0xFF; 3]).expect("torn meta");
        match FileLedger::open(&dir) {
            Err(LedgerError::TornFile { file, len }) => {
                assert_eq!(file, "meta.dat");
                assert_eq!(len, 3);
            }
            other => panic!("must fail closed, got {other:?}"),
        }
        fs::remove_dir_all(&dir).expect("cleanup");
    }
}
