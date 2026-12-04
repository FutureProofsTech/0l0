// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! Local rollup archive/DA store.
//!
//! Stores opaque full batch/note/proof blobs keyed by their 32-byte
//! content hash. This is the off-chain archive side of the rollup: the
//! L1 keeps compact state diffs, while archive/DA nodes keep the data
//! needed for fraud proofs and wallet recovery.
//!
//! Single-writer, append-only, fsync-on-put, fail-closed on torn records.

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

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sq_pq::hash::hash;

const BLOBS_FILE: &str = "rollup_blobs.dat";
const RECORD_HEADER: usize = 32 + 8;

/// 32-byte blob id (content hash).
pub type BlobId = [u8; 32];

/// Archive failures.
#[derive(Debug)]
pub enum ArchiveError {
    /// Filesystem failure.
    Io(std::io::Error),
    /// Torn/foreign file.
    TornFile {
        /// File name.
        file: String,
        /// Offending length.
        len: usize,
    },
    /// Length exceeds the platform address space.
    TooLarge,
}

impl core::fmt::Display for ArchiveError {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "archive I/O: {e}"),
            Self::TornFile { file, len } => write!(f, "archive {file} torn ({len} bytes)"),
            Self::TooLarge => f.write_str("archive blob too large"),
        }
    }
}

impl From<std::io::Error> for ArchiveError {
    #[inline]
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Append-only content-addressed blob store.
#[derive(Debug)]
pub struct ArchiveStore {
    dir: PathBuf,
    file: File,
    index: HashMap<BlobId, (u64, u64)>,
    total: u64,
}

impl ArchiveStore {
    /// Open or create an archive directory.
    ///
    /// # Errors
    /// * [`ArchiveError::Io`] on filesystem failure.
    /// * [`ArchiveError::TornFile`] on a truncated record.
    /// * [`ArchiveError::TooLarge`] if a record length exceeds `usize`.
    #[inline]
    pub fn open(dir: &Path) -> Result<Self, ArchiveError> {
        fs::create_dir_all(dir)?;
        let path = dir.join(BLOBS_FILE);
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(&path)?;
        let len_u64 = file.metadata()?.len();
        let len = usize::try_from(len_u64).map_err(|_| ArchiveError::TooLarge)?;
        let mut index: HashMap<BlobId, (u64, u64)> = HashMap::new();
        let mut pos: u64 = 0;
        let mut header = [0u8; RECORD_HEADER];
        while pos < len_u64 {
            if len_u64 - pos < u64::try_from(RECORD_HEADER).unwrap_or(0) {
                return Err(ArchiveError::TornFile {
                    file: BLOBS_FILE.to_owned(),
                    len,
                });
            }
            file.seek(SeekFrom::Start(pos))?;
            file.read_exact(&mut header)?;
            let mut id: BlobId = [0; 32];
            id.copy_from_slice(&header[..32]);
            let mut size_bytes = [0u8; 8];
            size_bytes.copy_from_slice(&header[32..]);
            let size = u64::from_le_bytes(size_bytes);
            let end = pos
                .checked_add(u64::try_from(RECORD_HEADER).unwrap_or(0))
                .and_then(|x| x.checked_add(size))
                .ok_or(ArchiveError::TooLarge)?;
            if end > len_u64 {
                return Err(ArchiveError::TornFile {
                    file: BLOBS_FILE.to_owned(),
                    len,
                });
            }
            index.insert(id, (pos + u64::try_from(RECORD_HEADER).unwrap_or(0), size));
            pos = end;
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            file,
            index,
            total: len_u64,
        })
    }

    /// Directory backing this archive.
    #[must_use]
    #[inline]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Number of stored blobs.
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// True iff empty.
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Total bytes on disk.
    #[must_use]
    #[inline]
    pub const fn total_bytes(&self) -> u64 {
        self.total
    }

    /// Store a blob; returns its content hash. Idempotent.
    ///
    /// # Errors
    /// * [`ArchiveError::Io`] on write/sync failure.
    /// * [`ArchiveError::TooLarge`] if the payload exceeds `u64`.
    #[inline]
    pub fn put(&mut self, data: &[u8]) -> Result<BlobId, ArchiveError> {
        let id = hash(data);
        if self.index.contains_key(&id) {
            return Ok(id);
        }
        let size = u64::try_from(data.len()).map_err(|_| ArchiveError::TooLarge)?;
        self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(&id)?;
        self.file.write_all(&size.to_le_bytes())?;
        self.file.write_all(data)?;
        self.file.sync_all()?;
        let offset = self
            .total
            .checked_add(u64::try_from(RECORD_HEADER).unwrap_or(0))
            .ok_or(ArchiveError::TooLarge)?;
        self.index.insert(id, (offset, size));
        self.total = offset.checked_add(size).ok_or(ArchiveError::TooLarge)?;
        Ok(id)
    }

    /// Retrieve a blob.
    ///
    /// # Errors
    /// * [`ArchiveError::Io`] on read failure.
    /// * [`ArchiveError::TooLarge`] if the record cannot fit in memory.
    #[inline]
    pub fn get(&mut self, id: &BlobId) -> Result<Option<Vec<u8>>, ArchiveError> {
        let Some((offset, size)) = self.index.get(id).copied() else {
            return Ok(None);
        };
        let len = usize::try_from(size).map_err(|_| ArchiveError::TooLarge)?;
        self.file.seek(SeekFrom::Start(offset))?;
        let mut out = vec![0u8; len];
        self.file.read_exact(&mut out)?;
        Ok(Some(out))
    }

    /// True iff the blob is present.
    #[must_use]
    #[inline]
    pub fn contains(&self, id: &BlobId) -> bool {
        self.index.contains_key(id)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "sq-chain-archive-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        p
    }

    #[test]
    fn put_get_reopen_and_idempotent() {
        let dir = scratch("roundtrip");
        let id;
        {
            let mut a = ArchiveStore::open(&dir).expect("open");
            assert!(a.is_empty());
            id = a.put(b"full v9 batch data").expect("put");
            assert_eq!(a.put(b"full v9 batch data").expect("dup"), id);
            assert_eq!(a.len(), 1);
            assert!(a.contains(&id));
            assert_eq!(
                a.get(&id).expect("get").as_deref(),
                Some(&b"full v9 batch data"[..])
            );
        }
        let mut a = ArchiveStore::open(&dir).expect("reopen");
        assert_eq!(a.len(), 1);
        assert!(a.total_bytes() > 0);
        assert_eq!(
            a.get(&id).expect("get").as_deref(),
            Some(&b"full v9 batch data"[..])
        );
        assert!(a.get(&[9; 32]).expect("miss").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn torn_record_fails_closed() {
        let dir = scratch("torn");
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join(BLOBS_FILE), [0u8; 5]).expect("write");
        assert!(matches!(
            ArchiveStore::open(&dir),
            Err(ArchiveError::TornFile { .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
