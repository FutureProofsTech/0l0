// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! Fiat-Shamir transcript over BLAKE3 (stack-only, canonical LE encoding).
//!
//! Domain separation tags are single bytes mixed into the XOF stage.
//! Every absorption binds `(label || len_le16 || data)` into a 32-byte chain:
//! `state = hash(state || label || len || data)`. Challenges are squeezed via
//! [`crate::hash::xof_into`] with distinct tags, so omitting any field changes
//! all downstream challenges (red-team mutation tests).

use crate::error::{Error, Result};
use crate::hash as blake3;

#[inline]
fn copy_at(buf: &mut [u8], off: usize, data: &[u8]) -> Result<()> {
    let end: usize = off.checked_add(data.len()).ok_or(Error::TranscriptError)?;
    buf.get_mut(off..end)
        .ok_or(Error::TranscriptError)?
        .copy_from_slice(data);
    Ok(())
}

/// Round-challenge domain (v0.1 challenge seeds; reused by the JL
/// aggregation follow-up).
pub const TAG_PROJ: u8 = 0x50;
/// Blinding domain (rejection-sampling salt derivation).
pub const TAG_BLIND: u8 = 0x42;

/// Fixed transcript: 32-byte chain state, no heap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transcript {
    state: [u8; 32],
}

impl Transcript {
    /// New transcript from a domain string (hashed to 32 B, stack-only).
    #[must_use]
    #[inline]
    pub fn new(domain: &[u8]) -> Self {
        Self {
            state: blake3::hash(domain),
        }
    }

    /// Absorb `(label || data)` with a canonical length prefix.
    ///
    /// Data over 1024 B is digested before staging (stack stays bounded);
    /// the hard cap is 4096 B (raised in v3: `y`/`t1` absorbs are 2304 B).
    ///
    /// # Errors
    /// * [`Error::TranscriptError`] if `label.len() > 64` or `data.len() > 4096`.
    #[inline]
    pub fn absorb(&mut self, label: &[u8], data: &[u8]) -> Result<()> {
        if label.len() > 64 || data.len() > 4096 {
            return Err(Error::TranscriptError);
        }
        let len16: u16 = u16::try_from(data.len()).map_err(|_| Error::TranscriptError)?;
        // Fixed scratch sized for the short path; long data is digested first
        // so the stack frame stays bounded either way.
        let (staging, staged_len): ([u8; 1122], usize) = if data.len() <= 1024 {
            let mut buf: [u8; 32 + 64 + 2 + 1024] = [0; 1122];
            copy_at(&mut buf, 0, &self.state)?;
            copy_at(&mut buf, 32, label)?;
            let lb: usize = 32 + label.len();
            copy_at(&mut buf, lb, &len16.to_le_bytes())?;
            copy_at(&mut buf, lb + 2, data)?;
            (buf, lb + 2 + data.len())
        } else {
            let d: [u8; 32] = blake3::hash(data);
            let mut buf: [u8; 32 + 64 + 2 + 1024] = [0; 1122];
            copy_at(&mut buf, 0, &self.state)?;
            copy_at(&mut buf, 32, label)?;
            let lb: usize = 32 + label.len();
            copy_at(&mut buf, lb, &len16.to_le_bytes())?;
            copy_at(&mut buf, lb + 2, &d)?;
            (buf, lb + 34)
        };
        self.state = blake3::hash(staging.get(..staged_len).ok_or(Error::TranscriptError)?);
        Ok(())
    }

    /// Squeeze `out.len()` bytes under `tag`.
    ///
    /// # Errors
    /// * Propagates [`blake3::xof_into`] length errors.
    #[inline]
    pub fn squeeze(&self, tag: u8, out: &mut [u8]) -> Result<()> {
        blake3::xof_into(&self.state, tag, out)
    }

    /// Squeeze a 32-byte challenge.
    ///
    /// # Errors
    /// * Propagates [`blake3::xof_into`] length errors (unreachable for 32 B).
    #[inline]
    pub fn challenge32(&self, tag: u8) -> Result<[u8; 32]> {
        let mut out: [u8; 32] = [0; 32];
        self.squeeze(tag, &mut out)?;
        Ok(out)
    }

    /// Current chain bytes.
    #[must_use]
    #[inline]
    pub const fn state(&self) -> [u8; 32] {
        self.state
    }
}

impl Default for Transcript {
    #[inline]
    fn default() -> Self {
        Self::new(b"sq-pq/v0.1")
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::float_arithmetic,
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    clippy::alloc_instead_of_core,
    clippy::many_single_char_names
)]
#[allow(clippy::missing_panics_doc)]
mod tests {
    use super::{Transcript, TAG_PROJ};

    #[test]
    fn absorb_is_binding() {
        let mut a: Transcript = Transcript::new(b"sq-pq/v0.1");
        let mut b: Transcript = Transcript::new(b"sq-pq/v0.1");
        a.absorb(b"root", &[1, 2, 3]).expect("absorb");
        b.absorb(b"root", &[1, 2, 4]).expect("absorb");
        assert_ne!(a.state(), b.state());
    }

    #[test]
    fn label_matters() {
        let mut a: Transcript = Transcript::new(b"sq-pq/v0.1");
        let mut b: Transcript = Transcript::new(b"sq-pq/v0.1");
        a.absorb(b"a", b"data").expect("absorb");
        b.absorb(b"b", b"data").expect("absorb");
        assert_ne!(
            a.challenge32(TAG_PROJ).expect("challenge"),
            b.challenge32(TAG_PROJ).expect("challenge")
        );
    }

    #[test]
    fn drop_field_changes_challenge() {
        let mut full: Transcript = Transcript::new(b"sq-pq/v0.1");
        full.absorb(b"y", &[1; 32]).expect("absorb");
        full.absorb(b"root", &[2; 32]).expect("absorb");
        let c_full: [u8; 32] = full.challenge32(TAG_PROJ).expect("challenge");
        let mut dropped: Transcript = Transcript::new(b"sq-pq/v0.1");
        dropped.absorb(b"y", &[1; 32]).expect("absorb");
        let c_dropped: [u8; 32] = dropped.challenge32(TAG_PROJ).expect("challenge");
        assert_ne!(c_full, c_dropped);
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod edge_tests {
    use super::*;

    #[test]
    fn absorb_limits_long_data_and_default() {
        let mut tr = Transcript::default();
        assert_eq!(tr.absorb(&[0u8; 65], b"x"), Err(Error::TranscriptError));
        assert_eq!(tr.absorb(b"x", &[0u8; 4097]), Err(Error::TranscriptError));
        assert!(tr.absorb(b"x", &[0u8; 2048]).is_ok());
        assert!(tr.absorb(b"x", &[0u8; 1025]).is_ok());
        assert_eq!(tr.state(), tr.state());
    }
}
