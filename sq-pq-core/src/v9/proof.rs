// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! v9 wire: version + `d` + `z_w` + `z_e` + salt (8065 B).
//!
//! Both response blocks use 25-bit offset-binary packing with offset
//! `2^24`; valid words lie in `[2^24−RESP, 2^24+RESP]`, which combines
//! canonicality and the response bound.

use crate::error::{Error, Result};
use crate::params_v9::{
    DIGEST_BYTES_V9, MASK_BOUND_V9, PACK_BITS_V9, PACK_BITS_V9_USIZE, PACK_OFFSET_V9,
    PROOF_BYTES_V9, PROOF_VERSION_V9, RESP_BOUND_V9, SALT_BYTES_V9, Z_E_BYTES_V9, Z_W_BYTES_V9,
};
use crate::v9::ring::{centered, Poly, NCOEFFS, Q};

/// Response polynomials per R* block (20).
pub const Z_POLYS: usize = 20;
/// One R* response block type.
pub type ResponseBlock = [Poly; Z_POLYS];
/// Packed bytes per response polynomial (25-bit words).
pub const Z_POLY_BYTES: usize = NCOEFFS * (PACK_BITS_V9_USIZE) / 8;

/// Pack an arbitrary response slice (each poly one 200 B block).
///
/// # Errors
/// * [`Error::InvalidParams`] on bad output length or out-of-range coeff.
#[inline]
pub fn pack_slice(z: &[Poly], out: &mut [u8]) -> Result<()> {
    if out.len() != z.len() * Z_POLY_BYTES {
        return Err(Error::InvalidParams);
    }
    let bits: u32 = PACK_BITS_V9;
    let mut acc: u64 = 0;
    let mut nbits: u32 = 0;
    let mut pos: usize = 0;
    for poly in z {
        for c in poly {
            let v: i64 = centered(*c);
            if v < -i64::from(RESP_BOUND_V9) || v > i64::from(RESP_BOUND_V9) {
                return Err(Error::InvalidParams);
            }
            let word: u64 =
                u64::try_from(i64::from(PACK_OFFSET) + v).map_err(|_| Error::InvalidParams)?;
            acc |= word << nbits;
            nbits += bits;
            while nbits >= 8 {
                *out.get_mut(pos).ok_or(Error::InvalidParams)? =
                    u8::try_from(acc & 0xFF).unwrap_or(0);
                pos += 1;
                acc >>= 8;
                nbits -= 8;
            }
        }
    }
    Ok(())
}

/// Pack canonical field polynomials (25-bit words, `word < q`).
///
/// Used for the mixed amount block: a uniform full-field mask makes the
/// response distribution independent of the 20-bit amount.
///
/// # Errors
/// * [`Error::InvalidParams`] on bad length or non-canonical coefficient.
#[inline]
pub fn pack_full_slice(z: &[Poly], out: &mut [u8]) -> Result<()> {
    if out.len() != z.len() * Z_POLY_BYTES {
        return Err(Error::InvalidParams);
    }
    let bits: u32 = PACK_BITS_V9;
    let mut acc: u64 = 0;
    let mut nbits: u32 = 0;
    let mut pos: usize = 0;
    for poly in z {
        for c in poly {
            if *c >= Q {
                return Err(Error::InvalidParams);
            }
            let word: u64 = u64::from(*c);
            acc |= word << nbits;
            nbits += bits;
            while nbits >= 8 {
                *out.get_mut(pos).ok_or(Error::InvalidParams)? =
                    u8::try_from(acc & 0xFF).unwrap_or(0);
                pos += 1;
                acc >>= 8;
                nbits -= 8;
            }
        }
    }
    Ok(())
}

/// Unpack canonical field polynomials (25-bit words, `word < q`).
///
/// # Panics
/// Never in practice: the 25-bit word bound is checked before casts.
///
/// # Errors
/// * [`Error::MalformedEncoding`] on bad length or non-canonical word.
#[inline]
pub fn unpack_full_slice(raw: &[u8], out: &mut [Poly]) -> Result<()> {
    if raw.len() != out.len() * Z_POLY_BYTES {
        return Err(Error::MalformedEncoding);
    }
    let bits: u32 = PACK_BITS_V9;
    let mask: u64 = (1u64 << bits) - 1;
    let mut acc: u64 = 0;
    let mut nbits: u32 = 0;
    let mut pos: usize = 0;
    for poly in out.iter_mut() {
        for c in poly.iter_mut() {
            while nbits < bits {
                acc |= u64::from(*raw.get(pos).ok_or(Error::MalformedEncoding)?) << nbits;
                pos += 1;
                nbits += 8;
            }
            let word: u32 = u32::try_from(acc & mask).map_err(|_| Error::MalformedEncoding)?;
            acc >>= bits;
            nbits -= bits;
            if word >= Q {
                return Err(Error::MalformedEncoding);
            }
            *c = word;
        }
    }
    Ok(())
}

/// Unpack an arbitrary response slice (length must be `out.len()*200`).
///
/// # Panics
/// Never in practice: the 25-bit word bound is checked before casts.
///
/// # Errors
/// * [`Error::MalformedEncoding`] on bad length or non-canonical word.
#[inline]
pub fn unpack_slice(raw: &[u8], out: &mut [Poly]) -> Result<()> {
    if raw.len() != out.len() * Z_POLY_BYTES {
        return Err(Error::MalformedEncoding);
    }
    let bits: u32 = PACK_BITS_V9;
    let mask: u64 = (1u64 << bits) - 1;
    let mut acc: u64 = 0;
    let mut nbits: u32 = 0;
    let mut pos: usize = 0;
    for poly in out.iter_mut() {
        for c in poly.iter_mut() {
            while nbits < bits {
                acc |= u64::from(*raw.get(pos).ok_or(Error::MalformedEncoding)?) << nbits;
                pos += 1;
                nbits += 8;
            }
            let word: u32 = u32::try_from(acc & mask).map_err(|_| Error::MalformedEncoding)?;
            acc >>= bits;
            nbits -= bits;
            if !(Z_MIN..=Z_MAX).contains(&word) {
                return Err(Error::MalformedEncoding);
            }
            let centered_val: i64 = i64::from(word) - i64::from(PACK_OFFSET);
            *c = if centered_val < 0 {
                Q - u32::try_from(-centered_val).map_err(|_| Error::MalformedEncoding)?
            } else {
                u32::try_from(centered_val).map_err(|_| Error::MalformedEncoding)?
            };
        }
    }
    Ok(())
}

/// Offset `2^24` (packing).
pub const PACK_OFFSET: u32 = PACK_OFFSET_V9;
/// Valid packed-word lower bound.
pub const Z_MIN: u32 = PACK_OFFSET_V9 - RESP_BOUND_V9;
/// Valid packed-word upper bound.
pub const Z_MAX: u32 = PACK_OFFSET_V9 + RESP_BOUND_V9;
/// Digest offset.
pub const DIGEST_OFF: usize = 0;
/// `z_w` offset.
pub const ZW_OFF: usize = DIGEST_BYTES_V9;
/// `z_e` offset.
pub const ZE_OFF: usize = ZW_OFF + Z_W_BYTES_V9;
/// Salt offset.
pub const SALT_OFF: usize = ZE_OFF + Z_E_BYTES_V9;

const _: () = {
    assert!(SALT_OFF + SALT_BYTES_V9 == PROOF_BYTES_V9 - 1);
};
const _: () = {
    assert!(MASK_BOUND_V9 == 1 << 24);
};

/// Versioned v9 proof container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Proof {
    /// Format version (must equal `PROOF_VERSION_V9`).
    pub version: u8,
    /// Body (`PROOF_BYTES_V9 - 1` bytes).
    pub body: [u8; PROOF_BYTES_V9 - 1],
}

impl Proof {
    /// Serialize (`version || body`).
    #[must_use]
    #[inline]
    pub fn to_bytes(&self) -> [u8; PROOF_BYTES_V9] {
        let mut out: [u8; PROOF_BYTES_V9] = [0; PROOF_BYTES_V9];
        out[0] = self.version;
        out[1..].copy_from_slice(&self.body);
        out
    }

    /// Parse with version check.
    ///
    /// # Errors
    /// * [`Error::MalformedEncoding`] on version mismatch.
    #[inline]
    pub fn from_bytes(b: &[u8; PROOF_BYTES_V9]) -> Result<Self> {
        if b[0] != PROOF_VERSION_V9 {
            return Err(Error::MalformedEncoding);
        }
        let mut body: [u8; PROOF_BYTES_V9 - 1] = [0; PROOF_BYTES_V9 - 1];
        body.copy_from_slice(&b[1..]);
        Ok(Self {
            version: b[0],
            body,
        })
    }

    /// Parse from a slice (exact length).
    ///
    /// # Errors
    /// * [`Error::MalformedEncoding`] on length or version mismatch.
    #[inline]
    pub fn from_slice(raw: &[u8]) -> Result<Self> {
        if raw.len() != PROOF_BYTES_V9 {
            return Err(Error::MalformedEncoding);
        }
        let mut fixed: [u8; PROOF_BYTES_V9] = [0; PROOF_BYTES_V9];
        fixed.copy_from_slice(raw);
        Self::from_bytes(&fixed)
    }
}

/// Pack one response block into 25-bit offset-binary words (LSB-first).
///
/// # Errors
/// * [`Error::InvalidParams`] if any coefficient is outside
///   `±RESP_BOUND_V9` or `out.len()` is wrong.
#[inline]
pub fn pack_block<const N: usize>(z: &[Poly; N], out: &mut [u8]) -> Result<()> {
    pack_slice(z.as_slice(), out)
}

/// Unpack one response block, enforcing canonical 25-bit range.
///
/// # Panics
/// Never in practice: bounds are checked before the narrowing casts
/// (`expect` guards the fixed 25-bit layout).
///
/// # Errors
/// * [`Error::MalformedEncoding`] on word outside `[Z_MIN, Z_MAX]` (this
///   enforces both canonicality and `‖z‖∞ ≤ RESP`), or bad length.
#[inline]
pub fn unpack_block<const N: usize>(raw: &[u8]) -> Result<[Poly; N]> {
    let mut z: [Poly; N] = [[0; NCOEFFS]; N];
    unpack_slice(raw, &mut z)?;
    Ok(z)
}

/// Extract the digest from a body.
#[must_use]
#[inline]
pub fn digest_of(body: &[u8; PROOF_BYTES_V9 - 1]) -> [u8; 32] {
    let mut d: [u8; 32] = [0; 32];
    d.copy_from_slice(&body[DIGEST_OFF..DIGEST_OFF + 32]);
    d
}

/// Extract the salt from a body.
#[must_use]
#[inline]
pub fn salt_of(body: &[u8; PROOF_BYTES_V9 - 1]) -> [u8; 32] {
    let mut s: [u8; 32] = [0; 32];
    s.copy_from_slice(&body[SALT_OFF..SALT_OFF + 32]);
    s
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
    use super::*;

    #[test]
    fn full_pack_roundtrip_and_canonical() {
        let mut z: [Poly; 1] = [[0; NCOEFFS]; 1];
        for (k, c) in z[0].iter_mut().enumerate() {
            *c = (k as u32 * 7919) % Q;
        }
        z[0][0] = Q - 1;
        let mut buf: [u8; Z_POLY_BYTES] = [0; Z_POLY_BYTES];
        pack_full_slice(&z, &mut buf).expect("pack");
        let mut out: [Poly; 1] = [[0; NCOEFFS]; 1];
        unpack_full_slice(&buf, &mut out).expect("unpack");
        assert_eq!(out, z);
        // Non-canonical coefficients refuse both directions.
        z[0][0] = Q;
        assert_eq!(pack_full_slice(&z, &mut buf), Err(Error::InvalidParams));
        let bad: [u8; Z_POLY_BYTES] = [0xFF; Z_POLY_BYTES];
        assert_eq!(
            unpack_full_slice(&bad, &mut out),
            Err(Error::MalformedEncoding)
        );
    }

    #[test]
    fn pack_roundtrip_and_bounds() {
        let mut z: [Poly; Z_POLYS] = [[0; NCOEFFS]; Z_POLYS];
        for (i, poly) in z.iter_mut().enumerate() {
            for (k, c) in poly.iter_mut().enumerate() {
                let v: i64 = ((i * 7 + k * 13) as i64 % (2 * i64::from(RESP_BOUND_V9) + 1))
                    - i64::from(RESP_BOUND_V9);
                *c = if v < 0 {
                    Q - u32::try_from(-v).expect("bounded")
                } else {
                    u32::try_from(v).expect("bounded")
                };
            }
        }
        let mut buf: [u8; Z_W_BYTES_V9] = [0; Z_W_BYTES_V9];
        pack_block::<Z_POLYS>(&z, &mut buf).expect("pack");
        assert_eq!(unpack_block::<Z_POLYS>(&buf).expect("unpack"), z);
        // Out-of-range coefficient refuses to pack.
        z[0][0] = (RESP_BOUND_V9 + 1) % Q;
        assert_eq!(
            pack_block::<Z_POLYS>(&z, &mut buf),
            Err(Error::InvalidParams)
        );
        // Out-of-range packed word refuses to unpack.
        let mut buf2: [u8; Z_W_BYTES_V9] = [0; Z_W_BYTES_V9];
        buf2[0] = 0xFF;
        buf2[1] = 0xFF;
        buf2[2] = 0xFF;
        buf2[3] = 0xFF;
        assert_eq!(
            unpack_block::<Z_POLYS>(&buf2),
            Err(Error::MalformedEncoding)
        );
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod edge_tests {
    use super::*;
    use crate::error::Error;

    #[test]
    fn pack_and_unpack_length_errors() {
        assert_eq!(pack_slice(&[], &mut [0u8; 1]), Err(Error::InvalidParams));
        assert_eq!(
            pack_full_slice(&[], &mut [0u8; 1]),
            Err(Error::InvalidParams)
        );
        assert_eq!(
            unpack_full_slice(&[0u8; 1], &mut []),
            Err(Error::MalformedEncoding)
        );
        assert_eq!(
            unpack_slice(&[0u8; 1], &mut []),
            Err(Error::MalformedEncoding)
        );
    }

    #[test]
    fn proof_parse_version_and_length() {
        let mut raw = [0u8; PROOF_BYTES_V9];
        raw[0] = 0;
        assert_eq!(Proof::from_bytes(&raw), Err(Error::MalformedEncoding));
        raw[0] = PROOF_VERSION_V9;
        let p = Proof::from_bytes(&raw).expect("valid version");
        assert_eq!(p.version, PROOF_VERSION_V9);
        assert_eq!(
            Proof::from_slice(&raw[..PROOF_BYTES_V9 - 1]),
            Err(Error::MalformedEncoding)
        );
        assert!(Proof::from_slice(&raw).is_ok());
    }
}
