// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! Versioned proof wire format (v8: pack block removed, 1265 B).
//!
//! Body layout (round blocks: `H(t1)` digest; `z` 15-bit packed
//! LSB-first coeff-major):
//! ```text
//! round j (1232 B each, j = 0..TAU):
//!   d_j  : mask-commitment digest H(t1_j), 32 B (any bytes valid —
//!          the verifier recomputes t1'_j = A·z_j − c_j⋆y and checks
//!          the digest; see 0l0_chain/v7-digests.md)
//!   z_j  : response, 640 coeffs × 15 bits (1200 B, no pad bits)
//! chal (32 B): master salt (no reserved tail)
//! ```
//! v8: NO packing block (SR-2/D16 — `u = ⟨r,r⟩` leaked an exact witness
//! equation per proof; the `v` slot was already canonically zero).
//! Total body `1264 B` + 1 version byte = [`PROOF_BYTES`]. Packed words
//! outside `[Z_PACK_MIN, Z_PACK_MAX]` are non-canonical
//! ([`Error::MalformedEncoding`]). v7 (1273 B, with `u/v` pack) and
//! earlier stopped verifying at the v8 cutover (version gate).

use crate::error::{Error, Result};
use crate::params::{
    CHALLENGE_BYTES, M_COLS, PROOF_BYTES, PROOF_VERSION, QUAD_OPEN_BYTES, T1_DIGEST_BYTES, TAU,
    Z_PACKED_BYTES,
};
use crate::ring::{Poly, NCOEFFS};

/// One round block: `digest ‖ z_packed`.
pub const ROUND_BYTES: usize = T1_DIGEST_BYTES + Z_PACKED_BYTES;
/// Offset of round `j` inside the body.
#[must_use]
pub const fn round_off(j: usize) -> usize {
    j * ROUND_BYTES
}
/// Offset of the packing block inside the body.
///
/// v8: the pack block is removed ([`QUAD_OPEN_BYTES`] is 0), so this
/// equals [`CHAL_OFF`] — the salt immediately follows the last round.
/// Kept as a named constant so layout readers see where the pack block
/// was (and any reintroduction must move both offsets deliberately).
pub const PACK_OFF: usize = TAU * ROUND_BYTES;
/// Offset of the challenge block inside the body.
pub const CHAL_OFF: usize = TAU * ROUND_BYTES + QUAD_OPEN_BYTES;

const _: () = assert!(
    CHAL_OFF + CHALLENGE_BYTES == PROOF_BYTES - 1,
    "layout fills body"
);
const _: () = assert!(ROUND_BYTES == 1232, "round layout");
const _: () = assert!(PROOF_BYTES == 1265, "v8 wire size");

/// Versioned proof container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proof {
    /// Format version (must equal [`PROOF_VERSION`]).
    pub version: u8,
    /// Opaque body (structured in P5/P6; reserved zero until then).
    pub body: [u8; PROOF_BYTES - 1],
}

const _: () = assert!(PROOF_BYTES > 1, "header fits");

impl Proof {
    /// Serialize canonically (`version || body`).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PROOF_BYTES] {
        let mut out: [u8; PROOF_BYTES] = [0; PROOF_BYTES];
        out[0] = self.version;
        out[1..].copy_from_slice(&self.body);
        out
    }

    /// Parse with version + reserved-zero checks.
    ///
    /// Structural checks only (version byte); field semantics (coefficient
    /// ranges, reserved regions) are enforced by the verifier, never here.
    ///
    /// # Errors
    /// * [`Error::MalformedEncoding`] on version mismatch.
    pub fn from_bytes(b: &[u8; PROOF_BYTES]) -> Result<Self> {
        if b[0] != PROOF_VERSION {
            return Err(Error::MalformedEncoding);
        }
        let mut body: [u8; PROOF_BYTES - 1] = [0; PROOF_BYTES - 1];
        body.copy_from_slice(&b[1..]);
        Ok(Self {
            version: b[0],
            body,
        })
    }

    /// Parse from a variable-length slice (transport framing entry point).
    ///
    /// Truncated, overlong, and empty inputs are rejected here so callers
    /// never slice attacker-controlled buffers themselves.
    ///
    /// # Errors
    /// * [`Error::MalformedEncoding`] if `raw.len() != PROOF_BYTES` or the
    ///   version byte mismatches.
    pub fn from_slice(raw: &[u8]) -> Result<Self> {
        if raw.len() != PROOF_BYTES {
            return Err(Error::MalformedEncoding);
        }
        let mut fixed: [u8; PROOF_BYTES] = [0; PROOF_BYTES];
        fixed.copy_from_slice(raw);
        Self::from_bytes(&fixed)
    }
}

/// Encode one polynomial as 256 LE bytes (coefficients `< Q` by construction).
pub fn encode_poly(p: &Poly, out: &mut [u8]) {
    debug_assert_eq!(out.len(), NCOEFFS * 4);
    for (k, c) in p.iter().enumerate() {
        out[k * 4..k * 4 + 4].copy_from_slice(&c.to_le_bytes());
    }
}

/// Decode one polynomial, enforcing canonical coefficients `< Q`.
///
/// # Errors
/// * [`Error::MalformedEncoding`] if any coefficient is `>= Q`.
pub fn decode_poly(raw: &[u8]) -> Result<Poly> {
    use crate::params::Q;
    if raw.len() != NCOEFFS * 4 {
        return Err(Error::MalformedEncoding);
    }
    let mut p: Poly = [0; NCOEFFS];
    for k in 0..NCOEFFS {
        let mut b: [u8; 4] = [0; 4];
        b.copy_from_slice(&raw[k * 4..k * 4 + 4]);
        let v: u32 = u32::from_le_bytes(b);
        if v >= Q {
            return Err(Error::MalformedEncoding);
        }
        p[k] = v;
    }
    Ok(p)
}

/// Encode a `u32` scalar LE.
pub fn encode_u32(v: u32, out: &mut [u8]) {
    out[..4].copy_from_slice(&v.to_le_bytes());
}

/// Decode a `u32` scalar LE (any value accepted; range checks are the
/// verifier's job per-field).
///
/// # Errors
/// * [`Error::MalformedEncoding`] if `raw.len() != 4`.
pub fn decode_u32(raw: &[u8]) -> Result<u32> {
    if raw.len() != 4 {
        return Err(Error::MalformedEncoding);
    }
    let mut b: [u8; 4] = [0; 4];
    b.copy_from_slice(raw);
    Ok(u32::from_le_bytes(b))
}

/// Pack 10 response polys into [`Z_PACKED_BYTES`] bytes (v3, 15-bit).
///
/// Each coefficient must satisfy `|centered| ≤ RESP_BOUND`; values are
/// stored offset-binary (`centered + PACK_OFFSET`) at [`crate::params::PACK_BITS`] bits
/// LSB-first, coeff-major. Exactly `640 × 15 = 9600` bits — no padding bits,
/// so no reserved-bit ambiguity. Branchless over the coefficient values
/// (prover-side secrets); out-of-range inputs fail closed.
///
/// # Errors
/// * [`Error::InvalidParams`] if any coefficient is a field element outside
///   `±RESP_BOUND`, or `out.len() != Z_PACKED_BYTES`. (Non-field inputs
///   `≥ Q` are a caller bug: debug-asserted; release encodes them to words
///   the decoder range-checks, so verification still fails closed.)
pub fn encode_z_packed(z: &[Poly; M_COLS], out: &mut [u8]) -> Result<()> {
    use crate::params::{
        PACK_BITS, PACK_OFFSET, RESP_BOUND, Z_PACKED_BYTES, Z_PACK_MAX, Z_PACK_MIN,
    };
    pack_words(
        z,
        out,
        &PackSpec {
            expect_len: Z_PACKED_BYTES,
            offset: PACK_OFFSET,
            min: Z_PACK_MIN,
            max: Z_PACK_MAX,
            bits: PACK_BITS,
            resp: RESP_BOUND,
        },
    )
}

/// Packing parameters bundle (avoids argument-count creep across users).
pub(crate) struct PackSpec {
    /// Expected output length.
    pub expect_len: usize,
    /// Offset bias.
    pub offset: u32,
    /// Valid word minimum.
    pub min: u32,
    /// Valid word maximum.
    pub max: u32,
    /// Word bit-width.
    pub bits: u32,
    /// Centered validity range.
    pub resp: u32,
}

/// Shared offset-binary packing core (v3 + `R_mixed`).
///
/// `spec` carries offset/min/max/bits/resp (see [`PackSpec`]).
pub(crate) fn pack_words(z: &[Poly], out: &mut [u8], spec: &PackSpec) -> Result<()> {
    use crate::params::Q;
    // Offset base `Q - offset`: upper-range coefficients subtract it.
    // (Item first in the body: `items_after_statements` lint.)
    let neg_base: u32 = Q.wrapping_sub(spec.offset);
    let word_mask: u32 = (1 << spec.bits) - 1;
    if out.len() != spec.expect_len {
        return Err(Error::InvalidParams);
    }
    // `u64` accumulator: 27-bit words shifted by up to 7 would overflow
    // `u32` (`(2^27−1) << 7` needs 34 bits) — found by R_mixed failing
    // closed with garbage words. Same values for 15/17-bit users.
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    let mut pos: usize = 0;
    for poly in z {
        for c in poly {
            // Classify without branches: `small` iff `c ≤ resp`,
            // `big` iff `c ≥ Q − resp`; exactly one holds on valid
            // input (total function: wrapping arithmetic, then Err below).
            let small: u32 = (c.wrapping_sub(spec.resp + 1) >> 31) & 1;
            let t: u32 = (Q - 1).wrapping_sub(*c);
            let big: u32 = (t.wrapping_sub(spec.resp) >> 31) & 1;
            if small | big == 0 {
                return Err(Error::InvalidParams);
            }
            let e: u32 = small
                .wrapping_mul(c.wrapping_add(spec.offset))
                .wrapping_add(big.wrapping_mul(c.wrapping_sub(neg_base)));
            // `e` is exactly `bits` wide on valid input; mask defensively
            // so a caller bug cannot desynchronize the bit stream (decode
            // then rejects via the range check — fail closed, never desync).
            let word: u32 = e & word_mask;
            debug_assert!((spec.min..=spec.max).contains(&word));
            acc |= u64::from(word) << bits;
            bits += spec.bits;
            while bits >= 8 {
                out[pos] = acc as u8;
                acc >>= 8;
                bits -= 8;
                pos += 1;
            }
        }
    }
    debug_assert_eq!(pos, spec.expect_len);
    debug_assert_eq!(bits, 0);
    Ok(())
}

/// Unpack [`Z_PACKED_BYTES`] bytes into 10 response polys (v3).
///
/// Single range check per 15-bit word: reject outside
/// `[Z_PACK_MIN, Z_PACK_MAX]` (canonicality + response bound together).
/// Verifier-side input is public, so plain branches are fine.
///
/// # Errors
/// * [`Error::MalformedEncoding`] on length mismatch or any non-canonical
///   word.
pub fn decode_z_packed(raw: &[u8]) -> Result<[Poly; M_COLS]> {
    use crate::params::{PACK_BITS, PACK_OFFSET, Z_PACKED_BYTES, Z_PACK_MAX, Z_PACK_MIN};
    let mut out: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    unpack_words(
        raw,
        &mut out,
        Z_PACKED_BYTES,
        PACK_OFFSET,
        Z_PACK_MIN,
        Z_PACK_MAX,
        PACK_BITS,
    )?;
    Ok(out)
}

/// Shared offset-binary unpacking core (v3 + `R_mixed`).
///
/// Single range check per word: reject outside `[min, max]`
/// (canonicality + response bound together). Verifier-side input is
/// public, so plain branches are fine.
///
/// # Errors
/// * [`Error::MalformedEncoding`] on length mismatch or any non-canonical
///   word.
pub(crate) fn unpack_words(
    raw: &[u8],
    out: &mut [Poly],
    expect_len: usize,
    offset: u32,
    min: u32,
    max: u32,
    bits_w: u32,
) -> Result<()> {
    use crate::params::Q;
    if raw.len() != expect_len {
        return Err(Error::MalformedEncoding);
    }
    let word_mask: u32 = (1 << bits_w) - 1;
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    let mut pos: usize = 0;
    for poly in out.iter_mut() {
        for c in poly.iter_mut() {
            while bits < bits_w {
                acc |= u64::from(raw[pos]) << bits;
                bits += 8;
                pos += 1;
            }
            let word: u32 = (acc & u64::from(word_mask)) as u32;
            acc >>= bits_w;
            bits -= bits_w;
            if !(min..=max).contains(&word) {
                return Err(Error::MalformedEncoding);
            }
            // Offset-binary back to mod-`Q` representative (`as` casts exact
            // in the checked range; crate-level truncation allow applies).
            let centered: i64 = i64::from(word) - i64::from(offset);
            *c = if centered < 0 {
                Q - (-centered) as u32
            } else {
                centered as u32
            };
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::missing_panics_doc)]
mod tests {
    use super::{Proof, PROOF_BYTES, PROOF_VERSION};

    #[test]
    fn roundtrip_and_size() {
        assert!(PROOF_BYTES <= 10_240 && PROOF_BYTES >= 1024);
        let p: Proof = Proof {
            version: PROOF_VERSION,
            body: [7; PROOF_BYTES - 1],
        };
        let raw: [u8; PROOF_BYTES] = p.to_bytes();
        assert_eq!(Proof::from_bytes(&raw).expect("parse"), p);
    }

    #[test]
    fn bad_version_rejected() {
        let mut raw: [u8; PROOF_BYTES] = [0; PROOF_BYTES];
        raw[0] = PROOF_VERSION.wrapping_add(1);
        assert!(Proof::from_bytes(&raw).is_err());
    }

    #[test]
    fn v1_legacy_rejected_at_cutover() {
        // v1 (6497 B, unpacked) proofs stop verifying at the v2 cutover:
        // even the version byte alone no longer parses (1 != 2).
        let mut raw: [u8; PROOF_BYTES] = [0; PROOF_BYTES];
        raw[0] = 1;
        assert!(Proof::from_bytes(&raw).is_err());
    }

    #[test]
    fn z_pack_roundtrip_edges() {
        use super::{decode_z_packed, encode_z_packed};
        use crate::params::{M_COLS, Q, RESP_BOUND, Z_PACKED_BYTES};
        use crate::ring::NCOEFFS;
        // Edge centered values: ±bound, ±1, 0.
        for v in [
            -(i64::from(RESP_BOUND)),
            -(i64::from(RESP_BOUND)) + 1,
            -1,
            0,
            1,
            i64::from(RESP_BOUND) - 1,
            i64::from(RESP_BOUND),
        ] {
            let c: u32 = if v < 0 { Q - (-v) as u32 } else { v as u32 };
            let z: [[u32; NCOEFFS]; M_COLS] = [[c; NCOEFFS]; M_COLS];
            let mut out: [u8; Z_PACKED_BYTES] = [0; Z_PACKED_BYTES];
            encode_z_packed(&z, &mut out).expect("valid edge");
            assert_eq!(decode_z_packed(&out).expect("decode"), z);
        }
        // Out-of-range field values fail closed at encode time.
        for c in [RESP_BOUND + 1, Q - RESP_BOUND - 1, Q / 2] {
            let z: [[u32; NCOEFFS]; M_COLS] = [[c; NCOEFFS]; M_COLS];
            let mut out: [u8; Z_PACKED_BYTES] = [0; Z_PACKED_BYTES];
            assert!(encode_z_packed(&z, &mut out).is_err());
        }
    }

    /// Exhaustive canonicality: every 15-bit word decodes iff it lies in
    /// `[Z_PACK_MIN, Z_PACK_MAX]` (32768 cases, each pinned exactly).
    /// Under Miri the interior is sampled (every 256th word) while all six
    /// boundary words stay exhaustive — full sweep runs in normal CI.
    #[test]
    fn z_pack_exhaustive_words() {
        use super::{decode_z_packed, encode_z_packed};
        use crate::params::{M_COLS, Z_PACKED_BYTES, Z_PACK_MAX, Z_PACK_MIN};
        use crate::ring::NCOEFFS;
        // One full valid block to mutate word-by-word.
        let z0: [[u32; NCOEFFS]; M_COLS] = [[0; NCOEFFS]; M_COLS];
        let mut base: [u8; Z_PACKED_BYTES] = [0; Z_PACKED_BYTES];
        encode_z_packed(&z0, &mut base).expect("zero valid");
        let check = |w: u32| {
            // Splice word `w` into position 0 (bits 0..15: bytes 0,1 low 7
            // bits; bit 7 of byte 1 belongs to word 1).
            let mut raw: [u8; Z_PACKED_BYTES] = base;
            raw[0] = w as u8;
            raw[1] = (raw[1] & 0x80) | ((w >> 8) & 0x7F) as u8;
            let ok: bool = (Z_PACK_MIN..=Z_PACK_MAX).contains(&w);
            assert_eq!(decode_z_packed(&raw).is_ok(), ok, "word {w}");
        };
        // Boundaries always exhaustive (both valid edges and invalid neighbors).
        for w in [
            0,
            Z_PACK_MIN - 1,
            Z_PACK_MIN,
            Z_PACK_MIN + 1,
            Z_PACK_MAX - 1,
            Z_PACK_MAX,
            Z_PACK_MAX + 1,
            32_767,
        ] {
            check(w);
        }
        if cfg!(miri) {
            let mut w: u32 = 0;
            while w < 32_768 {
                check(w);
                w += 256;
            }
        } else {
            for w in 0..32_768u32 {
                check(w);
            }
        }
    }
}
