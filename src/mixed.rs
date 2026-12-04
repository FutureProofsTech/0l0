// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! `R_mixed`: multi-equation, multi-block relation for `0l0_chain` notes.
//!
//! Witness blocks (input note; output drops `sk`): `b` (1 poly, BINARY
//! amount bits, 20 used + 44 enforced-zero), `sk` (4 polys, ternary key),
//! `rv`/`rm` (10 polys each, TERNARY commitment randomness — the
//! load-bearing choice: hiding = ternary recovery, shifts stay `≤ 26`,
//! one mask scale `S_MIXED = 16384` for all blocks).
//!
//! Equations (input): `cv`, `cm` (9 polys), `pk`/`N` (3 polys).
//! Packing: one `u = Σ⟨r,r⟩` per round + the `R_bin` integer equation on
//! `b` (extraction-closed, like `R*` packing). Wire version 4, domains
//! `v0.4`. See `0l0_chain/rmixed.md` for the locked design.
//!
//! (`cv`/`cm`, `t1cv`/`t1cm` pairs are standard paired notation — renaming
//! would hurt auditability; see the crate-level notation allows.)
#![allow(clippy::similar_names)]

use crate::commit::{Commitment, MatrixA};
use crate::error::{Error, Result};
use crate::hash::{hash, xof_into};
use crate::params::{BETA, B_NORM, CHAL_WEIGHT, M_COLS, Q, TAU};
use crate::proof::{pack_words, unpack_words, PackSpec};
use crate::ring::{poly_add, poly_mul_naive, poly_mul_nwc_pre, twist_ntt, Poly, NCOEFFS};
use crate::transcript::{Transcript, TAG_PROJ};

// ---------------------------------------------------------------------------
// Locked v1 constants (estimator search — uniform S_m = 16384).

/// Wire version for mixed proofs (cutover signal; v3 paths untouched).
///
/// v5: output-note challenge additionally binds the recipient (`yrc`) —
/// recipient swaps then break challenge derivation, not just the link
/// equation (belt and suspenders, mirroring input-side `ypk`).
pub const MIXED_VERSION: u8 = 7;
/// Mask half-width for every block.
pub const M_MASK_BOUND: u32 = 16_384;
/// Response acceptance bound for every block.
pub const M_RESP_BOUND: u32 = 16_356;
/// Packing: 15-bit offset-binary, offset 16384 (same as v3).
pub const M_PACK_OFFSET: u32 = 16_384;
/// Valid packed words `[OFFSET − RESP, OFFSET + RESP]`.
pub const M_PACK_MIN: u32 = M_PACK_OFFSET - M_RESP_BOUND;
/// See [`M_PACK_MIN`].
pub const M_PACK_MAX: u32 = M_PACK_OFFSET + M_RESP_BOUND;
/// Packing bit-width (`2·16356+1 = 32713 < 2^15`).
pub const M_PACK_BITS: u32 = 15;
/// Amount-mask half-width (separate scale: amount shifts reach `2^20`).
pub const M_MASK_A: u32 = 1 << 26;
/// Amount-response bound (`M_MASK_A − 2^20`; slack covers `‖c⋆A‖∞`).
pub const M_RESP_A: u32 = (1 << 26) - (1 << 20);
/// Amount packing: 27-bit offset-binary (`2·RESP_A+1 < 2^27`).
pub const M_PACK_BITS_A: u32 = 27;
/// Amount packing offset (`2^26`).
pub const M_PACK_OFFSET_A: u32 = 1 << 26;
/// Valid amount-packed words.
pub const M_PACK_MIN_A: u32 = M_PACK_OFFSET_A - M_RESP_A;
/// See [`M_PACK_MIN_A`].
pub const M_PACK_MAX_A: u32 = M_PACK_OFFSET_A + M_RESP_A;
/// Amount bits used per note (rest of the ring poly enforced zero).
pub const M_AMOUNT_BITS: usize = 20;
/// Rejection-sampling retries per mixed round.
///
/// 16, not 8 — honest per-attempt rates, measured against the frozen
/// bounds: small blocks accept at ≈ 0.068/0.040 per attempt (output/input
/// widths) but the 64-coefficient amount block accepts only ≈ 0.37
/// (width `2·M_RESP_A+1` over `2·M_MASK_A+1`), so combined per-attempt is
/// ≈ 0.025 (output) / ≈ 0.015 (input) and 16 attempts prove w.p. ≈ 0.33 /
/// ≈ 0.21 per round. At `TAU = 1` one salt IS one round, so the chain
/// prover's 64-salt outer search (`sq-chain/src/real.rs`) misses w.p.
/// ≈ 1e-11 (output) / ≈ 2e-7 (input). Retries are prover-local search
/// and affect neither soundness nor the wire.
pub const M_SAMPLING_RETRIES: u8 = 16;
/// Squared-norm cap (ternary blocks ≤ 1600 plus amount constant² < 2^40;
/// implied by the per-block checks — defense in depth).
pub const M_NORM_SQ: u64 = (1 << 40) + 1600;

/// Input-note witness blocks.
///
/// `Debug` is implemented by hand and redacts (secret material must never
/// reach logs, while `#![deny(missing_debug_implementations)]` requires
/// an impl; `Clone` stays for test-side mutation). See WS3.6 triage.
#[derive(Clone)]
pub struct MixedWitnessIn {
    /// Amount bits (1 poly; coeffs 20..64 must be zero).
    pub b: Poly,
    /// Amount element (1 poly; constant `< 2^20`, rest zero — linked to
    /// `b` by the consistency equation, NOT by scalar riding).
    pub a: Poly,
    /// Spending key (4 ternary polys).
    pub sk: [Poly; 4],
    /// Value randomness (10 ternary polys).
    pub rv: [Poly; M_COLS],
    /// Note randomness (10 ternary polys).
    pub rm: [Poly; M_COLS],
}

impl core::fmt::Debug for MixedWitnessIn {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MixedWitnessIn(<redacted>)")
    }
}

/// Output-note witness blocks (no key).
///
/// Hand-redacted `Debug` like [`MixedWitnessIn`].
#[derive(Clone)]
pub struct MixedWitnessOut {
    /// Amount bits (1 poly).
    pub b: Poly,
    /// Amount element (1 poly).
    pub a: Poly,
    /// Value randomness (10 ternary polys).
    pub rv: [Poly; M_COLS],
    /// Note randomness (10 ternary polys).
    pub rm: [Poly; M_COLS],
}

impl core::fmt::Debug for MixedWitnessOut {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MixedWitnessOut(<redacted>)")
    }
}

/// 3×4 chain matrix (addresses, serials).
pub type ChainMat34 = [[Poly; 4]; 3];
/// 3-poly chain commitment (address, serial).
pub type ChainCom3 = [Poly; 3];

/// Equation matrices for input-note proofs (NUMS-derived by the caller —
/// `sq-chain` owns the seeds; the engine stays relation-agnostic).
#[derive(Debug, Clone, Copy)]
pub struct MixedMatsIn {
    /// Value-commitment matrix (9×10).
    pub a_v: MatrixA,
    /// Note-commitment matrix (9×10).
    pub a_m: MatrixA,
    /// Address-link matrix (9×10; recipient zero-padded to 10).
    pub a_pk: MatrixA,
    /// Address matrix (3×4).
    pub a_p: ChainMat34,
    /// Serial matrix (3×4).
    pub a_n: ChainMat34,
}

/// Equation matrices for output-note proofs.
#[derive(Debug, Clone, Copy)]
pub struct MixedMatsOut {
    /// Value-commitment matrix (9×10).
    pub a_v: MatrixA,
    /// Note-commitment matrix (9×10).
    pub a_m: MatrixA,
    /// Address-link matrix (9×10).
    pub a_pk: MatrixA,
}

/// Input-note public statement.
#[derive(Debug, Clone)]
pub struct MixedStmtIn {
    /// Value commitment (9 polys).
    pub cv: Commitment,
    /// Note commitment (9 polys).
    pub cm: Commitment,
    /// Claimed address (3 polys; linked inside the proof).
    pub pk: ChainCom3,
    /// Nullifier (3 polys).
    pub n: ChainCom3,
}

/// Output-note public statement.
#[derive(Debug, Clone)]
pub struct MixedStmtOut {
    /// Value commitment (9 polys).
    pub cv: Commitment,
    /// Note commitment (9 polys).
    pub cm: Commitment,
    /// Recipient address (3 polys, public offset).
    pub recipient: ChainCom3,
}

// ---------------------------------------------------------------------------
// Wire layout (input proof 9401 B, output proof 7385 B).

/// Input round block: digests (4×32) + z (3000+216) (v7: `t1` sections
/// replaced by `H(t1)` digests — verifier recomputes; see
/// `0l0_chain/v7-digests.md`).
pub const M_ROUND_IN: usize = 128 + 3216;
/// Output round block: digests (2×32) + z (2520+216).
pub const M_ROUND_OUT: usize = 64 + 2736;
/// Packing block: exactly the `2·TAU` packing scalars, no reserved tail
/// (TAU=1 cutover removed 272 B of zeros — same rationale as R*
/// `QUAD_OPEN_BYTES`: unenforced zeros malleate, enforced zeros bloat).
pub const M_QUAD_BYTES: usize = 2 * TAU * 4;
/// Challenge block: master salt only (32 B reserved tail removed, same
/// cutover).
pub const M_CHAL_BYTES: usize = 32;
/// Input pack-block offset.
pub const M_PACK_IN: usize = TAU * M_ROUND_IN;
/// Input challenge-block offset.
pub const M_CHAL_IN: usize = TAU * M_ROUND_IN + M_QUAD_BYTES;
/// Output pack-block offset.
pub const M_PACK_OUT: usize = TAU * M_ROUND_OUT;
/// Output challenge-block offset.
pub const M_CHAL_OUT: usize = TAU * M_ROUND_OUT + M_QUAD_BYTES;
/// Total input wire bytes.
pub const M_IN_BYTES: usize = 1 + TAU * M_ROUND_IN + M_QUAD_BYTES + M_CHAL_BYTES;
/// Total output wire bytes.
pub const M_OUT_BYTES: usize = 1 + TAU * M_ROUND_OUT + M_QUAD_BYTES + M_CHAL_BYTES;

const _: () = assert!(M_IN_BYTES == 3385, "v7 input wire size");
const _: () = assert!(M_OUT_BYTES == 2841, "v7 output wire size");
const _: () = assert!(
    M_IN_BYTES <= 81920 && M_OUT_BYTES <= 81920,
    "80 KB chain envelope"
);
const _: () = assert!(
    M_MASK_BOUND - M_RESP_BOUND >= CHAL_WEIGHT as u32,
    "mixed slack covers shift"
);
const _: () = assert!(
    1600 * (M_PACK_BITS as usize) + 64 * (M_PACK_BITS_A as usize) == 3216 * 8
        && 1344 * (M_PACK_BITS as usize) + 64 * (M_PACK_BITS_A as usize) == 2736 * 8,
    "exact packing, no pad bits"
);
const _: () = assert!(
    M_PACK_MAX - M_PACK_MIN == 2 * M_RESP_BOUND,
    "pack range matches response bound"
);

/// Versioned input-proof container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MixedProofIn {
    /// Format version (must equal [`MIXED_VERSION`]).
    pub version: u8,
    /// Opaque body.
    pub body: [u8; M_IN_BYTES - 1],
}

/// Versioned output-proof container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MixedProofOut {
    /// Format version (must equal [`MIXED_VERSION`]).
    pub version: u8,
    /// Opaque body.
    pub body: [u8; M_OUT_BYTES - 1],
}

impl MixedProofIn {
    /// Serialize canonically (`version || body`).
    #[must_use]
    #[allow(clippy::large_stack_arrays)]
    pub fn to_bytes(&self) -> [u8; M_IN_BYTES] {
        let mut out: [u8; M_IN_BYTES] = [0; M_IN_BYTES];
        out[0] = self.version;
        out[1..].copy_from_slice(&self.body);
        out
    }

    /// Parse with version check (structural only; semantics are the
    /// verifier's job).
    ///
    /// # Errors
    /// * [`Error::MalformedEncoding`] on version mismatch.
    #[allow(clippy::large_stack_arrays)]
    pub fn from_bytes(b: &[u8; M_IN_BYTES]) -> Result<Self> {
        if b[0] != MIXED_VERSION {
            return Err(Error::MalformedEncoding);
        }
        let mut body: [u8; M_IN_BYTES - 1] = [0; M_IN_BYTES - 1];
        body.copy_from_slice(&b[1..]);
        Ok(Self {
            version: b[0],
            body,
        })
    }

    /// Parse from a variable-length slice (transport framing entry point).
    ///
    /// # Errors
    /// * [`Error::MalformedEncoding`] if `raw.len() != M_IN_BYTES` or the
    ///   version byte mismatches.
    #[allow(clippy::large_stack_arrays)]
    pub fn from_slice(raw: &[u8]) -> Result<Self> {
        if raw.len() != M_IN_BYTES {
            return Err(Error::MalformedEncoding);
        }
        let mut fixed: [u8; M_IN_BYTES] = [0; M_IN_BYTES];
        fixed.copy_from_slice(raw);
        Self::from_bytes(&fixed)
    }
}

impl MixedProofOut {
    /// Serialize canonically (`version || body`).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; M_OUT_BYTES] {
        let mut out: [u8; M_OUT_BYTES] = [0; M_OUT_BYTES];
        out[0] = self.version;
        out[1..].copy_from_slice(&self.body);
        out
    }

    /// Parse with version check (structural only; semantics are the
    /// verifier's job).
    ///
    /// # Errors
    /// * [`Error::MalformedEncoding`] on version mismatch.
    pub fn from_bytes(b: &[u8; M_OUT_BYTES]) -> Result<Self> {
        if b[0] != MIXED_VERSION {
            return Err(Error::MalformedEncoding);
        }
        let mut body: [u8; M_OUT_BYTES - 1] = [0; M_OUT_BYTES - 1];
        body.copy_from_slice(&b[1..]);
        Ok(Self {
            version: b[0],
            body,
        })
    }

    /// Parse from a variable-length slice (transport framing entry point).
    ///
    /// # Errors
    /// * [`Error::MalformedEncoding`] if `raw.len() != M_OUT_BYTES` or the
    ///   version byte mismatches.
    pub fn from_slice(raw: &[u8]) -> Result<Self> {
        if raw.len() != M_OUT_BYTES {
            return Err(Error::MalformedEncoding);
        }
        let mut fixed: [u8; M_OUT_BYTES] = [0; M_OUT_BYTES];
        fixed.copy_from_slice(raw);
        Self::from_bytes(&fixed)
    }
}

// ---------------------------------------------------------------------------
// Small helpers (chain-domain linear algebra on public/secret material).

/// 3×4 matrix–vector product (schoolbook; tiny operands).
#[must_use]
pub fn matvec_small(a: &ChainMat34, x: &[Poly; 4]) -> ChainCom3 {
    let mut out: ChainCom3 = [[0; NCOEFFS]; 3];
    for (r, row) in a.iter().enumerate() {
        let mut acc: Poly = [0; NCOEFFS];
        for (p, q) in row.iter().zip(x.iter()) {
            acc = poly_add(&acc, &poly_mul_naive(p, q));
        }
        out[r] = acc;
    }
    out
}

/// Twisted-NTT form of a 3×4 chain matrix (public data; prepared
/// contexts cache it).
pub(crate) type ChainMat34Ntt = [[[u32; NCOEFFS]; 4]; 3];

/// Precompute the twisted-NTT image of a 3×4 matrix (12 transforms).
#[must_use]
pub(crate) fn twist34(a: &ChainMat34) -> ChainMat34Ntt {
    let mut out: ChainMat34Ntt = [[[0; NCOEFFS]; 4]; 3];
    for (r, row) in a.iter().enumerate() {
        for (c, poly) in row.iter().enumerate() {
            out[r][c] = twist_ntt(poly);
        }
    }
    out
}

/// `A·x`: precomputed transform when available, schoolbook otherwise.
#[must_use]
pub(crate) fn matvec_any(antt: Option<&ChainMat34Ntt>, a: &ChainMat34, x: &[Poly; 4]) -> ChainCom3 {
    antt.map_or_else(|| matvec_small(a, x), |t| matvec_pre(t, x))
}

/// `A·x` with the matrix's transform precomputed (7 NTTs per call vs
/// 12 schoolbook `O(D²)` products — measured ~6× faster).
#[must_use]
#[allow(clippy::large_stack_arrays)]
pub(crate) fn matvec_pre(antt: &ChainMat34Ntt, x: &[Poly; 4]) -> ChainCom3 {
    use crate::ring::{mul_mod_u32, ntt_inverse, PSI_INV_POW};
    let mut xt: [Poly; 4] = [[0; NCOEFFS]; 4];
    for (dst, poly) in xt.iter_mut().zip(x.iter()) {
        *dst = twist_ntt(poly);
    }
    let mut out: ChainCom3 = [[0; NCOEFFS]; 3];
    for r in 0..3 {
        let mut acc: [u64; NCOEFFS] = [0; NCOEFFS];
        for c in 0..4 {
            for j in 0..NCOEFFS {
                acc[j] += u64::from(antt[r][c][j]) * u64::from(xt[c][j]);
            }
        }
        let mut cw: Poly = [0; NCOEFFS];
        for (j, v) in acc.iter().enumerate() {
            cw[j] = (*v % u64::from(Q)) as u32;
        }
        let mut row: Poly = ntt_inverse(&cw);
        for (j, v) in row.iter_mut().enumerate() {
            *v = mul_mod_u32(*v, PSI_INV_POW[j]);
        }
        out[r] = row;
    }
    out
}

/// Add scalar `a` to every constant term (`a·1`).
#[must_use]
pub fn add_scalar(c: &Commitment, a: u32) -> Commitment {
    let mut out: Commitment = *c;
    for poly in &mut out {
        poly[0] = crate::ring::add_mod(poly[0], a);
    }
    out
}

/// Amount scalar from bit-block coeffs: `Σ_{k<20} 2^k·centered(c_k) mod Q`.
///
/// For validated witness bits this is the true amount (samplers, relation
/// checks). The amount ELEMENT itself travels only through the `z_a`
/// response block — never as a bare scalar on either side.
#[must_use]
pub fn amount_scalar(b: &Poly) -> u32 {
    use crate::prover::centered;
    let mut acc: i128 = 0;
    for k in 0..M_AMOUNT_BITS {
        acc += i128::from(1 << k) * i128::from(centered(b[k]));
    }
    let q: i128 = i128::from(Q);
    let mut r: i128 = acc % q;
    if r < 0 {
        r += q;
    }
    r as u32
}

/// Check the amount-bit block: ternary, binary equation, high bits zero.
#[must_use]
pub fn check_bits(b: &Poly) -> bool {
    use crate::prover::centered;
    for c in b {
        let v: i64 = centered(*c);
        if !(-1..=1).contains(&v) {
            return false;
        }
    }
    let mut neg2: u64 = 0;
    for c in b {
        let v: i64 = centered(*c);
        neg2 += (v * (v - 1)) as u64;
    }
    if neg2 != 0 {
        return false;
    }
    b[M_AMOUNT_BITS..].iter().all(|c| *c == 0)
}

/// Check the amount block: constant `< 2^20`, rest exactly zero.
///
/// The consistency equation (checked separately) then forces
/// `a[0] = Σ2^k·b_k`: together they pin the amount element.
#[must_use]
pub fn check_amount_block(a: &Poly) -> bool {
    if a[0] >= (1 << 20) {
        return false;
    }
    a[1..].iter().all(|c| *c == 0)
}

/// Ternary check over a slice of polys.
#[must_use]
pub fn check_ternary(ps: &[Poly]) -> bool {
    use crate::prover::centered;
    for poly in ps {
        for c in poly {
            let v: i64 = centered(*c);
            if !(-i64::from(BETA)..=i64::from(BETA)).contains(&v) {
                return false;
            }
        }
    }
    true
}

/// Centered inner product over a slice of polys (mod `Q`).
#[must_use]
pub fn inner_block(a: &[Poly], b: &[Poly]) -> u32 {
    use crate::prover::centered;
    let mut acc: i128 = 0;
    for (pa, pb) in a.iter().zip(b.iter()) {
        for (x, y) in pa.iter().zip(pb.iter()) {
            acc += i128::from(centered(*x)) * i128::from(centered(*y));
        }
    }
    let q: i128 = i128::from(Q);
    let mut r: i128 = acc % q;
    if r < 0 {
        r += q;
    }
    r as u32
}

/// [`check_relation_mixed_in`] against prepared matrices (same claim).
#[must_use]
pub fn check_relation_mixed_in_prepared(
    prep: &PreparedMixedIn,
    w: &MixedWitnessIn,
    stmt: &MixedStmtIn,
) -> bool {
    if !check_bits(&w.b)
        || !check_amount_block(&w.a)
        || !check_ternary(&w.sk)
        || !check_ternary(&w.rv)
        || !check_ternary(&w.rm)
    {
        return false;
    }
    if amount_scalar(&w.b) != w.a[0] {
        return false;
    }
    let mut cv_got: Commitment = crate::commit::commit_precomputed(&prep.antt_v, &w.rv);
    for poly in &mut cv_got {
        *poly = poly_add(poly, &w.a);
    }
    if cv_got != stmt.cv {
        return false;
    }
    let mut pkpad: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    for (dst, src) in pkpad.iter_mut().zip(stmt.pk.iter()) {
        *dst = *src;
    }
    let mut cm_got: Commitment = crate::commit::commit_precomputed(&prep.antt_m, &w.rm);
    for poly in &mut cm_got {
        *poly = poly_add(poly, &w.a);
    }
    let link: Commitment = crate::commit::commit_precomputed(&prep.antt_pk, &pkpad);
    for r in 0..crate::params::N_ROWS {
        if poly_add(&cm_got[r], &link[r]) != stmt.cm[r] {
            return false;
        }
    }
    if matvec_pre(&prep.antt_p, &w.sk) != stmt.pk {
        return false;
    }
    if matvec_pre(&prep.antt_n, &w.sk) != stmt.n {
        return false;
    }
    let mut sum_sq: u64 = 0;
    for blk in [&[w.b][..], &[w.a][..], &w.sk[..], &w.rv[..], &w.rm[..]] {
        for poly in blk {
            for c in *poly {
                let v: i64 = crate::prover::centered(c);
                sum_sq += (v * v) as u64;
            }
        }
    }
    sum_sq <= M_NORM_SQ
}

/// [`check_relation_mixed_out`] against prepared matrices.
#[must_use]
pub fn check_relation_mixed_out_prepared(
    prep: &PreparedMixedOut,
    w: &MixedWitnessOut,
    stmt: &MixedStmtOut,
) -> bool {
    if !check_bits(&w.b)
        || !check_amount_block(&w.a)
        || !check_ternary(&w.rv)
        || !check_ternary(&w.rm)
    {
        return false;
    }
    if amount_scalar(&w.b) != w.a[0] {
        return false;
    }
    let mut cv_got: Commitment = crate::commit::commit_precomputed(&prep.antt_v, &w.rv);
    for poly in &mut cv_got {
        *poly = poly_add(poly, &w.a);
    }
    if cv_got != stmt.cv {
        return false;
    }
    let mut pkpad: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    for (dst, src) in pkpad.iter_mut().zip(stmt.recipient.iter()) {
        *dst = *src;
    }
    let mut cm_got: Commitment = crate::commit::commit_precomputed(&prep.antt_m, &w.rm);
    for poly in &mut cm_got {
        *poly = poly_add(poly, &w.a);
    }
    let link: Commitment = crate::commit::commit_precomputed(&prep.antt_pk, &pkpad);
    for r in 0..crate::params::N_ROWS {
        if poly_add(&cm_got[r], &link[r]) != stmt.cm[r] {
            return false;
        }
    }
    let mut sum_sq: u64 = 0;
    for blk in [&[w.b][..], &[w.a][..], &w.rv[..], &w.rm[..]] {
        for poly in blk {
            for c in *poly {
                let v: i64 = crate::prover::centered(c);
                sum_sq += (v * v) as u64;
            }
        }
    }
    sum_sq <= M_NORM_SQ
}

// ---------------------------------------------------------------------------
// Relation checks (ground truth for provers, verifiers, extractors).

/// Check the input-note relation over `(b, sk, rv, rm)` for
/// `(cv, cm, pk, n)`: four linear equations + ternary bounds + binary
/// amount bits + norm cap.
///
/// `pk` (claimed address, in `stmt`) is public and shared by the `cm`/`pk`
/// equations — the linkage. Amount comes from `b` (validated inside).
#[must_use]
pub fn check_relation_mixed_in(a: &MixedMatsIn, w: &MixedWitnessIn, stmt: &MixedStmtIn) -> bool {
    if !check_bits(&w.b)
        || !check_amount_block(&w.a)
        || !check_ternary(&w.sk)
        || !check_ternary(&w.rv)
        || !check_ternary(&w.rm)
    {
        return false;
    }
    // Consistency: amount element equals the bit recomposition (exact —
    // both sides `< 2^20`, no modular edge).
    if amount_scalar(&w.b) != w.a[0] {
        return false;
    }
    let mut cv_got: Commitment = crate::commit::commit(&a.a_v, &w.rv);
    for poly in &mut cv_got {
        *poly = poly_add(poly, &w.a);
    }
    if cv_got != stmt.cv {
        return false;
    }
    let mut pkpad: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    for (dst, src) in pkpad.iter_mut().zip(stmt.pk.iter()) {
        *dst = *src;
    }
    let mut cm_got: Commitment = crate::commit::commit(&a.a_m, &w.rm);
    for poly in &mut cm_got {
        *poly = poly_add(poly, &w.a);
    }
    let link: Commitment = crate::commit::commit(&a.a_pk, &pkpad);
    for r in 0..crate::params::N_ROWS {
        if poly_add(&cm_got[r], &link[r]) != stmt.cm[r] {
            return false;
        }
    }
    if matvec_small(&a.a_p, &w.sk) != stmt.pk {
        return false;
    }
    if matvec_small(&a.a_n, &w.sk) != stmt.n {
        return false;
    }
    // Norm cap (ternary blocks + amount constant²; defense in depth).
    let mut sum_sq: u64 = 0;
    for blk in [&[w.b][..], &[w.a][..], &w.sk[..], &w.rv[..], &w.rm[..]] {
        for poly in blk {
            for c in *poly {
                let v: i64 = crate::prover::centered(c);
                sum_sq += (v * v) as u64;
            }
        }
    }
    sum_sq <= M_NORM_SQ
}

/// Check the output-note relation: `cv`/`cm` equations + ternary + binary
/// amount bits over `(b, rv, rm)` for `(cv, cm, recipient)`.
///
/// `recipient` is public (the address being paid).
#[must_use]
pub fn check_relation_mixed_out(
    a: &MixedMatsOut,
    w: &MixedWitnessOut,
    stmt: &MixedStmtOut,
) -> bool {
    if !check_bits(&w.b)
        || !check_amount_block(&w.a)
        || !check_ternary(&w.rv)
        || !check_ternary(&w.rm)
    {
        return false;
    }
    // Consistency: amount element equals the bit recomposition.
    if amount_scalar(&w.b) != w.a[0] {
        return false;
    }
    let mut cv_got: Commitment = crate::commit::commit(&a.a_v, &w.rv);
    for poly in &mut cv_got {
        *poly = poly_add(poly, &w.a);
    }
    if cv_got != stmt.cv {
        return false;
    }
    let mut pkpad: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    for (dst, src) in pkpad.iter_mut().zip(stmt.recipient.iter()) {
        *dst = *src;
    }
    let mut cm_got: Commitment = crate::commit::commit(&a.a_m, &w.rm);
    for poly in &mut cm_got {
        *poly = poly_add(poly, &w.a);
    }
    let link: Commitment = crate::commit::commit(&a.a_pk, &pkpad);
    for r in 0..crate::params::N_ROWS {
        if poly_add(&cm_got[r], &link[r]) != stmt.cm[r] {
            return false;
        }
    }
    let mut sum_sq: u64 = 0;
    for blk in [&[w.b][..], &[w.a][..], &w.rv[..], &w.rm[..]] {
        for poly in blk {
            for c in *poly {
                let v: i64 = crate::prover::centered(c);
                sum_sq += (v * v) as u64;
            }
        }
    }
    sum_sq <= M_NORM_SQ
}

// ---------------------------------------------------------------------------
// Transcript material (per-equation digests + statement bytes).

/// Flatten a 9-poly commitment to bytes.
fn flat9(c: &Commitment) -> [u8; 2304] {
    let mut out: [u8; 2304] = [0; 2304];
    for (r, poly) in c.iter().enumerate() {
        for (k, coeff) in poly.iter().enumerate() {
            out[r * 256 + k * 4..r * 256 + k * 4 + 4].copy_from_slice(&coeff.to_le_bytes());
        }
    }
    out
}

/// Flatten a 3-poly chain commitment to bytes.
fn flat3(c: &ChainCom3) -> [u8; 768] {
    let mut out: [u8; 768] = [0; 768];
    for (r, poly) in c.iter().enumerate() {
        for (k, coeff) in poly.iter().enumerate() {
            out[r * 256 + k * 4..r * 256 + k * 4 + 4].copy_from_slice(&coeff.to_le_bytes());
        }
    }
    out
}

/// Flatten a 9×10 matrix digest input.
// 23 KB transient (freed on return; same `no_std` rationale).
#[allow(clippy::large_stack_arrays)]
fn flat_mat9(a: &MatrixA) -> [u8; 23040] {
    let mut out: [u8; 23040] = [0; 23040];
    for (r, row) in a.iter().enumerate() {
        for (c, poly) in row.iter().enumerate() {
            for (k, coeff) in poly.iter().enumerate() {
                let o: usize = (r * M_COLS + c) * NCOEFFS * 4 + k * 4;
                out[o..o + 4].copy_from_slice(&coeff.to_le_bytes());
            }
        }
    }
    out
}

/// Flatten a 3×4 matrix digest input.
fn flat_mat34(a: &ChainMat34) -> [u8; 3072] {
    let mut out: [u8; 3072] = [0; 3072];
    for (r, row) in a.iter().enumerate() {
        for (c, poly) in row.iter().enumerate() {
            for (k, coeff) in poly.iter().enumerate() {
                let o: usize = (r * 4 + c) * NCOEFFS * 4 + k * 4;
                out[o..o + 4].copy_from_slice(&coeff.to_le_bytes());
            }
        }
    }
    out
}

/// Hoisted input-note transcript material (hashed/transformed once per
/// prove/verify call, not per round — same S1 rationale as R*).
pub(crate) struct MixedPubsIn {
    dv: [u8; 32],
    dm: [u8; 32],
    dpk: [u8; 32],
    dp: [u8; 32],
    dn: [u8; 32],
    ycv: [u8; 2304],
    ycm: [u8; 2304],
    ypk: [u8; 768],
    yn: [u8; 768],
    antt_v: [[[u32; NCOEFFS]; M_COLS]; crate::params::N_ROWS],
    antt_m: [[[u32; NCOEFFS]; M_COLS]; crate::params::N_ROWS],
}

/// Hoisted output-note transcript material.
pub(crate) struct MixedPubsOut {
    dv: [u8; 32],
    dm: [u8; 32],
    dpk: [u8; 32],
    ycv: [u8; 2304],
    ycm: [u8; 2304],
    yrc: [u8; 768],
    antt_v: [[[u32; NCOEFFS]; M_COLS]; crate::params::N_ROWS],
    antt_m: [[[u32; NCOEFFS]; M_COLS]; crate::params::N_ROWS],
}

/// Per-round input-note commitments for challenge derivation.
/// Per-round input-note `t1` digests for challenge derivation (v7: the
/// wire carries digests, not sections; the verifier recomputes each).
pub(crate) struct T1DigestsIn {
    cv: [u8; 32],
    cm: [u8; 32],
    pk: [u8; 32],
    n: [u8; 32],
}

/// Per-round output-note digests for challenge derivation.
pub(crate) struct T1DigestsOut {
    cv: [u8; 32],
    cm: [u8; 32],
}

/// Digest of a 9-poly `t1` section (v7 binding commitment).
#[must_use]
pub(crate) fn digest9(c: &Commitment) -> [u8; 32] {
    hash(&flat9(c))
}

/// Digest of a 3-poly `t1` section.
#[must_use]
pub(crate) fn digest3(c: &ChainCom3) -> [u8; 32] {
    hash(&flat3(c))
}

/// Precompute input-note transcript material.
#[must_use]
pub(crate) fn digest_mixed_in(a: &MixedMatsIn, stmt: &MixedStmtIn) -> MixedPubsIn {
    MixedPubsIn {
        dv: hash(&flat_mat9(&a.a_v)),
        dm: hash(&flat_mat9(&a.a_m)),
        dpk: hash(&flat_mat9(&a.a_pk)),
        dp: hash(&flat_mat34(&a.a_p)),
        dn: hash(&flat_mat34(&a.a_n)),
        ycv: flat9(&stmt.cv),
        ycm: flat9(&stmt.cm),
        ypk: flat3(&stmt.pk),
        yn: flat3(&stmt.n),
        antt_v: crate::commit::twisted_ntt_matrix(&a.a_v),
        antt_m: crate::commit::twisted_ntt_matrix(&a.a_m),
    }
}

/// Precompute output-note transcript material.
#[must_use]
pub(crate) fn digest_mixed_out(a: &MixedMatsOut, stmt: &MixedStmtOut) -> MixedPubsOut {
    MixedPubsOut {
        dv: hash(&flat_mat9(&a.a_v)),
        dm: hash(&flat_mat9(&a.a_m)),
        dpk: hash(&flat_mat9(&a.a_pk)),
        ycv: flat9(&stmt.cv),
        ycm: flat9(&stmt.cm),
        yrc: flat3(&stmt.recipient),
        antt_v: crate::commit::twisted_ntt_matrix(&a.a_v),
        antt_m: crate::commit::twisted_ntt_matrix(&a.a_m),
    }
}

/// Round challenge for input notes: transcript over params + rel label +
/// per-equation digests + statement + optional ctx + salt + round +
/// per-equation commitments + packing scalar.
///
/// # Errors
/// * [`Error::TranscriptError`] (unreachable: fixed sizes; `ctx ≤ 2048`
///   enforced by callers).
pub(crate) fn round_challenge_mixed_in(
    pubs: &MixedPubsIn,
    salt: &[u8; 32],
    round: usize,
    t1d: &T1DigestsIn,
    u: u32,
    ctx: Option<&[u8]>,
) -> Result<[u8; 32]> {
    let mut tr: Transcript = Transcript::new(match ctx {
        Some(_) => b"sq-pq/v0.4/R*-mixed-ctx",
        None => b"sq-pq/v0.4/R*-mixed",
    });
    tr.absorb(b"params", &mixed_params_block())?;
    tr.absorb(b"rel", b"R-mixed-in")?;
    tr.absorb(b"Adv", &pubs.dv)?;
    tr.absorb(b"Adm", &pubs.dm)?;
    tr.absorb(b"Apk", &pubs.dpk)?;
    tr.absorb(b"Ap", &pubs.dp)?;
    tr.absorb(b"An", &pubs.dn)?;
    tr.absorb(b"ycv", &pubs.ycv)?;
    tr.absorb(b"ycm", &pubs.ycm)?;
    tr.absorb(b"ypk", &pubs.ypk)?;
    tr.absorb(b"yn", &pubs.yn)?;
    if let Some(c) = ctx {
        tr.absorb(b"ctx", c)?;
    }
    tr.absorb(b"salt", salt)?;
    tr.absorb(b"round", &[round as u8])?;
    tr.absorb(b"t1cv", &t1d.cv)?;
    tr.absorb(b"t1cm", &t1d.cm)?;
    tr.absorb(b"t1pk", &t1d.pk)?;
    tr.absorb(b"t1n", &t1d.n)?;
    tr.absorb(b"u", &u.to_le_bytes())?;
    tr.challenge32(TAG_PROJ)
}

/// Round challenge for output notes (fewer equations).
///
/// # Errors
/// * [`Error::TranscriptError`] (unreachable: fixed sizes).
pub(crate) fn round_challenge_mixed_out(
    pubs: &MixedPubsOut,
    salt: &[u8; 32],
    round: usize,
    t1d: &T1DigestsOut,
    u: u32,
    ctx: Option<&[u8]>,
) -> Result<[u8; 32]> {
    let mut tr: Transcript = Transcript::new(match ctx {
        Some(_) => b"sq-pq/v0.4/R*-mixed-ctx",
        None => b"sq-pq/v0.4/R*-mixed",
    });
    tr.absorb(b"params", &mixed_params_block())?;
    tr.absorb(b"rel", b"R-mixed-out")?;
    tr.absorb(b"Adv", &pubs.dv)?;
    tr.absorb(b"Adm", &pubs.dm)?;
    tr.absorb(b"Apk", &pubs.dpk)?;
    tr.absorb(b"ycv", &pubs.ycv)?;
    tr.absorb(b"ycm", &pubs.ycm)?;
    tr.absorb(b"yrc", &pubs.yrc)?;
    if let Some(c) = ctx {
        tr.absorb(b"ctx", c)?;
    }
    tr.absorb(b"salt", salt)?;
    tr.absorb(b"round", &[round as u8])?;
    tr.absorb(b"t1cv", &t1d.cv)?;
    tr.absorb(b"t1cm", &t1d.cm)?;
    tr.absorb(b"u", &u.to_le_bytes())?;
    tr.challenge32(TAG_PROJ)
}

/// Frozen mixed params block (binds generation + version like R*).
fn mixed_params_block() -> [u8; 32] {
    let mut pbytes: [u8; 32] = [0; 32];
    pbytes[0..8].copy_from_slice(&(crate::params::D as u64).to_le_bytes());
    pbytes[8..12].copy_from_slice(&Q.to_le_bytes());
    pbytes[12..16].copy_from_slice(&BETA.to_le_bytes());
    pbytes[16..20].copy_from_slice(&B_NORM.to_le_bytes());
    pbytes[20..24].copy_from_slice(&M_RESP_BOUND.to_le_bytes());
    pbytes[24] = TAU as u8;
    pbytes[25] = MIXED_VERSION;
    pbytes
}

// ---------------------------------------------------------------------------
// Mask domains per block (independent streams — correlated masks across
// blocks would break the hiding analysis).

/// Block tag for amount-bit masks.
const TAG_B: u8 = 0xB0;
/// Block tag for key masks.
const TAG_SK: u8 = 0xB1;
/// Block tag for value-randomness masks.
const TAG_RV: u8 = 0xB2;
/// Block tag for note-randomness masks.
const TAG_RM: u8 = 0xB3;
/// Block tag for amount-element masks.
const TAG_A: u8 = 0xB4;

/// Derive a per-block mask seed from the round seed (domain-separated).
fn block_seed(seed: &[u8; 32], tag: u8) -> [u8; 32] {
    let mut input: [u8; 33] = [0; 33];
    input[..32].copy_from_slice(seed);
    input[32] = tag;
    hash(&input)
}

/// Masks for one input-note round.
struct MasksIn {
    rb: [Poly; 1],
    ra: [Poly; 1],
    rsk: [Poly; 4],
    rrv: [Poly; M_COLS],
    rrm: [Poly; M_COLS],
}

/// Masks for one output-note round.
struct MasksOut {
    rb: [Poly; 1],
    ra: [Poly; 1],
    rrv: [Poly; M_COLS],
    rrm: [Poly; M_COLS],
}

/// Sample all input-note masks for `(mask_base, round, attempt)`.
///
/// `mask_base` is the public salt (legacy) or the hedge digest (hedged).
///
/// # Errors
/// * [`Error::SamplingExhausted`] on XOF shortfall (caller retries).
/// * [`Error::TranscriptError`] on XOF failure (unreachable sizes).
fn sample_masks_in(mask_base: &[u8; 32], round: usize, attempt: u8) -> Result<MasksIn> {
    let mut seed_in: [u8; 34] = [0; 34];
    seed_in[..32].copy_from_slice(mask_base);
    seed_in[32] = round as u8;
    seed_in[33] = attempt;
    let seed: [u8; 32] = hash(&seed_in);
    Ok(MasksIn {
        rb: crate::prover::sample_polys(&block_seed(&seed, TAG_B), M_MASK_BOUND)?,
        ra: crate::prover::sample_polys(&block_seed(&seed, TAG_A), M_MASK_A)?,
        rsk: crate::prover::sample_polys(&block_seed(&seed, TAG_SK), M_MASK_BOUND)?,
        rrv: crate::prover::sample_polys(&block_seed(&seed, TAG_RV), M_MASK_BOUND)?,
        rrm: crate::prover::sample_polys(&block_seed(&seed, TAG_RM), M_MASK_BOUND)?,
    })
}

/// Sample all output-note masks for `(mask_base, round, attempt)`.
///
/// `mask_base` is the public salt (legacy) or the hedge digest (hedged).
///
/// # Errors
/// * [`Error::SamplingExhausted`] on XOF shortfall (caller retries).
/// * [`Error::TranscriptError`] on XOF failure (unreachable sizes).
fn sample_masks_out(mask_base: &[u8; 32], round: usize, attempt: u8) -> Result<MasksOut> {
    let mut seed_in: [u8; 34] = [0; 34];
    seed_in[..32].copy_from_slice(mask_base);
    seed_in[32] = round as u8;
    seed_in[33] = attempt;
    let seed: [u8; 32] = hash(&seed_in);
    Ok(MasksOut {
        rb: crate::prover::sample_polys(&block_seed(&seed, TAG_B), M_MASK_BOUND)?,
        ra: crate::prover::sample_polys(&block_seed(&seed, TAG_A), M_MASK_A)?,
        rrv: crate::prover::sample_polys(&block_seed(&seed, TAG_RV), M_MASK_BOUND)?,
        rrm: crate::prover::sample_polys(&block_seed(&seed, TAG_RM), M_MASK_BOUND)?,
    })
}

/// Responses for one input-note round (`z = r + c⋆secret` per block).
fn respond_in(c: &Poly, w: &MixedWitnessIn, m: &MasksIn) -> MixedWitnessIn {
    let cntt: Poly = twist_ntt(c);
    let mut z: MixedWitnessIn = MixedWitnessIn {
        b: [0; NCOEFFS],
        a: [0; NCOEFFS],
        sk: [[0; NCOEFFS]; 4],
        rv: [[0; NCOEFFS]; M_COLS],
        rm: [[0; NCOEFFS]; M_COLS],
    };
    let mut cw: Poly = [0; NCOEFFS];
    respond_block(&cntt, &w.b, &m.rb[0], &mut cw, &mut z.b);
    respond_block(&cntt, &w.a, &m.ra[0], &mut cw, &mut z.a);
    for (i, (wp, rp)) in w.sk.iter().zip(m.rsk.iter()).enumerate() {
        let cws: Poly = poly_mul_nwc_pre(&cntt, wp);
        for k in 0..NCOEFFS {
            z.sk[i][k] = crate::ring::add_mod(rp[k], cws[k]);
        }
    }
    for (i, (wp, rp)) in w.rv.iter().zip(m.rrv.iter()).enumerate() {
        let cws: Poly = poly_mul_nwc_pre(&cntt, wp);
        for k in 0..NCOEFFS {
            z.rv[i][k] = crate::ring::add_mod(rp[k], cws[k]);
        }
    }
    for (i, (wp, rp)) in w.rm.iter().zip(m.rrm.iter()).enumerate() {
        let cws: Poly = poly_mul_nwc_pre(&cntt, wp);
        for k in 0..NCOEFFS {
            z.rm[i][k] = crate::ring::add_mod(rp[k], cws[k]);
        }
    }
    z
}

/// Single-block respond helper (`cw = c⋆w`, `z = r + cw`).
fn respond_block(cntt: &Poly, w: &Poly, r: &Poly, cw_out: &mut Poly, z_out: &mut Poly) {
    *cw_out = poly_mul_nwc_pre(cntt, w);
    for k in 0..NCOEFFS {
        z_out[k] = crate::ring::add_mod(r[k], cw_out[k]);
    }
}

/// Responses for one output-note round.
fn respond_out(c: &Poly, w: &MixedWitnessOut, m: &MasksOut) -> MixedWitnessOut {
    let cntt: Poly = twist_ntt(c);
    let mut z: MixedWitnessOut = MixedWitnessOut {
        b: [0; NCOEFFS],
        a: [0; NCOEFFS],
        rv: [[0; NCOEFFS]; M_COLS],
        rm: [[0; NCOEFFS]; M_COLS],
    };
    let mut cw: Poly = [0; NCOEFFS];
    respond_block(&cntt, &w.b, &m.rb[0], &mut cw, &mut z.b);
    respond_block(&cntt, &w.a, &m.ra[0], &mut cw, &mut z.a);
    for (i, (wp, rp)) in w.rv.iter().zip(m.rrv.iter()).enumerate() {
        let cws: Poly = poly_mul_nwc_pre(&cntt, wp);
        for k in 0..NCOEFFS {
            z.rv[i][k] = crate::ring::add_mod(rp[k], cws[k]);
        }
    }
    for (i, (wp, rp)) in w.rm.iter().zip(m.rrm.iter()).enumerate() {
        let cws: Poly = poly_mul_nwc_pre(&cntt, wp);
        for k in 0..NCOEFFS {
            z.rm[i][k] = crate::ring::add_mod(rp[k], cws[k]);
        }
    }
    z
}

// ---------------------------------------------------------------------------
// Provers.

/// Responses accepted iff every block is within its bound (small blocks
/// `±M_RESP_BOUND`, amount block `±M_RESP_A`; constant-scan throughout).
fn responses_ok_in(z: &MixedWitnessIn) -> bool {
    use crate::prover::response_ok_n;
    let bound: i64 = i64::from(M_RESP_BOUND);
    response_ok_n(&[z.b], bound)
        && response_ok_n(&z.sk, bound)
        && response_ok_n(&z.rv, bound)
        && response_ok_n(&z.rm, bound)
        && response_ok_n(&[z.a], i64::from(M_RESP_A))
}

/// Responses accepted iff every block is within its bound.
fn responses_ok_out(z: &MixedWitnessOut) -> bool {
    use crate::prover::response_ok_n;
    let bound: i64 = i64::from(M_RESP_BOUND);
    response_ok_n(&[z.b], bound)
        && response_ok_n(&z.rv, bound)
        && response_ok_n(&z.rm, bound)
        && response_ok_n(&[z.a], i64::from(M_RESP_A))
}

/// Packing scalar over all mask blocks: `u = Σ⟨r,r⟩ mod Q`.
fn packing_u_in(m: &MasksIn) -> u32 {
    let mut acc: u64 = 0;
    for (a, b) in [
        (&m.rb[..], &m.rb[..]),
        (&m.ra[..], &m.ra[..]),
        (&m.rsk[..], &m.rsk[..]),
        (&m.rrv[..], &m.rrv[..]),
        (&m.rrm[..], &m.rrm[..]),
    ] {
        acc = (acc + u64::from(inner_block(a, b))) % u64::from(Q);
    }
    acc as u32
}

/// Packing scalar over output mask blocks.
fn packing_u_out(m: &MasksOut) -> u32 {
    let mut acc: u64 = 0;
    for (a, b) in [
        (&m.rb[..], &m.rb[..]),
        (&m.ra[..], &m.ra[..]),
        (&m.rrv[..], &m.rrv[..]),
        (&m.rrm[..], &m.rrm[..]),
    ] {
        acc = (acc + u64::from(inner_block(a, b))) % u64::from(Q);
    }
    acc as u32
}

/// Encode one input round (`t1cv ‖ t1cm ‖ t1pk ‖ t1n ‖ z ‖ z_a`).
fn store_mixed_in(
    body: &mut [u8; M_IN_BYTES - 1],
    base: usize,
    dcv: &[u8; 32],
    dcm: &[u8; 32],
    dpk: &[u8; 32],
    dn: &[u8; 32],
    z: &MixedWitnessIn,
) -> Result<()> {
    body[base..base + 32].copy_from_slice(dcv);
    body[base + 32..base + 64].copy_from_slice(dcm);
    body[base + 64..base + 96].copy_from_slice(dpk);
    body[base + 96..base + 128].copy_from_slice(dn);
    let zb: usize = base + 128;
    // Responses in canonical block order (b, sk, rv, rm), then amount block.
    let mut flat: [Poly; 25] = [[0; NCOEFFS]; 25];
    flat[0] = z.b;
    flat[1..5].copy_from_slice(&z.sk);
    flat[5..15].copy_from_slice(&z.rv);
    flat[15..25].copy_from_slice(&z.rm);
    pack_words(
        &flat,
        &mut body[zb..zb + 3000],
        &PackSpec {
            expect_len: 3000,
            offset: M_PACK_OFFSET,
            min: M_PACK_MIN,
            max: M_PACK_MAX,
            bits: M_PACK_BITS,
            resp: M_RESP_BOUND,
        },
    )?;
    pack_words(
        &[z.a],
        &mut body[zb + 3000..zb + 3216],
        &PackSpec {
            expect_len: 216,
            offset: M_PACK_OFFSET_A,
            min: M_PACK_MIN_A,
            max: M_PACK_MAX_A,
            bits: M_PACK_BITS_A,
            resp: M_RESP_A,
        },
    )
}

/// Encode one output round (`t1cv ‖ t1cm ‖ z ‖ z_a`).
fn store_mixed_out(
    body: &mut [u8; M_OUT_BYTES - 1],
    base: usize,
    dcv: &[u8; 32],
    dcm: &[u8; 32],
    z: &MixedWitnessOut,
) -> Result<()> {
    body[base..base + 32].copy_from_slice(dcv);
    body[base + 32..base + 64].copy_from_slice(dcm);
    let zb: usize = base + 64;
    // Canonical block order (b, rv, rm), then amount block.
    let mut flat: [Poly; 21] = [[0; NCOEFFS]; 21];
    flat[0] = z.b;
    flat[1..11].copy_from_slice(&z.rv);
    flat[11..21].copy_from_slice(&z.rm);
    pack_words(
        &flat,
        &mut body[zb..zb + 2520],
        &PackSpec {
            expect_len: 2520,
            offset: M_PACK_OFFSET,
            min: M_PACK_MIN,
            max: M_PACK_MAX,
            bits: M_PACK_BITS,
            resp: M_RESP_BOUND,
        },
    )?;
    pack_words(
        &[z.a],
        &mut body[zb + 2520..zb + 2736],
        &PackSpec {
            expect_len: 216,
            offset: M_PACK_OFFSET_A,
            min: M_PACK_MIN_A,
            max: M_PACK_MAX_A,
            bits: M_PACK_BITS_A,
            resp: M_RESP_A,
        },
    )
}

/// Write pack (`u0 0 u1 0`) + salt blocks (shared layout with R*).
fn finish_mixed<const N: usize>(
    body: &mut [u8; N],
    pack_off: usize,
    uvs: [u32; 2 * crate::params::TAU],
    salt: &[u8; 32],
) {
    use crate::proof::encode_u32;
    for (i, v) in uvs.iter().enumerate() {
        encode_u32(*v, &mut body[pack_off + i * 4..pack_off + (i + 1) * 4]);
    }
    let chal: usize = pack_off + M_QUAD_BYTES;
    body[chal..chal + 32].copy_from_slice(salt);
}

// ---------------------------------------------------------------------------
// Hedged mask bases (WS3.2/D19): bind witness + statement + ctx + salt +
// fresh caller entropy. All-zero entropy fails closed. Wire-compatible:
// masks never appear on the wire except through digests/responses, so
// hedged proofs verify under the unchanged verifiers.

const _: () = assert!(b"0l0-hedge-mixin".len() == 15, "in hedge tag width");
const _: () = assert!(b"0l0-hedge-mixout".len() == 16, "out hedge tag width");

/// `H` over concatenated LE32 flats of `polys` (hierarchical: one 256 B
/// staging flat at a time, so the 26-poly mixed witnesses stay stack-small).
fn hash_polys(polys: &[&Poly]) -> [u8; 32] {
    assert!(polys.len() <= 26, "mixed witness width bounded");
    let mut acc: [[u8; 32]; 26] = [[0; 32]; 26];
    for (i, p) in polys.iter().enumerate() {
        let mut flat: [u8; 256] = [0; 256];
        for (k, c) in p.iter().enumerate() {
            flat[k * 4..k * 4 + 4].copy_from_slice(&c.to_le_bytes());
        }
        acc[i] = hash(&flat);
    }
    let mut cat: [u8; 832] = [0; 832];
    for (i, d) in acc.iter().enumerate().take(polys.len()) {
        cat[i * 32..i * 32 + 32].copy_from_slice(d);
    }
    hash(&cat[..polys.len() * 32])
}

/// Hedged mask base for input notes: `H(tag ‖ H(witness) ‖ matrix
/// digests ‖ statement digests ‖ ctx_digest ‖ salt ‖ entropy)`.
///
/// # Errors
/// * [`Error::EntropyRequired`] if `entropy` is all zeros (fail closed).
fn mixed_hedge_in(
    w: &MixedWitnessIn,
    pubs: &MixedPubsIn,
    ctx: &[u8],
    salt: &[u8; 32],
    entropy: &[u8; 32],
) -> Result<[u8; 32]> {
    if entropy == &[0; 32] {
        return Err(Error::EntropyRequired);
    }
    let mut refs: [&Poly; 26] = [&w.b; 26];
    refs[1] = &w.a;
    for (i, p) in w.sk.iter().enumerate() {
        refs[2 + i] = p;
    }
    for (i, p) in w.rv.iter().enumerate() {
        refs[6 + i] = p;
    }
    for (i, p) in w.rm.iter().enumerate() {
        refs[16 + i] = p;
    }
    let mut input: [u8; 15 + 32 * 13] = [0; 431];
    input[..15].copy_from_slice(b"0l0-hedge-mixin");
    input[15..47].copy_from_slice(&hash_polys(&refs));
    input[47..79].copy_from_slice(&pubs.dv);
    input[79..111].copy_from_slice(&pubs.dm);
    input[111..143].copy_from_slice(&pubs.dpk);
    input[143..175].copy_from_slice(&pubs.dp);
    input[175..207].copy_from_slice(&pubs.dn);
    input[207..239].copy_from_slice(&hash(&pubs.ycv));
    input[239..271].copy_from_slice(&hash(&pubs.ycm));
    input[271..303].copy_from_slice(&hash(&pubs.ypk));
    input[303..335].copy_from_slice(&hash(&pubs.yn));
    input[335..367].copy_from_slice(&hash(ctx));
    input[367..399].copy_from_slice(salt);
    input[399..431].copy_from_slice(entropy);
    Ok(hash(&input))
}

/// Hedged mask base for output notes (fewer equations than the input leg).
///
/// # Errors
/// * [`Error::EntropyRequired`] if `entropy` is all zeros (fail closed).
fn mixed_hedge_out(
    w: &MixedWitnessOut,
    pubs: &MixedPubsOut,
    ctx: &[u8],
    salt: &[u8; 32],
    entropy: &[u8; 32],
) -> Result<[u8; 32]> {
    if entropy == &[0; 32] {
        return Err(Error::EntropyRequired);
    }
    let mut refs: [&Poly; 22] = [&w.b; 22];
    refs[1] = &w.a;
    for (i, p) in w.rv.iter().enumerate() {
        refs[2 + i] = p;
    }
    for (i, p) in w.rm.iter().enumerate() {
        refs[12 + i] = p;
    }
    let mut input: [u8; 16 + 32 * 10] = [0; 336];
    input[..16].copy_from_slice(b"0l0-hedge-mixout");
    input[16..48].copy_from_slice(&hash_polys(&refs));
    input[48..80].copy_from_slice(&pubs.dv);
    input[80..112].copy_from_slice(&pubs.dm);
    input[112..144].copy_from_slice(&pubs.dpk);
    input[144..176].copy_from_slice(&hash(&pubs.ycv));
    input[176..208].copy_from_slice(&hash(&pubs.ycm));
    input[208..240].copy_from_slice(&hash(&pubs.yrc));
    input[240..272].copy_from_slice(&hash(ctx));
    input[272..304].copy_from_slice(salt);
    input[304..336].copy_from_slice(entropy);
    Ok(hash(&input))
}

/// Prove an input note: knowledge of `(b, sk, rv, rm)` for
/// `(cv, cm, pk, n)` under `ctx` (use `ctx = None` for context-free).
///
/// `ctx` SHOULD bind `(chain-id, proto-ver, tx-hash)` in deployments
/// (replay across chains fails closed otherwise).
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `!check_relation_mixed_in`.
/// * [`Error::SamplingExhausted`] if rejection sampling fails
///   [`M_SAMPLING_RETRIES`] attempts in any round.
/// * [`Error::TranscriptError`] if `ctx` exceeds 2048 B.
// Shared body of the input-note provers. `entropy = Some` selects the
// hedged mask base (`mixed_hedge_in`, fail closed on all-zero entropy);
// `None` keeps the legacy public-salt masks (gated behind `legacy`).
// 19 KB proof body frame: same `no_std` rationale as the container allows.
#[allow(clippy::large_stack_arrays)]
fn prove_mixed_in_path(
    a: Option<&MixedMatsIn>,
    prep: Option<&PreparedMixedIn>,
    w: &MixedWitnessIn,
    stmt: &MixedStmtIn,
    salt: &[u8; 32],
    ctx: Option<&[u8]>,
    entropy: Option<&[u8; 32]>,
) -> Result<MixedProofIn> {
    let related: bool = prep.map_or_else(
        || check_relation_mixed_in(a.expect("mats or prepared"), w, stmt),
        |p| check_relation_mixed_in_prepared(p, w, stmt),
    );
    if !related {
        return Err(Error::UnsatisfiedRelation);
    }
    if let Some(c) = ctx {
        if c.len() > 2048 {
            return Err(Error::TranscriptError);
        }
    }
    let pubs: MixedPubsIn = prep.map_or_else(
        || digest_mixed_in(a.expect("mats or prepared"), stmt),
        |p| pubs_in_prepared(p, stmt),
    );
    let (a_p, a_n, antt_p, antt_n): (
        &ChainMat34,
        &ChainMat34,
        Option<&ChainMat34Ntt>,
        Option<&ChainMat34Ntt>,
    ) = prep.map_or_else(
        || {
            let m: &MixedMatsIn = a.expect("mats or prepared");
            (&m.a_p, &m.a_n, None, None)
        },
        |p| (&p.a_p, &p.a_n, Some(&p.antt_p), Some(&p.antt_n)),
    );
    let mask_base: [u8; 32] = match entropy {
        Some(e) => mixed_hedge_in(w, &pubs, ctx.unwrap_or(&[]), salt, e)?,
        None => *salt,
    };
    let mut body: [u8; M_IN_BYTES - 1] = [0; M_IN_BYTES - 1];
    let mut uvs: [u32; 2 * TAU] = [0; 2 * TAU];
    for j in 0..TAU {
        let mut attempt: u8 = 0;
        let round_ok: bool = loop {
            if attempt >= M_SAMPLING_RETRIES {
                break false;
            }
            let m: MasksIn = sample_masks_in(&mask_base, j, attempt)?;
            // Amount-mask ring elements ride every row (cancel against z_A
            // in verification — pure linearity, see verify_mixed_in).
            let mut t1cv: Commitment = crate::commit::commit_precomputed(&pubs.antt_v, &m.rrv);
            let mut t1cm: Commitment = crate::commit::commit_precomputed(&pubs.antt_m, &m.rrm);
            for poly in t1cv.iter_mut().chain(t1cm.iter_mut()) {
                *poly = poly_add(poly, &m.ra[0]);
            }
            let t1pk: ChainCom3 = matvec_any(antt_p, a_p, &m.rsk);
            let t1n: ChainCom3 = matvec_any(antt_n, a_n, &m.rsk);
            let u: u32 = packing_u_in(&m);
            let t1d: T1DigestsIn = T1DigestsIn {
                cv: digest9(&t1cv),
                cm: digest9(&t1cm),
                pk: digest3(&t1pk),
                n: digest3(&t1n),
            };
            let c_seed: [u8; 32] = round_challenge_mixed_in(&pubs, salt, j, &t1d, u, ctx)?;
            let c: Poly = crate::prover::expand_challenge(&c_seed);
            let z: MixedWitnessIn = respond_in(&c, w, &m);
            if responses_ok_in(&z) {
                // Store and move on.
                let base: usize = j * M_ROUND_IN;
                store_mixed_in(&mut body, base, &t1d.cv, &t1d.cm, &t1d.pk, &t1d.n, &z)?;
                uvs[2 * j] = u;
                uvs[2 * j + 1] = 0;
                break true;
            }
            attempt += 1;
        };
        if !round_ok {
            return Err(Error::SamplingExhausted);
        }
    }
    finish_mixed(&mut body, M_PACK_IN, uvs, salt);
    Ok(MixedProofIn {
        version: MIXED_VERSION,
        body,
    })
}

/// Prove an input note with hedged masks (deployment entry point, WS3.1).
///
/// `ctx` is REQUIRED (no context-free proofs in production); `entropy`
/// MUST be 32 fresh caller bytes per proof (all-zero fails closed).
/// Wire format unchanged: verifies under [`verify_mixed_in`].
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `!check_relation_mixed_in`.
/// * [`Error::SamplingExhausted`] if rejection sampling fails.
/// * [`Error::EntropyRequired`] if `entropy` is all zeros (fail closed).
/// * [`Error::TranscriptError`] if `ctx` exceeds 2048 B.
pub fn prove_mixed_in_hedged(
    a: &MixedMatsIn,
    w: &MixedWitnessIn,
    stmt: &MixedStmtIn,
    salt: &[u8; 32],
    ctx: &[u8],
    entropy: &[u8; 32],
) -> Result<MixedProofIn> {
    prove_mixed_in_path(Some(a), None, w, stmt, salt, Some(ctx), Some(entropy))
}

/// [`prove_mixed_in_hedged`] with a precomputed [`PreparedMixedIn`]
/// (same proofs; removes per-call matrix hashing/transforms).
///
/// # Errors
/// Same contract as [`prove_mixed_in_hedged`].
pub fn prove_mixed_in_hedged_prepared(
    prep: &PreparedMixedIn,
    w: &MixedWitnessIn,
    stmt: &MixedStmtIn,
    salt: &[u8; 32],
    ctx: &[u8],
    entropy: &[u8; 32],
) -> Result<MixedProofIn> {
    prove_mixed_in_path(None, Some(prep), w, stmt, salt, Some(ctx), Some(entropy))
}

/// Prove an input note with public-salt masks (SR-1).
///
/// Legacy entry point: kept byte-stable for the mixed differential,
/// gated behind `legacy` (WS3.1/D18). Deployments MUST use
/// [`prove_mixed_in_hedged`].
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `!check_relation_mixed_in`.
/// * [`Error::SamplingExhausted`] if rejection sampling fails
///   [`M_SAMPLING_RETRIES`] attempts in any round.
/// * [`Error::TranscriptError`] if `ctx` exceeds 2048 B.
#[cfg(feature = "legacy")]
pub fn prove_mixed_in(
    a: &MixedMatsIn,
    w: &MixedWitnessIn,
    stmt: &MixedStmtIn,
    salt: &[u8; 32],
    ctx: Option<&[u8]>,
) -> Result<MixedProofIn> {
    prove_mixed_in_path(Some(a), None, w, stmt, salt, ctx, None)
}

/// Prove an output note: knowledge of `(b, rv, rm)` for `(cv, cm)` under
/// `ctx` (recipient is public).
///
/// Shared body of the output-note provers. `entropy = Some` selects the
/// hedged mask base (`mixed_hedge_out`, fail closed on all-zero
/// entropy); `None` keeps the legacy public-salt masks (gated behind
/// `legacy`).
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `!check_relation_mixed_out`.
/// * [`Error::SamplingExhausted`] if rejection sampling fails.
/// * [`Error::TranscriptError`] if `ctx` exceeds 2048 B.
fn prove_mixed_out_path(
    a: Option<&MixedMatsOut>,
    prep: Option<&PreparedMixedOut>,
    w: &MixedWitnessOut,
    stmt: &MixedStmtOut,
    salt: &[u8; 32],
    ctx: Option<&[u8]>,
    entropy: Option<&[u8; 32]>,
) -> Result<MixedProofOut> {
    let related: bool = prep.map_or_else(
        || check_relation_mixed_out(a.expect("mats or prepared"), w, stmt),
        |p| check_relation_mixed_out_prepared(p, w, stmt),
    );
    if !related {
        return Err(Error::UnsatisfiedRelation);
    }
    if let Some(c) = ctx {
        if c.len() > 2048 {
            return Err(Error::TranscriptError);
        }
    }
    let pubs: MixedPubsOut = prep.map_or_else(
        || digest_mixed_out(a.expect("mats or prepared"), stmt),
        |p| pubs_out_prepared(p, stmt),
    );
    let mask_base: [u8; 32] = match entropy {
        Some(e) => mixed_hedge_out(w, &pubs, ctx.unwrap_or(&[]), salt, e)?,
        None => *salt,
    };
    let mut body: [u8; M_OUT_BYTES - 1] = [0; M_OUT_BYTES - 1];
    let mut uvs: [u32; 2 * TAU] = [0; 2 * TAU];
    for j in 0..TAU {
        let mut attempt: u8 = 0;
        let round_ok: bool = loop {
            if attempt >= M_SAMPLING_RETRIES {
                break false;
            }
            let m: MasksOut = sample_masks_out(&mask_base, j, attempt)?;
            let mut t1cv: Commitment = crate::commit::commit_precomputed(&pubs.antt_v, &m.rrv);
            let mut t1cm: Commitment = crate::commit::commit_precomputed(&pubs.antt_m, &m.rrm);
            for poly in t1cv.iter_mut().chain(t1cm.iter_mut()) {
                *poly = poly_add(poly, &m.ra[0]);
            }
            let u: u32 = packing_u_out(&m);
            let t1d: T1DigestsOut = T1DigestsOut {
                cv: digest9(&t1cv),
                cm: digest9(&t1cm),
            };
            let c_seed: [u8; 32] = round_challenge_mixed_out(&pubs, salt, j, &t1d, u, ctx)?;
            let c: Poly = crate::prover::expand_challenge(&c_seed);
            let z: MixedWitnessOut = respond_out(&c, w, &m);
            if responses_ok_out(&z) {
                let base: usize = j * M_ROUND_OUT;
                store_mixed_out(&mut body, base, &t1d.cv, &t1d.cm, &z)?;
                uvs[2 * j] = u;
                uvs[2 * j + 1] = 0;
                break true;
            }
            attempt += 1;
        };
        if !round_ok {
            return Err(Error::SamplingExhausted);
        }
    }
    finish_mixed(&mut body, M_PACK_OUT, uvs, salt);
    Ok(MixedProofOut {
        version: MIXED_VERSION,
        body,
    })
}

/// Prove an output note with hedged masks (deployment entry point, WS3.1).
///
/// `ctx` is REQUIRED; `entropy` MUST be 32 fresh caller bytes per proof
/// (all-zero fails closed). Wire format unchanged: verifies under
/// [`verify_mixed_out`].
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `!check_relation_mixed_out`.
/// * [`Error::SamplingExhausted`] if rejection sampling fails.
/// * [`Error::EntropyRequired`] if `entropy` is all zeros (fail closed).
/// * [`Error::TranscriptError`] if `ctx` exceeds 2048 B.
pub fn prove_mixed_out_hedged(
    a: &MixedMatsOut,
    w: &MixedWitnessOut,
    stmt: &MixedStmtOut,
    salt: &[u8; 32],
    ctx: &[u8],
    entropy: &[u8; 32],
) -> Result<MixedProofOut> {
    prove_mixed_out_path(Some(a), None, w, stmt, salt, Some(ctx), Some(entropy))
}

/// [`prove_mixed_out_hedged`] with a precomputed [`PreparedMixedOut`].
///
/// # Errors
/// Same contract as [`prove_mixed_out_hedged`].
pub fn prove_mixed_out_hedged_prepared(
    prep: &PreparedMixedOut,
    w: &MixedWitnessOut,
    stmt: &MixedStmtOut,
    salt: &[u8; 32],
    ctx: &[u8],
    entropy: &[u8; 32],
) -> Result<MixedProofOut> {
    prove_mixed_out_path(None, Some(prep), w, stmt, salt, Some(ctx), Some(entropy))
}

/// Prove an output note with public-salt masks (SR-1).
///
/// Legacy entry point: kept byte-stable for the mixed differential,
/// gated behind `legacy` (WS3.1/D18). Deployments MUST use
/// [`prove_mixed_out_hedged`].
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `!check_relation_mixed_out`.
/// * [`Error::SamplingExhausted`] if rejection sampling fails.
/// * [`Error::TranscriptError`] if `ctx` exceeds 2048 B.
#[cfg(feature = "legacy")]
pub fn prove_mixed_out(
    a: &MixedMatsOut,
    w: &MixedWitnessOut,
    stmt: &MixedStmtOut,
    salt: &[u8; 32],
    ctx: Option<&[u8]>,
) -> Result<MixedProofOut> {
    prove_mixed_out_path(Some(a), None, w, stmt, salt, ctx, None)
}

// ---------------------------------------------------------------------------
// Prepared mixed contexts (per-chain matrix preprocessing).
//
// The chain matrices are public NUMS/chain-bound derivations; verifying
// (or proving) many notes under one chain re-hashes ~89 KB of matrix
// material and re-transforms A_v/A_m/A_pk on every call. The prepared
// form caches all of it. Public data only — safe to cache.

/// Preprocessed input-note matrices (`a_v`, `a_m`, `a_pk` transforms +
/// digests, plus the small `a_p`/`a_n` copies used by the verifier).
#[derive(Clone)]
pub struct PreparedMixedIn {
    dv: [u8; 32],
    dm: [u8; 32],
    dpk: [u8; 32],
    dp: [u8; 32],
    dn: [u8; 32],
    antt_v: [[[u32; NCOEFFS]; M_COLS]; crate::params::N_ROWS],
    antt_m: [[[u32; NCOEFFS]; M_COLS]; crate::params::N_ROWS],
    antt_pk: [[[u32; NCOEFFS]; M_COLS]; crate::params::N_ROWS],
    a_p: ChainMat34,
    a_n: ChainMat34,
    antt_p: ChainMat34Ntt,
    antt_n: ChainMat34Ntt,
}

impl core::fmt::Debug for PreparedMixedIn {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PreparedMixedIn(<public matrices>)")
    }
}

/// Preprocessed output-note matrices.
#[derive(Clone)]
pub struct PreparedMixedOut {
    dv: [u8; 32],
    dm: [u8; 32],
    dpk: [u8; 32],
    antt_v: [[[u32; NCOEFFS]; M_COLS]; crate::params::N_ROWS],
    antt_m: [[[u32; NCOEFFS]; M_COLS]; crate::params::N_ROWS],
    antt_pk: [[[u32; NCOEFFS]; M_COLS]; crate::params::N_ROWS],
}

impl core::fmt::Debug for PreparedMixedOut {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PreparedMixedOut(<public matrices>)")
    }
}

/// Precompute [`PreparedMixedIn`] (one-time ~270 µs release).
// 70 KB transient frames: same `no_std` rationale as `derive_matrix`.
#[allow(clippy::large_stack_arrays)]
#[must_use]
pub fn prepare_mixed_in(a: &MixedMatsIn) -> PreparedMixedIn {
    PreparedMixedIn {
        dv: hash(&flat_mat9(&a.a_v)),
        dm: hash(&flat_mat9(&a.a_m)),
        dpk: hash(&flat_mat9(&a.a_pk)),
        dp: hash(&flat_mat34(&a.a_p)),
        dn: hash(&flat_mat34(&a.a_n)),
        antt_v: crate::commit::twisted_ntt_matrix(&a.a_v),
        antt_m: crate::commit::twisted_ntt_matrix(&a.a_m),
        antt_pk: crate::commit::twisted_ntt_matrix(&a.a_pk),
        a_p: a.a_p,
        a_n: a.a_n,
        antt_p: twist34(&a.a_p),
        antt_n: twist34(&a.a_n),
    }
}

/// Precompute [`PreparedMixedOut`] (one-time ~170 µs release).
#[allow(clippy::large_stack_arrays)]
#[must_use]
pub fn prepare_mixed_out(a: &MixedMatsOut) -> PreparedMixedOut {
    PreparedMixedOut {
        dv: hash(&flat_mat9(&a.a_v)),
        dm: hash(&flat_mat9(&a.a_m)),
        dpk: hash(&flat_mat9(&a.a_pk)),
        antt_v: crate::commit::twisted_ntt_matrix(&a.a_v),
        antt_m: crate::commit::twisted_ntt_matrix(&a.a_m),
        antt_pk: crate::commit::twisted_ntt_matrix(&a.a_pk),
    }
}

/// Statement-dependent transcript material from a prepared input context
/// (only the small statement flats are hashed per call).
#[allow(clippy::large_stack_arrays)]
fn pubs_in_prepared(prep: &PreparedMixedIn, stmt: &MixedStmtIn) -> MixedPubsIn {
    MixedPubsIn {
        dv: prep.dv,
        dm: prep.dm,
        dpk: prep.dpk,
        dp: prep.dp,
        dn: prep.dn,
        ycv: flat9(&stmt.cv),
        ycm: flat9(&stmt.cm),
        ypk: flat3(&stmt.pk),
        yn: flat3(&stmt.n),
        antt_v: prep.antt_v,
        antt_m: prep.antt_m,
    }
}

fn pubs_out_prepared(prep: &PreparedMixedOut, stmt: &MixedStmtOut) -> MixedPubsOut {
    MixedPubsOut {
        dv: prep.dv,
        dm: prep.dm,
        dpk: prep.dpk,
        ycv: flat9(&stmt.cv),
        ycm: flat9(&stmt.cm),
        yrc: flat3(&stmt.recipient),
        antt_v: prep.antt_v,
        antt_m: prep.antt_m,
    }
}

// ---------------------------------------------------------------------------
// Verifiers.

/// Decode one input round (`t1cv ‖ t1cm ‖ t1pk ‖ t1n ‖ z ‖ z_a`).
fn decode_mixed_in_round(
    body: &[u8; M_IN_BYTES - 1],
    base: usize,
) -> Result<(T1DigestsIn, MixedWitnessIn)> {
    // Round digests (any bytes valid — no canonicality trap).
    let mut dcv: [u8; 32] = [0; 32];
    let mut dcm: [u8; 32] = [0; 32];
    let mut dpk: [u8; 32] = [0; 32];
    let mut dn: [u8; 32] = [0; 32];
    dcv.copy_from_slice(&body[base..base + 32]);
    dcm.copy_from_slice(&body[base + 32..base + 64]);
    dpk.copy_from_slice(&body[base + 64..base + 96]);
    dn.copy_from_slice(&body[base + 96..base + 128]);
    let zb: usize = base + 128;
    let mut flat: [Poly; 25] = [[0; NCOEFFS]; 25];
    unpack_words(
        &body[zb..zb + 3000],
        &mut flat,
        3000,
        M_PACK_OFFSET,
        M_PACK_MIN,
        M_PACK_MAX,
        M_PACK_BITS,
    )?;
    let mut za: [Poly; 1] = [[0; NCOEFFS]; 1];
    unpack_words(
        &body[zb + 3000..zb + 3216],
        &mut za,
        216,
        M_PACK_OFFSET_A,
        M_PACK_MIN_A,
        M_PACK_MAX_A,
        M_PACK_BITS_A,
    )?;
    let mut z: MixedWitnessIn = MixedWitnessIn {
        b: [0; NCOEFFS],
        a: [0; NCOEFFS],
        sk: [[0; NCOEFFS]; 4],
        rv: [[0; NCOEFFS]; M_COLS],
        rm: [[0; NCOEFFS]; M_COLS],
    };
    z.b = flat[0];
    z.sk.copy_from_slice(&flat[1..5]);
    z.rv.copy_from_slice(&flat[5..15]);
    z.rm.copy_from_slice(&flat[15..25]);
    z.a = za[0];
    Ok((
        T1DigestsIn {
            cv: dcv,
            cm: dcm,
            pk: dpk,
            n: dn,
        },
        z,
    ))
}

/// Decode one output round (`t1cv ‖ t1cm ‖ z ‖ z_a`).
fn decode_mixed_out_round(
    body: &[u8; M_OUT_BYTES - 1],
    base: usize,
) -> Result<(T1DigestsOut, MixedWitnessOut)> {
    let mut dcv: [u8; 32] = [0; 32];
    let mut dcm: [u8; 32] = [0; 32];
    dcv.copy_from_slice(&body[base..base + 32]);
    dcm.copy_from_slice(&body[base + 32..base + 64]);
    let zb: usize = base + 64;
    let mut flat: [Poly; 21] = [[0; NCOEFFS]; 21];
    unpack_words(
        &body[zb..zb + 2520],
        &mut flat,
        2520,
        M_PACK_OFFSET,
        M_PACK_MIN,
        M_PACK_MAX,
        M_PACK_BITS,
    )?;
    let mut za: [Poly; 1] = [[0; NCOEFFS]; 1];
    unpack_words(
        &body[zb + 2520..zb + 2736],
        &mut za,
        216,
        M_PACK_OFFSET_A,
        M_PACK_MIN_A,
        M_PACK_MAX_A,
        M_PACK_BITS_A,
    )?;
    let mut z: MixedWitnessOut = MixedWitnessOut {
        b: [0; NCOEFFS],
        a: [0; NCOEFFS],
        rv: [[0; NCOEFFS]; M_COLS],
        rm: [[0; NCOEFFS]; M_COLS],
    };
    z.b = flat[0];
    z.rv.copy_from_slice(&flat[1..11]);
    z.rm.copy_from_slice(&flat[11..21]);
    z.a = za[0];
    Ok((T1DigestsOut { cv: dcv, cm: dcm }, z))
}

/// Shared structural checks (version, `v` slot, packing scalars).
/// No reserved tails exist to check (TAU=1 cutover removed them).
fn check_mixed_framing<const N: usize>(
    body: &[u8; N],
    pack_off: usize,
    chal_off: usize,
) -> Result<[u8; 32]> {
    use crate::proof::decode_u32;
    // Pack `v` slot is canonically zero (same F24 rationale as R*).
    for b in &body[pack_off + 4..pack_off + 8] {
        if *b != 0 {
            return Err(Error::MalformedEncoding);
        }
    }
    let mut salt: [u8; 32] = [0; 32];
    salt.copy_from_slice(&body[chal_off..chal_off + 32]);
    // Packing scalars range-checked (`< Q`).
    for i in 0..2 * crate::params::TAU {
        let v: u32 = decode_u32(&body[pack_off + i * 4..pack_off + (i + 1) * 4])?;
        if v >= Q {
            return Err(Error::MalformedEncoding);
        }
    }
    Ok(salt)
}

/// Verify an input-note proof against `(matrices, statement, ctx)`.
///
/// # Errors
/// * [`Error::MalformedEncoding`] on version/coefficient/reserved failure.
/// * [`Error::VerificationFailed`] on any equation, bound, or challenge mismatch.
/// * [`Error::TranscriptError`] if `ctx` exceeds 2048 B.
pub fn verify_mixed_in(
    a: &MixedMatsIn,
    stmt: &MixedStmtIn,
    proof: &MixedProofIn,
    ctx: Option<&[u8]>,
) -> Result<()> {
    let pubs: MixedPubsIn = digest_mixed_in(a, stmt);
    // Public link term (recipient side is public — no mask involved).
    let mut pkpad: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    for (dst, src) in pkpad.iter_mut().zip(stmt.pk.iter()) {
        *dst = *src;
    }
    let link_pub: Commitment = crate::commit::commit(&a.a_pk, &pkpad);
    verify_mixed_in_inner(
        &a.a_p, &a.a_n, None, None, &pubs, &link_pub, stmt, proof, ctx,
    )
}

/// [`verify_mixed_in`] with a precomputed [`PreparedMixedIn`].
///
/// Accepts exactly the same proofs; removes the per-call matrix hashing
/// and `A_v`/`A_m`/`A_pk` transforms (~265 µs release, measured).
///
/// # Errors
/// Same contract as [`verify_mixed_in`].
pub fn verify_mixed_in_prepared(
    prep: &PreparedMixedIn,
    stmt: &MixedStmtIn,
    proof: &MixedProofIn,
    ctx: Option<&[u8]>,
) -> Result<()> {
    let pubs: MixedPubsIn = pubs_in_prepared(prep, stmt);
    let mut pkpad: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    for (dst, src) in pkpad.iter_mut().zip(stmt.pk.iter()) {
        *dst = *src;
    }
    let link_pub: Commitment = crate::commit::commit_precomputed(&prep.antt_pk, &pkpad);
    verify_mixed_in_inner(
        &prep.a_p,
        &prep.a_n,
        Some(&prep.antt_p),
        Some(&prep.antt_n),
        &pubs,
        &link_pub,
        stmt,
        proof,
        ctx,
    )
}

#[allow(clippy::large_stack_arrays)]
#[allow(clippy::too_many_arguments)]
fn verify_mixed_in_inner(
    a_p: &ChainMat34,
    a_n: &ChainMat34,
    antt_p: Option<&ChainMat34Ntt>,
    antt_n: Option<&ChainMat34Ntt>,
    pubs: &MixedPubsIn,
    link_pub: &Commitment,
    stmt: &MixedStmtIn,
    proof: &MixedProofIn,
    ctx: Option<&[u8]>,
) -> Result<()> {
    if proof.version != MIXED_VERSION {
        return Err(Error::MalformedEncoding);
    }
    if let Some(c) = ctx {
        if c.len() > 2048 {
            return Err(Error::TranscriptError);
        }
    }
    let salt: [u8; 32] = check_mixed_framing(&proof.body, M_PACK_IN, M_CHAL_IN)?;
    for j in 0..TAU {
        let base: usize = j * M_ROUND_IN;
        let (t1d, z): (T1DigestsIn, MixedWitnessIn) = decode_mixed_in_round(&proof.body, base)?;
        let u: u32 = crate::proof::decode_u32(
            &proof.body[M_PACK_IN + (2 * j) * 4..M_PACK_IN + (2 * j + 1) * 4],
        )?;
        let c_seed: [u8; 32] = round_challenge_mixed_in(pubs, &salt, j, &t1d, u, ctx)
            .map_err(|_| Error::VerificationFailed)?;
        let c: Poly = crate::prover::expand_challenge(&c_seed);
        // `c` is sparse ternary: products are signed rotation sums
        // (no NTT; measured faster than transform hoisting).
        // Recompute each `t1'` and check its digest (v7: replaces the
        // v6 equation checks, tautological under recompute).
        // cv: A_v·z_rv + z_a = t1cv + c⋆cv.
        let az_cv: Commitment = crate::commit::commit_precomputed(&pubs.antt_v, &z.rv);
        let mut t1cvp: Commitment = [[0; NCOEFFS]; crate::params::N_ROWS];
        for r in 0..crate::params::N_ROWS {
            let cy: Poly = crate::ring::poly_mul_nwc_sparse(&c, &stmt.cv[r]);
            for k in 0..NCOEFFS {
                let lhs: u32 = crate::ring::add_mod(az_cv[r][k], z.a[k]);
                t1cvp[r][k] = crate::ring::sub_mod(lhs, cy[k]);
            }
        }
        if digest9(&t1cvp) != t1d.cv {
            return Err(Error::VerificationFailed);
        }
        // cm: A_m·z_rm + z_a + c⋆link = t1cm + c⋆cm.
        let az_cm: Commitment = crate::commit::commit_precomputed(&pubs.antt_m, &z.rm);
        let mut t1cmp: Commitment = [[0; NCOEFFS]; crate::params::N_ROWS];
        for r in 0..crate::params::N_ROWS {
            let cy: Poly = crate::ring::poly_mul_nwc_sparse(&c, &stmt.cm[r]);
            let cyl: Poly = crate::ring::poly_mul_nwc_sparse(&c, &link_pub[r]);
            for k in 0..NCOEFFS {
                let mut lhs: u32 = crate::ring::add_mod(az_cm[r][k], z.a[k]);
                lhs = crate::ring::add_mod(lhs, cyl[k]);
                t1cmp[r][k] = crate::ring::sub_mod(lhs, cy[k]);
            }
        }
        if digest9(&t1cmp) != t1d.cm {
            return Err(Error::VerificationFailed);
        }
        // Small equations via schoolbook products (3×4 — tiny either way).
        let pk_left: ChainCom3 = matvec_any(antt_p, a_p, &z.sk);
        let mut t1pkp: ChainCom3 = [[0; NCOEFFS]; 3];
        for r in 0..3 {
            let cy: Poly = crate::ring::poly_mul_nwc_sparse(&c, &stmt.pk[r]);
            for k in 0..NCOEFFS {
                t1pkp[r][k] = crate::ring::sub_mod(pk_left[r][k], cy[k]);
            }
        }
        if digest3(&t1pkp) != t1d.pk {
            return Err(Error::VerificationFailed);
        }
        let n_left: ChainCom3 = matvec_any(antt_n, a_n, &z.sk);
        let mut t1np: ChainCom3 = [[0; NCOEFFS]; 3];
        for r in 0..3 {
            let cy: Poly = crate::ring::poly_mul_nwc_sparse(&c, &stmt.n[r]);
            for k in 0..NCOEFFS {
                t1np[r][k] = crate::ring::sub_mod(n_left[r][k], cy[k]);
            }
        }
        if digest3(&t1np) != t1d.n {
            return Err(Error::VerificationFailed);
        }
        // Response bounds (centered; decode already range-checks — defense).
        if !responses_ok_in(&z) {
            return Err(Error::VerificationFailed);
        }
    }
    Ok(())
}

/// Verify an output-note proof against `(matrices, statement, ctx)`.
///
/// # Errors
/// * [`Error::MalformedEncoding`] on version/coefficient/reserved failure.
/// * [`Error::VerificationFailed`] on any equation, bound, or challenge mismatch.
/// * [`Error::TranscriptError`] if `ctx` exceeds 2048 B.
pub fn verify_mixed_out(
    a: &MixedMatsOut,
    stmt: &MixedStmtOut,
    proof: &MixedProofOut,
    ctx: Option<&[u8]>,
) -> Result<()> {
    let pubs: MixedPubsOut = digest_mixed_out(a, stmt);
    let mut pkpad: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    for (dst, src) in pkpad.iter_mut().zip(stmt.recipient.iter()) {
        *dst = *src;
    }
    let link_pub: Commitment = crate::commit::commit(&a.a_pk, &pkpad);
    verify_mixed_out_inner(&pubs, &link_pub, stmt, proof, ctx)
}

/// [`verify_mixed_out`] with a precomputed [`PreparedMixedOut`].
///
/// Same contract; removes the per-call matrix hashing/transforms.
///
/// # Errors
/// Same contract as [`verify_mixed_out`].
pub fn verify_mixed_out_prepared(
    prep: &PreparedMixedOut,
    stmt: &MixedStmtOut,
    proof: &MixedProofOut,
    ctx: Option<&[u8]>,
) -> Result<()> {
    let pubs: MixedPubsOut = pubs_out_prepared(prep, stmt);
    let mut pkpad: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    for (dst, src) in pkpad.iter_mut().zip(stmt.recipient.iter()) {
        *dst = *src;
    }
    let link_pub: Commitment = crate::commit::commit_precomputed(&prep.antt_pk, &pkpad);
    verify_mixed_out_inner(&pubs, &link_pub, stmt, proof, ctx)
}

#[allow(clippy::large_stack_arrays)]
fn verify_mixed_out_inner(
    pubs: &MixedPubsOut,
    link_pub: &Commitment,
    stmt: &MixedStmtOut,
    proof: &MixedProofOut,
    ctx: Option<&[u8]>,
) -> Result<()> {
    if proof.version != MIXED_VERSION {
        return Err(Error::MalformedEncoding);
    }
    if let Some(c) = ctx {
        if c.len() > 2048 {
            return Err(Error::TranscriptError);
        }
    }
    let salt: [u8; 32] = check_mixed_framing(&proof.body, M_PACK_OUT, M_CHAL_OUT)?;
    for j in 0..TAU {
        let base: usize = j * M_ROUND_OUT;
        let (t1d, z): (T1DigestsOut, MixedWitnessOut) = decode_mixed_out_round(&proof.body, base)?;
        let u: u32 = crate::proof::decode_u32(
            &proof.body[M_PACK_OUT + (2 * j) * 4..M_PACK_OUT + (2 * j + 1) * 4],
        )?;
        let c_seed: [u8; 32] = round_challenge_mixed_out(pubs, &salt, j, &t1d, u, ctx)
            .map_err(|_| Error::VerificationFailed)?;
        let c: Poly = crate::prover::expand_challenge(&c_seed);
        // Sparse products (same rationale as the input leg).
        // Recompute + digest-check per equation (v7, as in `verify_mixed_in`).
        let az_cv: Commitment = crate::commit::commit_precomputed(&pubs.antt_v, &z.rv);
        let mut t1cvp: Commitment = [[0; NCOEFFS]; crate::params::N_ROWS];
        for r in 0..crate::params::N_ROWS {
            let cy: Poly = crate::ring::poly_mul_nwc_sparse(&c, &stmt.cv[r]);
            for k in 0..NCOEFFS {
                let lhs: u32 = crate::ring::add_mod(az_cv[r][k], z.a[k]);
                t1cvp[r][k] = crate::ring::sub_mod(lhs, cy[k]);
            }
        }
        if digest9(&t1cvp) != t1d.cv {
            return Err(Error::VerificationFailed);
        }
        let az_cm: Commitment = crate::commit::commit_precomputed(&pubs.antt_m, &z.rm);
        let mut t1cmp: Commitment = [[0; NCOEFFS]; crate::params::N_ROWS];
        for r in 0..crate::params::N_ROWS {
            let cy: Poly = crate::ring::poly_mul_nwc_sparse(&c, &stmt.cm[r]);
            let cyl: Poly = crate::ring::poly_mul_nwc_sparse(&c, &link_pub[r]);
            for k in 0..NCOEFFS {
                let mut lhs: u32 = crate::ring::add_mod(az_cm[r][k], z.a[k]);
                lhs = crate::ring::add_mod(lhs, cyl[k]);
                t1cmp[r][k] = crate::ring::sub_mod(lhs, cy[k]);
            }
        }
        if digest9(&t1cmp) != t1d.cm {
            return Err(Error::VerificationFailed);
        }
        if !responses_ok_out(&z) {
            return Err(Error::VerificationFailed);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Deterministic test samplers (XOF-driven; mirrors `sample_witness_for`).

/// XOF domain for mixed test samplers (distinct from `TAG_WITNESS`).
const TAG_MIXED_WITNESS: u8 = 0x79;

/// Ternary poly stream helper (shares one XOF stream across blocks).
struct TernaryStream {
    stream: [u8; 2048],
    pos: usize,
}

impl TernaryStream {
    fn next_poly(&mut self) -> Poly {
        let mut p: Poly = [0; NCOEFFS];
        for c in &mut p {
            let v: u8 = self.stream[self.pos % self.stream.len()] % 3;
            self.pos += 1;
            *c = match v {
                0 => 0,
                1 => 1,
                _ => Q - 1,
            };
        }
        p
    }
}

/// Sample a valid input-note witness + statement for tests.
///
/// `b` carries 20 random bits (rest zero); `sk`/`rv`/`rm` ternary;
/// `cv`/`cm`/`pk`/`n` computed honestly.
///
/// # Panics
/// Panics if the fixed XOF stream fails (unreachable sizes).
#[must_use]
pub fn sample_mixed_in_for(a: &MixedMatsIn, seed: &[u8; 32]) -> (MixedWitnessIn, MixedStmtIn) {
    let mut stream: [u8; 2048] = [0; 2048];
    xof_into(seed, TAG_MIXED_WITNESS, &mut stream).expect("fixed stream");
    let mut ts: TernaryStream = TernaryStream { stream, pos: 0 };
    let mut b: Poly = [0; NCOEFFS];
    for k in 0..M_AMOUNT_BITS {
        b[k] = u32::from(ts.stream[ts.pos % ts.stream.len()] % 2);
        ts.pos += 1;
    }
    let mut sk: [Poly; 4] = [[0; NCOEFFS]; 4];
    for p in &mut sk {
        *p = ts.next_poly();
    }
    let mut rv: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    for p in &mut rv {
        *p = ts.next_poly();
    }
    let mut rm: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    for p in &mut rm {
        *p = ts.next_poly();
    }
    let mut aval: Poly = [0; NCOEFFS];
    aval[0] = amount_scalar(&b);
    let w: MixedWitnessIn = MixedWitnessIn {
        b,
        a: aval,
        sk,
        rv,
        rm,
    };
    let cv: Commitment = {
        let mut c: Commitment = crate::commit::commit(&a.a_v, &rv);
        for poly in &mut c {
            *poly = poly_add(poly, &aval);
        }
        c
    };
    let pk: ChainCom3 = matvec_small(&a.a_p, &sk);
    let mut pkpad: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    for (dst, src) in pkpad.iter_mut().zip(pk.iter()) {
        *dst = *src;
    }
    let mut cm: Commitment = crate::commit::commit(&a.a_m, &rm);
    for poly in &mut cm {
        *poly = poly_add(poly, &aval);
    }
    let link: Commitment = crate::commit::commit(&a.a_pk, &pkpad);
    for r in 0..crate::params::N_ROWS {
        cm[r] = poly_add(&cm[r], &link[r]);
    }
    let n: ChainCom3 = matvec_small(&a.a_n, &sk);
    debug_assert!(check_relation_mixed_in(
        a,
        &w,
        &MixedStmtIn { cv, cm, pk, n }
    ));
    (w, MixedStmtIn { cv, cm, pk, n })
}

/// Sample a valid output-note witness + statement for tests.
///
/// # Panics
/// Panics if the fixed XOF stream fails (unreachable sizes).
#[must_use]
pub fn sample_mixed_out_for(
    a: &MixedMatsOut,
    recipient: &ChainCom3,
    seed: &[u8; 32],
) -> (MixedWitnessOut, MixedStmtOut) {
    let mut stream: [u8; 2048] = [0; 2048];
    xof_into(seed, TAG_MIXED_WITNESS, &mut stream).expect("fixed stream");
    let mut ts: TernaryStream = TernaryStream { stream, pos: 0 };
    let mut b: Poly = [0; NCOEFFS];
    for k in 0..M_AMOUNT_BITS {
        b[k] = u32::from(ts.stream[ts.pos % ts.stream.len()] % 2);
        ts.pos += 1;
    }
    let mut rv: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    for p in &mut rv {
        *p = ts.next_poly();
    }
    let mut rm: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    for p in &mut rm {
        *p = ts.next_poly();
    }
    let mut aval: Poly = [0; NCOEFFS];
    aval[0] = amount_scalar(&b);
    let w: MixedWitnessOut = MixedWitnessOut { b, a: aval, rv, rm };
    let mut cv: Commitment = crate::commit::commit(&a.a_v, &rv);
    for poly in &mut cv {
        *poly = poly_add(poly, &aval);
    }
    let mut pkpad: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    for (dst, src) in pkpad.iter_mut().zip(recipient.iter()) {
        *dst = *src;
    }
    let mut cm: Commitment = crate::commit::commit(&a.a_m, &rm);
    for poly in &mut cm {
        *poly = poly_add(poly, &aval);
    }
    let link: Commitment = crate::commit::commit(&a.a_pk, &pkpad);
    for r in 0..crate::params::N_ROWS {
        cm[r] = poly_add(&cm[r], &link[r]);
    }
    let stmt: MixedStmtOut = MixedStmtOut {
        cv,
        cm,
        recipient: *recipient,
    };
    debug_assert!(check_relation_mixed_out(a, &w, &stmt));
    (w, stmt)
}

#[cfg(test)]
#[allow(clippy::missing_panics_doc)]
mod tests {
    use super::{
        amount_scalar, check_bits, check_relation_mixed_in, check_relation_mixed_out, matvec_small,
        sample_mixed_in_for, sample_mixed_out_for, ChainCom3, MixedMatsIn, MixedMatsOut,
        MixedStmtIn, MixedStmtOut, MixedWitnessIn, MixedWitnessOut,
    };
    use crate::params::Q;
    use crate::ring::{Poly, NCOEFFS};

    fn test_mats_in() -> MixedMatsIn {
        let a_v = crate::commit::derive_matrix(&[11; 32]).expect("matrix");
        MixedMatsIn {
            a_v,
            a_m: crate::commit::derive_matrix(&[12; 32]).expect("matrix"),
            a_pk: crate::commit::derive_matrix(&[13; 32]).expect("matrix"),
            a_p: submat34(&[14; 32]),
            a_n: submat34(&[15; 32]),
        }
    }

    fn submat34(seed: &[u8; 32]) -> super::ChainMat34 {
        let full = crate::commit::derive_matrix(seed).expect("matrix");
        let mut out: super::ChainMat34 = [[[0; NCOEFFS]; 4]; 3];
        for (r, row) in out.iter_mut().enumerate() {
            for (c, poly) in row.iter_mut().enumerate() {
                *poly = full[r][c];
            }
        }
        out
    }

    #[test]
    fn matvec_small_linear() {
        let m = submat34(&[1; 32]);
        let mut x: [Poly; 4] = [[0; NCOEFFS]; 4];
        let mut y: [Poly; 4] = [[0; NCOEFFS]; 4];
        x[0][0] = 1;
        x[1][5] = Q - 1;
        y[2][3] = 7;
        let (mx, my): (ChainCom3, ChainCom3) = (matvec_small(&m, &x), matvec_small(&m, &y));
        let mut s: [Poly; 4] = [[0; NCOEFFS]; 4];
        for i in 0..4 {
            for k in 0..NCOEFFS {
                s[i][k] = (x[i][k] + y[i][k]) % Q;
            }
        }
        let ms: ChainCom3 = matvec_small(&m, &s);
        for r in 0..3 {
            for k in 0..NCOEFFS {
                assert_eq!((mx[r][k] + my[r][k]) % Q, ms[r][k]);
            }
        }
    }

    #[test]
    fn amount_scalar_spot() {
        let mut b: Poly = [0; NCOEFFS];
        b[0] = 1;
        b[3] = 1;
        b[19] = 1;
        assert_eq!(amount_scalar(&b), 1 + 8 + (1 << 19));
        assert_eq!(amount_scalar(&[0; NCOEFFS]), 0);
    }

    /// WS3.6: witness `Debug` impls redact (a derived dump would leak
    /// secrets into logs; the crate lint forces an impl, so it must be
    /// this one — pinned here, gated by `tools/api_gate.py`).
    #[test]
    fn witness_debug_redacts() {
        let a: MixedMatsIn = test_mats_in();
        let (w, s): (MixedWitnessIn, MixedStmtIn) = sample_mixed_in_for(&a, &[1; 32]);
        assert_eq!(std::format!("{w:?}"), "MixedWitnessIn(<redacted>)");
        let ao: MixedMatsOut = MixedMatsOut {
            a_v: a.a_v,
            a_m: a.a_m,
            a_pk: a.a_pk,
        };
        let (wo, _): (MixedWitnessOut, MixedStmtOut) = sample_mixed_out_for(&ao, &s.pk, &[3; 32]);
        assert_eq!(std::format!("{wo:?}"), "MixedWitnessOut(<redacted>)");
    }

    #[test]
    fn check_bits_edges() {
        assert!(check_bits(&[0; NCOEFFS]));
        let mut ones: Poly = [0; NCOEFFS];
        ones[0] = 1;
        ones[19] = 1;
        assert!(check_bits(&ones));
        let mut high: Poly = [0; NCOEFFS];
        high[63] = 1;
        assert!(!check_bits(&high));
        let mut neg: Poly = [0; NCOEFFS];
        neg[5] = Q - 1;
        assert!(!check_bits(&neg));
    }

    #[test]
    fn sampler_valid_and_refusals() {
        let a: MixedMatsIn = test_mats_in();
        let (w, s): (MixedWitnessIn, MixedStmtIn) = sample_mixed_in_for(&a, &[21; 32]);
        assert!(check_relation_mixed_in(&a, &w, &s));
        // Break the binary equation with a −1 (linear part recomputed).
        let mut wb: MixedWitnessIn = w.clone();
        wb.b[0] = Q - 1;
        assert!(!check_bits(&wb.b));
        // Break an equation (wrong cv).
        let mut sbad: MixedStmtIn = s.clone();
        sbad.cv[0][0] = (sbad.cv[0][0] + 1) % Q;
        assert!(!check_relation_mixed_in(&a, &w, &sbad));
        // Output sampler + refusal.
        let ao: MixedMatsOut = MixedMatsOut {
            a_v: a.a_v,
            a_m: a.a_m,
            a_pk: a.a_pk,
        };
        let (wo, so): (super::MixedWitnessOut, MixedStmtOut) =
            sample_mixed_out_for(&ao, &s.pk, &[22; 32]);
        assert!(check_relation_mixed_out(&ao, &wo, &so));
        let mut so2: MixedStmtOut = so;
        so2.cm[1][1] = (so2.cm[1][1] + 1) % Q;
        assert!(!check_relation_mixed_out(&ao, &wo, &so2));
    }
}

// ---------------------------------------------------------------------------
// Kani harnesses (`cargo kani --harness <name>`; `cfg(kani)` only, the
// library stays zero-dependency). Formal pins for the `R_mixed` amount
// machinery (see `0l0_chain/rmixed.md`).

/// Kani pins for the extraction-critical amount bounds.
#[cfg(kani)]
mod kani_harness {
    use super::{check_amount_block, check_bits, Poly, M_AMOUNT_BITS, M_RESP_A, Q};
    use crate::prover::{centered, response_ok_n};
    use crate::ring::NCOEFFS;

    /// `check_amount_block` accepts exactly `a[0] < 2^20` with rest zero.
    #[kani::proof]
    #[kani::unwind(70)]
    fn h_amount_block_exact() {
        let a: Poly = kani::any();
        for c in &a {
            kani::assume(*c < Q);
        }
        let mut expected: bool = a[0] < (1 << 20);
        for c in &a[1..] {
            expected = expected && *c == 0;
        }
        assert_eq!(check_amount_block(&a), expected);
    }

    /// `check_bits` accepts exactly centered-binary low bits plus a
    /// literal-zero tail (pins the sum-of-squares binary formulation).
    #[kani::proof]
    #[kani::unwind(70)]
    fn h_bits_exact() {
        let b: Poly = kani::any();
        for c in &b {
            kani::assume(*c < Q);
        }
        let mut expected: bool = true;
        for k in 0..NCOEFFS {
            if k < M_AMOUNT_BITS {
                let v: i64 = centered(b[k]);
                expected = expected && (v == 0 || v == 1);
            } else {
                expected = expected && b[k] == 0;
            }
        }
        assert_eq!(check_bits(&b), expected);
    }

    /// `response_ok_n` on the amount block accepts exactly the `M_RESP_A`
    /// centered bound (the extraction-critical response bound).
    #[kani::proof]
    #[kani::unwind(70)]
    fn h_amount_response_exact() {
        let a: Poly = kani::any();
        for c in &a {
            kani::assume(*c < Q);
        }
        let bound: i64 = M_RESP_A as i64;
        let mut expected: bool = true;
        for c in &a {
            let v: i64 = centered(*c);
            expected = expected && v >= -bound && v <= bound;
        }
        assert_eq!(response_ok_n(&[a], bound), expected);
    }
}
