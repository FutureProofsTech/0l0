// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! v9 mixed notes: 20×20 MLWE commitments with per-equation noise.
//!
//! Relations (all mod q):
//! - input: `cv = A_v·rv + a·1 + e_v`,
//!   `cm = A_m·rm + a·1 + A_pk·pk + e_m`,
//!   `pk = A_p·sk + e_pk`, `n = A_n·sk + e_n`,
//!   `b` binary (20 bits), `a = Σ 2^k b_k`,
//!   `sk,rv,rm` ternary, noises `[-5,5]`.
//! - output: same first two equations with public `recipient` (no key).
//!
//! Proofs are single-round digest-bound responses (25-bit packing).
//! Small secret blocks use the bounded `±2^24` v9 masks; the amount block
//! uses a full-field uniform mask (`[0,q)`, canonical 25-bit words), so
//! its response is independent of the 20-bit amount. Wire: input
//! 28,361 B; output 16,297 B.
//!
//! **O-RANGE (open):** the wire carries responses for `a` but not for
//! the bit block `b`; verification does not prove `b` is binary or that
//! `a = Σ2^k b_k`. The honest relation check enforces both, but a
//! malicious prover is not yet bound by them. v9 mixed must not be used
//! for value-bearing notes until Path A (or B1) lands and re-adds the
//! bit block with a checked predicate.

use alloc::boxed::Box;

use crate::error::{Error, Result};
use crate::hash::{hash, xof_into};
use crate::params_v9::{
    BETA_V9, MASK_BOUND_V9, M_COLS_V9, NOISE_ETA_V9, N_ROWS_V9, PROOF_VERSION_V9, Q_V9,
    RESP_BOUND_V9,
};
use crate::transcript::{Transcript, TAG_BLIND};
use crate::v9::commit::{
    add_noise, commit_precomputed, derive_matrix, twisted_ntt_matrix, Commitment, MatrixA,
    MatrixNtt, N,
};
use crate::v9::proof::{
    pack_full_slice, pack_slice, unpack_full_slice, unpack_slice, Z_POLY_BYTES,
};
use crate::v9::ring::{
    add_mod, centered, expand_challenge, poly_mul_sparse, sub_mod, Poly, NCOEFFS, Q,
};

const TAG_PROJ: u8 = 0x50;
const TAG_MIXED_WITNESS: u8 = 0x79;
const SAMPLING_RETRIES: u8 = 8;

/// Block widths in the input proof (order: a, sk, rv, rm, ev, em, epk, en).
const IN_BLOCKS: [usize; 8] = [1, 20, 20, 20, 20, 20, 20, 20];
/// Output blocks (a, rv, rm, ev, em).
const OUT_BLOCKS: [usize; 5] = [1, 20, 20, 20, 20];

/// Digest bytes per input equation (cv, cm, pk, n).
const DIG_IN: usize = 128;
/// Digest bytes per output equation (cv, cm).
const DIG_OUT: usize = 64;
/// Input body bytes.
pub const M_IN_BYTES: usize = 1 + DIG_IN + 141 * Z_POLY_BYTES + 32;
/// Output body bytes.
pub const M_OUT_BYTES: usize = 1 + DIG_OUT + 81 * Z_POLY_BYTES + 32;

const _: () = assert!(M_IN_BYTES == 28_361);
const _: () = assert!(M_OUT_BYTES == 16_297);

/// Input-wire offsets (body-relative).
const IN_OFF: [usize; 9] = [
    DIG_IN,
    DIG_IN + Z_POLY_BYTES,
    DIG_IN + 21 * Z_POLY_BYTES,
    DIG_IN + 41 * Z_POLY_BYTES,
    DIG_IN + 61 * Z_POLY_BYTES,
    DIG_IN + 81 * Z_POLY_BYTES,
    DIG_IN + 101 * Z_POLY_BYTES,
    DIG_IN + 121 * Z_POLY_BYTES,
    DIG_IN + 141 * Z_POLY_BYTES,
];
/// Output-wire offsets.
const OUT_OFF: [usize; 6] = [
    DIG_OUT,
    DIG_OUT + Z_POLY_BYTES,
    DIG_OUT + 21 * Z_POLY_BYTES,
    DIG_OUT + 41 * Z_POLY_BYTES,
    DIG_OUT + 61 * Z_POLY_BYTES,
    DIG_OUT + 81 * Z_POLY_BYTES,
];

#[inline]
fn put_bytes(dst: &mut [u8], range: core::ops::Range<usize>, src: &[u8]) {
    if let Some(slot) = dst.get_mut(range) {
        if slot.len() == src.len() {
            slot.copy_from_slice(src);
        }
    }
}

#[inline]
fn put_u8(dst: &mut [u8], index: usize, value: u8) {
    if let Some(slot) = dst.get_mut(index) {
        *slot = value;
    }
}

#[inline]
fn read4(src: &[u8], offset: usize) -> [u8; 4] {
    src.get(offset..offset + 4)
        .and_then(|raw| <[u8; 4]>::try_from(raw).ok())
        .unwrap_or([0; 4])
}

#[inline]
fn read32(src: &[u8], offset: usize) -> [u8; 32] {
    src.get(offset..offset + 32)
        .and_then(|raw| <[u8; 32]>::try_from(raw).ok())
        .unwrap_or([0; 32])
}

#[inline]
fn poly_get(p: &Poly, index: usize) -> u32 {
    p.get(index).copied().unwrap_or(0)
}

#[inline]
fn poly_set(p: &mut Poly, index: usize, value: u32) {
    if let Some(slot) = p.get_mut(index) {
        *slot = value;
    }
}

#[inline]
fn off_pair(table: &[usize], index: usize) -> Result<(usize, usize)> {
    table
        .get(index)
        .copied()
        .zip(table.get(index + 1).copied())
        .ok_or(Error::MalformedEncoding)
}

#[inline]
fn u8_of(value: usize) -> u8 {
    u8::try_from(value).unwrap_or(0)
}

/// Chain matrices for input notes (square, invertible).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct MatsIn {
    /// Value-commitment matrix.
    pub av: Box<MatrixA>,
    /// Note-commitment matrix.
    pub am: Box<MatrixA>,
    /// Address-link matrix.
    pub apk: Box<MatrixA>,
    /// Address matrix.
    pub ap: Box<MatrixA>,
    /// Serial matrix.
    pub an: Box<MatrixA>,
}

impl MatsIn {
    /// Build from boxed matrices.
    #[must_use]
    #[inline]
    pub const fn from_boxed(
        av: Box<MatrixA>,
        am: Box<MatrixA>,
        apk: Box<MatrixA>,
        ap: Box<MatrixA>,
        an: Box<MatrixA>,
    ) -> Self {
        Self {
            av,
            am,
            apk,
            ap,
            an,
        }
    }
}

/// Chain matrices for output notes.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct MatsOut {
    /// Value-commitment matrix.
    pub av: Box<MatrixA>,
    /// Note-commitment matrix.
    pub am: Box<MatrixA>,
    /// Address-link matrix.
    pub apk: Box<MatrixA>,
}

impl MatsOut {
    /// Build from boxed matrices.
    #[must_use]
    #[inline]
    pub const fn from_boxed(av: Box<MatrixA>, am: Box<MatrixA>, apk: Box<MatrixA>) -> Self {
        Self { av, am, apk }
    }
}

/// Precomputed input matrices: NTT images + transcript digests + the
/// originals needed by the prover's relation check.
#[derive(Debug)]
pub struct PreparedIn {
    antt_av: Box<MatrixNtt>,
    antt_am: Box<MatrixNtt>,
    antt_apk: Box<MatrixNtt>,
    antt_ap: Box<MatrixNtt>,
    antt_an: Box<MatrixNtt>,
    md: [[u8; 32]; 5],
}

/// Precomputed output matrices.
#[derive(Debug)]
pub struct PreparedOut {
    antt_av: Box<MatrixNtt>,
    antt_am: Box<MatrixNtt>,
    antt_apk: Box<MatrixNtt>,
    md: [[u8; 32]; 3],
}

#[allow(dead_code)]
impl PreparedIn {
    pub(crate) const fn antt_v(&self) -> &MatrixNtt {
        &self.antt_av
    }
    pub(crate) const fn antt_m(&self) -> &MatrixNtt {
        &self.antt_am
    }
    pub(crate) const fn antt_pk(&self) -> &MatrixNtt {
        &self.antt_apk
    }
    pub(crate) const fn antt_p(&self) -> &MatrixNtt {
        &self.antt_ap
    }
    pub(crate) const fn antt_n(&self) -> &MatrixNtt {
        &self.antt_an
    }
    pub(crate) const fn md(&self) -> &[[u8; 32]; 5] {
        &self.md
    }
}

#[allow(dead_code)]
impl PreparedOut {
    pub(crate) const fn antt_v(&self) -> &MatrixNtt {
        &self.antt_av
    }
    pub(crate) const fn antt_m(&self) -> &MatrixNtt {
        &self.antt_am
    }
    pub(crate) const fn antt_pk(&self) -> &MatrixNtt {
        &self.antt_apk
    }
    pub(crate) const fn md(&self) -> &[[u8; 32]; 3] {
        &self.md
    }
}

/// Hoist matrix NTTs and digests for the input verifier/prover.
#[must_use]
#[allow(clippy::large_stack_frames)]
#[inline]
pub fn prepare_in(m: &MatsIn) -> PreparedIn {
    PreparedIn {
        antt_av: Box::new(twisted_ntt_matrix(&m.av)),
        antt_am: Box::new(twisted_ntt_matrix(&m.am)),
        antt_apk: Box::new(twisted_ntt_matrix(&m.apk)),
        antt_ap: Box::new(twisted_ntt_matrix(&m.ap)),
        antt_an: Box::new(twisted_ntt_matrix(&m.an)),
        md: mat_digests_in(m),
    }
}

/// Hoist matrix NTTs and digests for the output verifier/prover.
#[must_use]
#[allow(clippy::large_stack_frames)]
#[inline]
pub fn prepare_out(m: &MatsOut) -> PreparedOut {
    PreparedOut {
        antt_av: Box::new(twisted_ntt_matrix(&m.av)),
        antt_am: Box::new(twisted_ntt_matrix(&m.am)),
        antt_apk: Box::new(twisted_ntt_matrix(&m.apk)),
        md: mat_digests_out(m),
    }
}

fn sub_seed(seed: &[u8; 32], tag: u8) -> [u8; 32] {
    let mut pre: [u8; 33] = [0; 33];
    put_bytes(&mut pre, 0..32, seed);
    put_u8(&mut pre, 32, tag);
    hash(&pre)
}

/// Derive the five input matrices (deterministic, invertible).
///
/// # Errors
/// * Propagates matrix-derivation failure.
#[allow(clippy::large_stack_frames)]
#[inline]
pub fn derive_mats_in(seed: &[u8; 32]) -> Result<MatsIn> {
    Ok(MatsIn {
        av: Box::new(derive_matrix(&sub_seed(seed, 1))?),
        am: Box::new(derive_matrix(&sub_seed(seed, 2))?),
        apk: Box::new(derive_matrix(&sub_seed(seed, 3))?),
        ap: Box::new(derive_matrix(&sub_seed(seed, 4))?),
        an: Box::new(derive_matrix(&sub_seed(seed, 5))?),
    })
}

/// Derive the three output matrices.
///
/// # Errors
/// * Propagates matrix-derivation failure.
#[allow(clippy::large_stack_frames)]
#[inline]
pub fn derive_mats_out(seed: &[u8; 32]) -> Result<MatsOut> {
    Ok(MatsOut {
        av: Box::new(derive_matrix(&sub_seed(seed, 11))?),
        am: Box::new(derive_matrix(&sub_seed(seed, 12))?),
        apk: Box::new(derive_matrix(&sub_seed(seed, 13))?),
    })
}

/// Input-note witness blocks.
#[derive(Clone)]
#[non_exhaustive]
pub struct WitnessIn {
    /// Amount bits (first 20 coefficients binary, rest zero).
    pub b: Poly,
    /// Amount element (`a[0] = Σ 2^k b_k`, rest zero).
    pub a: Poly,
    /// Spending key (ternary).
    pub sk: [Poly; 20],
    /// Value randomness (ternary).
    pub rv: [Poly; 20],
    /// Note randomness (ternary).
    pub rm: [Poly; 20],
    /// Value noise (`[-5,5]`).
    pub ev: [Poly; 20],
    /// Note noise.
    pub em: [Poly; 20],
    /// Address noise.
    pub epk: [Poly; 20],
    /// Serial noise.
    pub en: [Poly; 20],
}

impl WitnessIn {
    /// Build from witness blocks.
    #[must_use]
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        b: Poly,
        a: Poly,
        sk: [Poly; 20],
        rv: [Poly; 20],
        rm: [Poly; 20],
        ev: [Poly; 20],
        em: [Poly; 20],
        epk: [Poly; 20],
        en: [Poly; 20],
    ) -> Self {
        Self {
            b,
            a,
            sk,
            rv,
            rm,
            ev,
            em,
            epk,
            en,
        }
    }
}

impl core::fmt::Debug for WitnessIn {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WitnessIn(<redacted>)")
    }
}

/// Output-note witness blocks.
#[derive(Clone)]
#[non_exhaustive]
pub struct WitnessOut {
    /// Amount bits.
    pub b: Poly,
    /// Amount element.
    pub a: Poly,
    /// Value randomness.
    pub rv: [Poly; 20],
    /// Note randomness.
    pub rm: [Poly; 20],
    /// Value noise.
    pub ev: [Poly; 20],
    /// Note noise.
    pub em: [Poly; 20],
}

impl WitnessOut {
    /// Build from witness blocks.
    #[must_use]
    #[inline]
    pub const fn new(
        b: Poly,
        a: Poly,
        rv: [Poly; 20],
        rm: [Poly; 20],
        ev: [Poly; 20],
        em: [Poly; 20],
    ) -> Self {
        Self {
            b,
            a,
            rv,
            rm,
            ev,
            em,
        }
    }
}

impl core::fmt::Debug for WitnessOut {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WitnessOut(<redacted>)")
    }
}

/// Input-note statement.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct StmtIn {
    /// Value commitment.
    pub cv: Commitment,
    /// Note commitment.
    pub cm: Commitment,
    /// Address.
    pub pk: Commitment,
    /// Nullifier.
    pub n: Commitment,
}

impl StmtIn {
    /// Build an input-note statement.
    #[must_use]
    #[inline]
    pub const fn new(cv: Commitment, cm: Commitment, pk: Commitment, n: Commitment) -> Self {
        Self { cv, cm, pk, n }
    }
}

/// Output-note statement.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct StmtOut {
    /// Value commitment.
    pub cv: Commitment,
    /// Note commitment.
    pub cm: Commitment,
    /// Recipient address.
    pub recipient: Commitment,
}

impl StmtOut {
    /// Build an output-note statement.
    #[must_use]
    #[inline]
    pub const fn new(cv: Commitment, cm: Commitment, recipient: Commitment) -> Self {
        Self { cv, cm, recipient }
    }
}

/// Input proof container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MixedProofIn {
    /// Version.
    pub version: u8,
    /// Body.
    pub body: [u8; M_IN_BYTES - 1],
}

impl MixedProofIn {
    /// Build from a version byte and body.
    #[must_use]
    #[inline]
    pub const fn new(version: u8, body: [u8; M_IN_BYTES - 1]) -> Self {
        Self { version, body }
    }
}

/// Output proof container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MixedProofOut {
    /// Version.
    pub version: u8,
    /// Body.
    pub body: [u8; M_OUT_BYTES - 1],
}

impl MixedProofOut {
    /// Build from a version byte and body.
    #[must_use]
    #[inline]
    pub const fn new(version: u8, body: [u8; M_OUT_BYTES - 1]) -> Self {
        Self { version, body }
    }
}

impl MixedProofIn {
    /// Serialize.
    #[must_use]
    #[allow(clippy::large_stack_arrays)]
    #[inline]
    pub fn to_bytes(&self) -> [u8; M_IN_BYTES] {
        let mut out: [u8; M_IN_BYTES] = [0; M_IN_BYTES];
        put_u8(&mut out, 0, self.version);
        put_bytes(&mut out, 1..M_IN_BYTES, &self.body);
        out
    }
    /// Parse.
    ///
    /// # Errors
    /// * [`Error::MalformedEncoding`] on length/version mismatch.
    #[allow(clippy::large_stack_arrays)]
    #[inline]
    pub fn from_slice(raw: &[u8]) -> Result<Self> {
        if raw.len() != M_IN_BYTES || raw.first().copied() != Some(PROOF_VERSION_V9) {
            return Err(Error::MalformedEncoding);
        }
        let mut body: [u8; M_IN_BYTES - 1] = [0; M_IN_BYTES - 1];
        let body_len: usize = body.len();
        put_bytes(&mut body, 0..body_len, raw.get(1..).unwrap_or(&[]));
        Ok(Self {
            version: raw.first().copied().unwrap_or(0),
            body,
        })
    }
}

impl MixedProofOut {
    /// Serialize.
    #[must_use]
    #[allow(clippy::large_stack_arrays)]
    #[inline]
    pub fn to_bytes(&self) -> [u8; M_OUT_BYTES] {
        let mut out: [u8; M_OUT_BYTES] = [0; M_OUT_BYTES];
        put_u8(&mut out, 0, self.version);
        put_bytes(&mut out, 1..M_OUT_BYTES, &self.body);
        out
    }
    /// Parse.
    ///
    /// # Errors
    /// * [`Error::MalformedEncoding`] on length/version mismatch.
    #[allow(clippy::large_stack_arrays)]
    #[inline]
    pub fn from_slice(raw: &[u8]) -> Result<Self> {
        if raw.len() != M_OUT_BYTES || raw.first().copied() != Some(PROOF_VERSION_V9) {
            return Err(Error::MalformedEncoding);
        }
        let mut body: [u8; M_OUT_BYTES - 1] = [0; M_OUT_BYTES - 1];
        let body_len: usize = body.len();
        put_bytes(&mut body, 0..body_len, raw.get(1..).unwrap_or(&[]));
        Ok(Self {
            version: raw.first().copied().unwrap_or(0),
            body,
        })
    }
}

// ---------------------------------------------------------------------------
// Helpers

pub(crate) fn add_broadcast(c: &Commitment, a: &Poly) -> Commitment {
    let mut out: Commitment = [[0; NCOEFFS]; N];
    for (o, row) in out.iter_mut().zip(c.iter()) {
        for ((ov, cv), av) in o.iter_mut().zip(row.iter()).zip(a.iter()) {
            *ov = add_mod(*cv, *av);
        }
    }
    out
}

pub(crate) fn sub_commit(a: &Commitment, b: &Commitment) -> Commitment {
    let mut out: Commitment = [[0; NCOEFFS]; N];
    for (o, (ap, bp)) in out.iter_mut().zip(a.iter().zip(b.iter())) {
        for ((ov, av), bv) in o.iter_mut().zip(ap.iter()).zip(bp.iter()) {
            *ov = sub_mod(*av, *bv);
        }
    }
    out
}

pub(crate) fn mul_commit_sparse(c: &Poly, y: &Commitment) -> Commitment {
    let mut out: Commitment = [[0; NCOEFFS]; N];
    for (o, p) in out.iter_mut().zip(y.iter()) {
        *o = poly_mul_sparse(c, p);
    }
    out
}

pub(crate) fn commitment_bytes(c: &Commitment) -> [u8; N * NCOEFFS * 4] {
    crate::v9::prover::flat_commitment(c)
}

/// Bounded-response gate for the small secret blocks (the amount block
/// is full-field and therefore not included).
fn responses_ok(blocks: &[Poly]) -> bool {
    let bound: i64 = i64::from(RESP_BOUND_V9);
    let mut bad: u64 = 0;
    for poly in blocks {
        for c in poly {
            let v: i64 = centered(*c);
            bad |= u64::from(v < -bound) | u64::from(v > bound);
        }
    }
    bad == 0
}

fn check_bits_amount(b: &Poly, a: &Poly) -> bool {
    let mut sum: u64 = 0;
    for (k, c) in b.iter().enumerate() {
        let v: i64 = centered(*c);
        if k < 20 {
            if v != 0 && v != 1 {
                return false;
            }
            if v == 1 {
                sum += 1u64 << k;
            }
        } else if v != 0 {
            return false;
        }
    }
    let amount: i64 = centered(poly_get(a, 0));
    if amount < 0 || u64::try_from(amount).unwrap_or(u64::MAX) != sum {
        return false;
    }
    a.get(1..).unwrap_or(&[]).iter().all(|c| *c == 0)
}

fn noisy(ep: &[Poly]) -> bool {
    for poly in ep {
        for c in poly {
            let v: i64 = centered(*c);
            if v < -i64::from(NOISE_ETA_V9) || v > i64::from(NOISE_ETA_V9) {
                return false;
            }
        }
    }
    true
}

fn ternary(ps: &[Poly]) -> bool {
    for poly in ps {
        for c in poly {
            let v: i64 = centered(*c);
            if v < -i64::from(BETA_V9) || v > i64::from(BETA_V9) {
                return false;
            }
        }
    }
    true
}

/// Check the input-note relation.
#[must_use]
#[allow(clippy::large_stack_arrays)]
#[inline]
pub fn check_relation_in(m: &MatsIn, w: &WitnessIn, s: &StmtIn) -> bool {
    if !check_bits_amount(&w.b, &w.a)
        || !ternary(&w.sk)
        || !ternary(&w.rv)
        || !ternary(&w.rm)
        || !noisy(&w.ev)
        || !noisy(&w.em)
        || !noisy(&w.epk)
        || !noisy(&w.en)
    {
        return false;
    }
    let cv = add_noise(
        &add_broadcast(&crate::v9::commit::commit(&m.av, &w.rv), &w.a),
        &w.ev,
    );
    if cv != s.cv {
        return false;
    }
    let pk_rhs = add_noise(&crate::v9::commit::commit(&m.ap, &w.sk), &w.epk);
    if pk_rhs != s.pk {
        return false;
    }
    let n_rhs = add_noise(&crate::v9::commit::commit(&m.an, &w.sk), &w.en);
    if n_rhs != s.n {
        return false;
    }
    let link = crate::v9::commit::commit(&m.apk, &s.pk);
    let cm_eff = sub_commit(&s.cm, &link);
    let cm = add_noise(
        &add_broadcast(&crate::v9::commit::commit(&m.am, &w.rm), &w.a),
        &w.em,
    );
    cm == cm_eff
}

/// Check the input-note relation with hoisted matrices.
#[must_use]
#[allow(clippy::large_stack_arrays)]
#[inline]
pub fn check_relation_in_prepared(prep: &PreparedIn, w: &WitnessIn, s: &StmtIn) -> bool {
    if !check_bits_amount(&w.b, &w.a)
        || !ternary(&w.sk)
        || !ternary(&w.rv)
        || !ternary(&w.rm)
        || !noisy(&w.ev)
        || !noisy(&w.em)
        || !noisy(&w.epk)
        || !noisy(&w.en)
    {
        return false;
    }
    let cv = add_noise(
        &add_broadcast(&commit_precomputed(&prep.antt_av, &w.rv), &w.a),
        &w.ev,
    );
    if cv != s.cv {
        return false;
    }
    let pk_rhs = add_noise(&commit_precomputed(&prep.antt_ap, &w.sk), &w.epk);
    if pk_rhs != s.pk {
        return false;
    }
    let n_rhs = add_noise(&commit_precomputed(&prep.antt_an, &w.sk), &w.en);
    if n_rhs != s.n {
        return false;
    }
    let link = commit_precomputed(&prep.antt_apk, &s.pk);
    let cm_eff = sub_commit(&s.cm, &link);
    let cm = add_noise(
        &add_broadcast(&commit_precomputed(&prep.antt_am, &w.rm), &w.a),
        &w.em,
    );
    cm == cm_eff
}

/// Check the output-note relation with hoisted matrices.
#[must_use]
#[allow(clippy::large_stack_arrays)]
#[inline]
pub fn check_relation_out_prepared(prep: &PreparedOut, w: &WitnessOut, s: &StmtOut) -> bool {
    if !check_bits_amount(&w.b, &w.a)
        || !ternary(&w.rv)
        || !ternary(&w.rm)
        || !noisy(&w.ev)
        || !noisy(&w.em)
    {
        return false;
    }
    let cv = add_noise(
        &add_broadcast(&commit_precomputed(&prep.antt_av, &w.rv), &w.a),
        &w.ev,
    );
    if cv != s.cv {
        return false;
    }
    let link = commit_precomputed(&prep.antt_apk, &s.recipient);
    let cm_eff = sub_commit(&s.cm, &link);
    let cm = add_noise(
        &add_broadcast(&commit_precomputed(&prep.antt_am, &w.rm), &w.a),
        &w.em,
    );
    cm == cm_eff
}

/// Check the output-note relation.
#[must_use]
#[allow(clippy::large_stack_arrays)]
#[inline]
pub fn check_relation_out(m: &MatsOut, w: &WitnessOut, s: &StmtOut) -> bool {
    if !check_bits_amount(&w.b, &w.a)
        || !ternary(&w.rv)
        || !ternary(&w.rm)
        || !noisy(&w.ev)
        || !noisy(&w.em)
    {
        return false;
    }
    let cv = add_noise(
        &add_broadcast(&crate::v9::commit::commit(&m.av, &w.rv), &w.a),
        &w.ev,
    );
    if cv != s.cv {
        return false;
    }
    let link = crate::v9::commit::commit(&m.apk, &s.recipient);
    let cm_eff = sub_commit(&s.cm, &link);
    let cm = add_noise(
        &add_broadcast(&crate::v9::commit::commit(&m.am, &w.rm), &w.a),
        &w.em,
    );
    cm == cm_eff
}

fn params_block() -> [u8; 40] {
    let mut p: [u8; 40] = [0; 40];
    put_bytes(
        &mut p,
        0..8,
        &u64::try_from(crate::params_v9::D_V9)
            .unwrap_or(0)
            .to_le_bytes(),
    );
    put_bytes(&mut p, 8..12, &Q_V9.to_le_bytes());
    put_bytes(&mut p, 12..16, &BETA_V9.to_le_bytes());
    put_bytes(&mut p, 16..20, &NOISE_ETA_V9.to_le_bytes());
    put_bytes(&mut p, 20..24, &MASK_BOUND_V9.to_le_bytes());
    put_bytes(&mut p, 24..28, &RESP_BOUND_V9.to_le_bytes());
    put_u8(&mut p, 28, PROOF_VERSION_V9);
    put_u8(&mut p, 29, u8::try_from(N_ROWS_V9).unwrap_or(0));
    put_u8(&mut p, 30, u8::try_from(M_COLS_V9).unwrap_or(0));
    // Amount-response mode: 1 = full-field canonical words (perfect
    // hiding of the 20-bit amount), 0 reserved for the old bounded mode.
    put_u8(&mut p, 31, 1);
    p
}

/// Matrix digests for the transcript.
#[allow(clippy::large_stack_frames)]
fn mat_digests_in(m: &MatsIn) -> [[u8; 32]; 5] {
    [
        hash(&crate::v9::prover::flat_matrix(&m.av)),
        hash(&crate::v9::prover::flat_matrix(&m.am)),
        hash(&crate::v9::prover::flat_matrix(&m.apk)),
        hash(&crate::v9::prover::flat_matrix(&m.ap)),
        hash(&crate::v9::prover::flat_matrix(&m.an)),
    ]
}

#[allow(clippy::large_stack_frames)]
fn mat_digests_out(m: &MatsOut) -> [[u8; 32]; 3] {
    [
        hash(&crate::v9::prover::flat_matrix(&m.av)),
        hash(&crate::v9::prover::flat_matrix(&m.am)),
        hash(&crate::v9::prover::flat_matrix(&m.apk)),
    ]
}

#[allow(clippy::too_many_arguments)]
fn challenge_in(
    md: &[[u8; 32]; 5],
    s: &StmtIn,
    ctx: &[u8],
    salt: &[u8; 32],
    d: &[[u8; 32]; 4],
) -> Result<[u8; 32]> {
    let mut tr: Transcript = Transcript::new(b"sq-pq/v9/R*-mixed");
    tr.absorb(b"params", &params_block())?;
    for (i, x) in md.iter().enumerate() {
        tr.absorb(&[b'M', b'0'.wrapping_add(u8_of(i))], x)?;
    }
    tr.absorb(b"cv", &hash(&commitment_bytes(&s.cv)))?;
    tr.absorb(b"cm", &hash(&commitment_bytes(&s.cm)))?;
    tr.absorb(b"pk", &hash(&commitment_bytes(&s.pk)))?;
    tr.absorb(b"n", &hash(&commitment_bytes(&s.n)))?;
    tr.absorb(b"ctx", ctx)?;
    tr.absorb(b"salt", salt)?;
    let labels: [&[u8]; 4] = [b"t1cv", b"t1cm", b"t1pk", b"t1n"];
    for (label, digest) in labels.iter().zip(d.iter()) {
        tr.absorb(label, digest)?;
    }
    tr.challenge32(TAG_PROJ)
}

fn challenge_out(
    md: &[[u8; 32]; 3],
    s: &StmtOut,
    ctx: &[u8],
    salt: &[u8; 32],
    d: &[[u8; 32]; 2],
) -> Result<[u8; 32]> {
    let mut tr: Transcript = Transcript::new(b"sq-pq/v9/R*-mixed");
    tr.absorb(b"params", &params_block())?;
    for (i, x) in md.iter().enumerate() {
        tr.absorb(&[b'M', b'0'.wrapping_add(u8_of(i))], x)?;
    }
    tr.absorb(b"cv", &hash(&commitment_bytes(&s.cv)))?;
    tr.absorb(b"cm", &hash(&commitment_bytes(&s.cm)))?;
    tr.absorb(b"rc", &hash(&commitment_bytes(&s.recipient)))?;
    tr.absorb(b"ctx", ctx)?;
    tr.absorb(b"salt", salt)?;
    let labels: [&[u8]; 2] = [b"t1cv", b"t1cm"];
    for (label, digest) in labels.iter().zip(d.iter()) {
        tr.absorb(label, digest)?;
    }
    tr.challenge32(TAG_PROJ)
}

fn hedge_in(
    w: &WitnessIn,
    s: &StmtIn,
    md: &[[u8; 32]; 5],
    ctx: &[u8],
    salt: &[u8; 32],
    entropy: &[u8; 32],
) -> Result<[u8; 32]> {
    if entropy == &[0; 32] {
        return Err(Error::EntropyRequired);
    }
    let mut v: Vec<u8> = Vec::with_capacity(37_000);
    v.extend_from_slice(b"0l0-hedge-v9mix");
    let mut push = |p: &Poly| {
        for c in p {
            v.extend_from_slice(&c.to_le_bytes());
        }
    };
    push(&w.b);
    push(&w.a);
    for p in
        w.sk.iter()
            .chain(w.rv.iter())
            .chain(w.rm.iter())
            .chain(w.ev.iter())
            .chain(w.em.iter())
            .chain(w.epk.iter())
            .chain(w.en.iter())
    {
        push(p);
    }
    for x in md {
        v.extend_from_slice(x);
    }
    v.extend_from_slice(&hash(&commitment_bytes(&s.cv)));
    v.extend_from_slice(&hash(&commitment_bytes(&s.cm)));
    v.extend_from_slice(&hash(&commitment_bytes(&s.pk)));
    v.extend_from_slice(&hash(&commitment_bytes(&s.n)));
    v.extend_from_slice(&hash(ctx));
    v.extend_from_slice(salt);
    v.extend_from_slice(entropy);
    Ok(hash(&v))
}

fn hedge_out(
    w: &WitnessOut,
    s: &StmtOut,
    md: &[[u8; 32]; 3],
    ctx: &[u8],
    salt: &[u8; 32],
    entropy: &[u8; 32],
) -> Result<[u8; 32]> {
    if entropy == &[0; 32] {
        return Err(Error::EntropyRequired);
    }
    let mut v: Vec<u8> = Vec::with_capacity(21_500);
    v.extend_from_slice(b"0l0-hedge-v9mix");
    let mut push = |p: &Poly| {
        for c in p {
            v.extend_from_slice(&c.to_le_bytes());
        }
    };
    push(&w.b);
    push(&w.a);
    for p in
        w.rv.iter()
            .chain(w.rm.iter())
            .chain(w.ev.iter())
            .chain(w.em.iter())
    {
        push(p);
    }
    for x in md {
        v.extend_from_slice(x);
    }
    v.extend_from_slice(&hash(&commitment_bytes(&s.cv)));
    v.extend_from_slice(&hash(&commitment_bytes(&s.cm)));
    v.extend_from_slice(&hash(&commitment_bytes(&s.recipient)));
    v.extend_from_slice(&hash(ctx));
    v.extend_from_slice(salt);
    v.extend_from_slice(entropy);
    Ok(hash(&v))
}

/// Sample full-field polynomials (coefficients uniform in `[0, q)`).
pub(crate) fn sample_full<const NN: usize>(seed: &[u8; 32]) -> Result<[[u32; NCOEFFS]; NN]> {
    let rej: u64 = (u64::from(u32::MAX) / u64::from(Q)) * u64::from(Q);
    let mut out: [[u32; NCOEFFS]; NN] = [[0; NCOEFFS]; NN];
    for (idx, poly) in out.iter_mut().enumerate() {
        let mut input: [u8; 34] = [0; 34];
        input[..32].copy_from_slice(seed);
        input[32] = u8::try_from(idx).map_err(|_| Error::InvalidParams)?;
        let mut stream: [u8; 512] = [0; 512];
        xof_into(&input, TAG_BLIND, &mut stream)?;
        let mut cursor: usize = 0;
        for dst in poly.iter_mut() {
            loop {
                if cursor + 4 > stream.len() {
                    return Err(Error::SamplingExhausted);
                }
                let v: u32 = u32::from_le_bytes(read4(&stream, cursor));
                cursor += 4;
                if u64::from(v) < rej {
                    *dst = v % Q;
                    break;
                }
            }
        }
    }
    Ok(out)
}

fn mask_seed(base: &[u8; 32], block: u8) -> [u8; 32] {
    let mut pre: [u8; 33] = [0; 33];
    pre[..32].copy_from_slice(base);
    pre[32] = block;
    hash(&pre)
}

pub(crate) fn respond(c: &Poly, r: &[Poly], s: &[Poly]) -> Vec<Poly> {
    r.iter()
        .zip(s.iter())
        .map(|(rp, sp)| {
            let cs = poly_mul_sparse(c, sp);
            let mut z: Poly = [0; NCOEFFS];
            for ((dst, a), b) in z.iter_mut().zip(rp.iter()).zip(cs.iter()) {
                *dst = add_mod(*a, *b);
            }
            z
        })
        .collect()
}

/// Prove an input note.
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] / [`Error::SamplingExhausted`] /
///   [`Error::EntropyRequired`] / [`Error::TranscriptError`].
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn prove_in(
    m: &MatsIn,
    w: &WitnessIn,
    s: &StmtIn,
    salt: &[u8; 32],
    ctx: &[u8],
    entropy: &[u8; 32],
) -> Result<MixedProofIn> {
    prove_in_prepared(&prepare_in(m), w, s, salt, ctx, entropy)
}

/// Prove an input note with hoisted matrix data.
///
/// # Errors
/// Same contract as [`prove_in`].
#[allow(clippy::large_stack_arrays)]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
#[inline]
pub fn prove_in_prepared(
    prep: &PreparedIn,
    w: &WitnessIn,
    s: &StmtIn,
    salt: &[u8; 32],
    ctx: &[u8],
    entropy: &[u8; 32],
) -> Result<MixedProofIn> {
    if !check_relation_in_prepared(prep, w, s) {
        return Err(Error::UnsatisfiedRelation);
    }
    if ctx.len() > 2048 {
        return Err(Error::TranscriptError);
    }
    let antt_v = prep.antt_av.as_ref();
    let antt_m = prep.antt_am.as_ref();
    let antt_p = prep.antt_ap.as_ref();
    let antt_n = prep.antt_an.as_ref();
    let md = &prep.md;
    let base = hedge_in(w, s, md, ctx, salt, entropy)?;
    for attempt in 0..SAMPLING_RETRIES {
        let mut si: [u8; 33] = [0; 33];
        si[..32].copy_from_slice(&base);
        si[32] = attempt;
        let seed: [u8; 32] = hash(&si);
        let ra: [Poly; 1] = sample_full::<1>(&mask_seed(&seed, 2))?;
        let rsk: [Poly; 20] =
            crate::v9::prover::sample_masks::<20>(&mask_seed(&seed, 3), MASK_BOUND_V9)?;
        let rrv: [Poly; 20] =
            crate::v9::prover::sample_masks::<20>(&mask_seed(&seed, 4), MASK_BOUND_V9)?;
        let rrm: [Poly; 20] =
            crate::v9::prover::sample_masks::<20>(&mask_seed(&seed, 5), MASK_BOUND_V9)?;
        let rev: [Poly; 20] =
            crate::v9::prover::sample_masks::<20>(&mask_seed(&seed, 6), MASK_BOUND_V9)?;
        let rem: [Poly; 20] =
            crate::v9::prover::sample_masks::<20>(&mask_seed(&seed, 7), MASK_BOUND_V9)?;
        let repk: [Poly; 20] =
            crate::v9::prover::sample_masks::<20>(&mask_seed(&seed, 8), MASK_BOUND_V9)?;
        let ren: [Poly; 20] =
            crate::v9::prover::sample_masks::<20>(&mask_seed(&seed, 9), MASK_BOUND_V9)?;
        let value_c = add_noise(
            &add_broadcast(&commit_precomputed(antt_v, &rrv), &ra[0]),
            &rev,
        );
        let note_c = add_noise(
            &add_broadcast(&commit_precomputed(antt_m, &rrm), &ra[0]),
            &rem,
        );
        let key_c = add_noise(&commit_precomputed(antt_p, &rsk), &repk);
        let serial_c = add_noise(&commit_precomputed(antt_n, &rsk), &ren);
        let d = [
            hash(&commitment_bytes(&value_c)),
            hash(&commitment_bytes(&note_c)),
            hash(&commitment_bytes(&key_c)),
            hash(&commitment_bytes(&serial_c)),
        ];
        let c_seed = challenge_in(md, s, ctx, salt, &d)?;
        let c = expand_challenge(&c_seed);
        let za = respond(&c, &ra, core::slice::from_ref(&w.a));
        let zsk = respond(&c, &rsk, &w.sk);
        let zrv = respond(&c, &rrv, &w.rv);
        let zrm = respond(&c, &rrm, &w.rm);
        let zev = respond(&c, &rev, &w.ev);
        let zem = respond(&c, &rem, &w.em);
        let zepk = respond(&c, &repk, &w.epk);
        let zen = respond(&c, &ren, &w.en);
        let all: Vec<&Poly> = zsk
            .iter()
            .chain(zrv.iter())
            .chain(zrm.iter())
            .chain(zev.iter())
            .chain(zem.iter())
            .chain(zepk.iter())
            .chain(zen.iter())
            .collect();
        let flat: Vec<Poly> = all.iter().map(|p| **p).collect();
        if !responses_ok(&flat) {
            continue;
        }
        let mut body: [u8; M_IN_BYTES - 1] = [0; M_IN_BYTES - 1];
        for (slot, digest) in body.as_chunks_mut::<32>().0.iter_mut().zip(d.iter()) {
            slot.copy_from_slice(digest);
        }
        let blocks: [&[Poly]; 8] = [&za, &zsk, &zrv, &zrm, &zev, &zem, &zepk, &zen];
        for (i, b) in blocks.iter().enumerate() {
            let (start, end) = off_pair(&IN_OFF, i)?;
            let dst = body.get_mut(start..end).ok_or(Error::MalformedEncoding)?;
            if i == 0 {
                pack_full_slice(b, dst)?;
            } else {
                pack_slice(b, dst)?;
            }
        }
        put_bytes(
            &mut body,
            IN_OFF.get(8).copied().unwrap_or(0)..IN_OFF.get(8).copied().unwrap_or(0) + 32,
            salt,
        );
        return Ok(MixedProofIn {
            version: PROOF_VERSION_V9,
            body,
        });
    }
    Err(Error::SamplingExhausted)
}

/// Prove an output note.
///
/// # Errors
/// Same contract as [`prove_in`].
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn prove_out(
    m: &MatsOut,
    w: &WitnessOut,
    s: &StmtOut,
    salt: &[u8; 32],
    ctx: &[u8],
    entropy: &[u8; 32],
) -> Result<MixedProofOut> {
    prove_out_prepared(&prepare_out(m), w, s, salt, ctx, entropy)
}

/// Prove an output note with hoisted matrix data.
///
/// # Errors
/// Same contract as [`prove_out`].
#[allow(clippy::large_stack_arrays)]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
#[inline]
pub fn prove_out_prepared(
    prep: &PreparedOut,
    w: &WitnessOut,
    s: &StmtOut,
    salt: &[u8; 32],
    ctx: &[u8],
    entropy: &[u8; 32],
) -> Result<MixedProofOut> {
    if !check_relation_out_prepared(prep, w, s) {
        return Err(Error::UnsatisfiedRelation);
    }
    if ctx.len() > 2048 {
        return Err(Error::TranscriptError);
    }
    let antt_v = prep.antt_av.as_ref();
    let antt_m = prep.antt_am.as_ref();
    let md = &prep.md;
    let base = hedge_out(w, s, md, ctx, salt, entropy)?;
    for attempt in 0..SAMPLING_RETRIES {
        let mut si: [u8; 33] = [0; 33];
        si[..32].copy_from_slice(&base);
        si[32] = attempt;
        let seed: [u8; 32] = hash(&si);
        let ra: [Poly; 1] = sample_full::<1>(&mask_seed(&seed, 22))?;
        let rrv: [Poly; 20] =
            crate::v9::prover::sample_masks::<20>(&mask_seed(&seed, 23), MASK_BOUND_V9)?;
        let rrm: [Poly; 20] =
            crate::v9::prover::sample_masks::<20>(&mask_seed(&seed, 24), MASK_BOUND_V9)?;
        let rev: [Poly; 20] =
            crate::v9::prover::sample_masks::<20>(&mask_seed(&seed, 25), MASK_BOUND_V9)?;
        let rem: [Poly; 20] =
            crate::v9::prover::sample_masks::<20>(&mask_seed(&seed, 26), MASK_BOUND_V9)?;
        let value_c = add_noise(
            &add_broadcast(&commit_precomputed(antt_v, &rrv), &ra[0]),
            &rev,
        );
        let note_c = add_noise(
            &add_broadcast(&commit_precomputed(antt_m, &rrm), &ra[0]),
            &rem,
        );
        let d = [
            hash(&commitment_bytes(&value_c)),
            hash(&commitment_bytes(&note_c)),
        ];
        let c_seed = challenge_out(md, s, ctx, salt, &d)?;
        let c = expand_challenge(&c_seed);
        let za = respond(&c, &ra, core::slice::from_ref(&w.a));
        let zrv = respond(&c, &rrv, &w.rv);
        let zrm = respond(&c, &rrm, &w.rm);
        let zev = respond(&c, &rev, &w.ev);
        let zem = respond(&c, &rem, &w.em);
        let flat: Vec<Poly> = zrv
            .iter()
            .chain(zrm.iter())
            .chain(zev.iter())
            .chain(zem.iter())
            .copied()
            .collect();
        if !responses_ok(&flat) {
            continue;
        }
        let mut body: [u8; M_OUT_BYTES - 1] = [0; M_OUT_BYTES - 1];
        for (slot, digest) in body.as_chunks_mut::<32>().0.iter_mut().zip(d.iter()) {
            slot.copy_from_slice(digest);
        }
        let blocks: [&[Poly]; 5] = [&za, &zrv, &zrm, &zev, &zem];
        for (i, b) in blocks.iter().enumerate() {
            let (start, end) = off_pair(&OUT_OFF, i)?;
            let dst = body.get_mut(start..end).ok_or(Error::MalformedEncoding)?;
            if i == 0 {
                pack_full_slice(b, dst)?;
            } else {
                pack_slice(b, dst)?;
            }
        }
        put_bytes(
            &mut body,
            OUT_OFF.get(5).copied().unwrap_or(0)..OUT_OFF.get(5).copied().unwrap_or(0) + 32,
            salt,
        );
        return Ok(MixedProofOut {
            version: PROOF_VERSION_V9,
            body,
        });
    }
    Err(Error::SamplingExhausted)
}

/// Verify an input note.
///
/// # Errors
/// * [`Error::MalformedEncoding`] / [`Error::VerificationFailed`] /
///   [`Error::TranscriptError`].
#[inline]
pub fn verify_in(m: &MatsIn, s: &StmtIn, p: &MixedProofIn, ctx: &[u8]) -> Result<()> {
    verify_in_prepared(&prepare_in(m), s, p, ctx)
}

/// Verify an input note with hoisted matrix data.
///
/// # Errors
/// Same contract as [`verify_in`].
#[allow(clippy::large_stack_arrays)]
#[allow(clippy::too_many_lines)]
#[allow(clippy::many_single_char_names)]
#[inline]
pub fn verify_in_prepared(
    prep: &PreparedIn,
    s: &StmtIn,
    p: &MixedProofIn,
    ctx: &[u8],
) -> Result<()> {
    if p.version != PROOF_VERSION_V9 {
        return Err(Error::MalformedEncoding);
    }
    if ctx.len() > 2048 {
        return Err(Error::TranscriptError);
    }
    let mut d: [[u8; 32]; 4] = [[0; 32]; 4];
    for (i, slot) in d.iter_mut().enumerate() {
        *slot = read32(&p.body, i * 32);
    }
    let salt: [u8; 32] = read32(&p.body, IN_OFF.get(8).copied().unwrap_or(0));
    let mut z: Vec<Poly> = vec![[0; NCOEFFS]; 141];
    let mut at: usize = 0;
    for i in 0..8 {
        let n: usize = IN_BLOCKS.get(i).copied().ok_or(Error::MalformedEncoding)?;
        let (start, end) = off_pair(&IN_OFF, i)?;
        let src = p.body.get(start..end).ok_or(Error::MalformedEncoding)?;
        let dst = z.get_mut(at..at + n).ok_or(Error::MalformedEncoding)?;
        if i == 0 {
            unpack_full_slice(src, dst)?;
        } else {
            unpack_slice(src, dst)?;
        }
        at += n;
    }
    let za = z.get(0..1).ok_or(Error::MalformedEncoding)?;
    let zsk = z.get(1..21).ok_or(Error::MalformedEncoding)?;
    let zrv = z.get(21..41).ok_or(Error::MalformedEncoding)?;
    let zrm = z.get(41..61).ok_or(Error::MalformedEncoding)?;
    let zev = z.get(61..81).ok_or(Error::MalformedEncoding)?;
    let zem = z.get(81..101).ok_or(Error::MalformedEncoding)?;
    let zepk = z.get(101..121).ok_or(Error::MalformedEncoding)?;
    let zen = z.get(121..141).ok_or(Error::MalformedEncoding)?;
    let antt_v = prep.antt_av.as_ref();
    let antt_m = prep.antt_am.as_ref();
    let antt_pk = prep.antt_apk.as_ref();
    let antt_p = prep.antt_ap.as_ref();
    let antt_n = prep.antt_an.as_ref();
    let md = &prep.md;
    let c_seed = challenge_in(md, s, ctx, &salt, &d)?;
    let c = expand_challenge(&c_seed);
    let to_arr =
        |s: &[Poly]| -> Result<[Poly; 20]> { s.try_into().map_err(|_| Error::MalformedEncoding) };
    let cvp = {
        let mut t = commit_precomputed(antt_v, &to_arr(zrv)?);
        let za0 = za.first().copied().ok_or(Error::MalformedEncoding)?;
        t = add_broadcast(&t, &za0);
        add_noise(&t, &to_arr(zev)?)
    };
    let cm_eff = sub_commit(&s.cm, &commit_precomputed(antt_pk, &s.pk));
    let cmp = {
        let mut t = commit_precomputed(antt_m, &to_arr(zrm)?);
        let za0 = za.first().copied().ok_or(Error::MalformedEncoding)?;
        t = add_broadcast(&t, &za0);
        add_noise(&t, &to_arr(zem)?)
    };
    let pkp = add_noise(&commit_precomputed(antt_p, &to_arr(zsk)?), &to_arr(zepk)?);
    let np = add_noise(&commit_precomputed(antt_n, &to_arr(zsk)?), &to_arr(zen)?);
    let recomputed = [
        sub_commit(&cvp, &mul_commit_sparse(&c, &s.cv)),
        sub_commit(&cmp, &mul_commit_sparse(&c, &cm_eff)),
        sub_commit(&pkp, &mul_commit_sparse(&c, &s.pk)),
        sub_commit(&np, &mul_commit_sparse(&c, &s.n)),
    ];
    for (value, digest) in recomputed.iter().zip(d.iter()) {
        if hash(&commitment_bytes(value)) != *digest {
            return Err(Error::VerificationFailed);
        }
    }
    Ok(())
}

/// Verify an output note.
///
/// # Errors
/// Same contract as [`verify_in`].
#[inline]
pub fn verify_out(m: &MatsOut, s: &StmtOut, p: &MixedProofOut, ctx: &[u8]) -> Result<()> {
    verify_out_prepared(&prepare_out(m), s, p, ctx)
}

/// Verify an output note with hoisted matrix data.
///
/// # Errors
/// Same contract as [`verify_out`].
#[allow(clippy::large_stack_arrays)]
#[allow(clippy::too_many_lines)]
#[allow(clippy::many_single_char_names)]
#[inline]
pub fn verify_out_prepared(
    prep: &PreparedOut,
    s: &StmtOut,
    p: &MixedProofOut,
    ctx: &[u8],
) -> Result<()> {
    if p.version != PROOF_VERSION_V9 {
        return Err(Error::MalformedEncoding);
    }
    if ctx.len() > 2048 {
        return Err(Error::TranscriptError);
    }
    let mut d: [[u8; 32]; 2] = [[0; 32]; 2];
    for (i, slot) in d.iter_mut().enumerate() {
        *slot = read32(&p.body, i * 32);
    }
    let salt: [u8; 32] = read32(&p.body, OUT_OFF.get(5).copied().unwrap_or(0));
    let mut z: Vec<Poly> = vec![[0; NCOEFFS]; 81];
    let mut at: usize = 0;
    for i in 0..5 {
        let n: usize = OUT_BLOCKS.get(i).copied().ok_or(Error::MalformedEncoding)?;
        let (start, end) = off_pair(&OUT_OFF, i)?;
        let src = p.body.get(start..end).ok_or(Error::MalformedEncoding)?;
        let dst = z.get_mut(at..at + n).ok_or(Error::MalformedEncoding)?;
        if i == 0 {
            unpack_full_slice(src, dst)?;
        } else {
            unpack_slice(src, dst)?;
        }
        at += n;
    }
    let za = z.get(0..1).ok_or(Error::MalformedEncoding)?;
    let zrv = z.get(1..21).ok_or(Error::MalformedEncoding)?;
    let zrm = z.get(21..41).ok_or(Error::MalformedEncoding)?;
    let zev = z.get(41..61).ok_or(Error::MalformedEncoding)?;
    let zem = z.get(61..81).ok_or(Error::MalformedEncoding)?;
    let antt_v = prep.antt_av.as_ref();
    let antt_m = prep.antt_am.as_ref();
    let antt_pk = prep.antt_apk.as_ref();
    let md = &prep.md;
    let c_seed = challenge_out(md, s, ctx, &salt, &d)?;
    let c = expand_challenge(&c_seed);
    let to_arr =
        |s: &[Poly]| -> Result<[Poly; 20]> { s.try_into().map_err(|_| Error::MalformedEncoding) };
    let cvp = {
        let mut t = commit_precomputed(antt_v, &to_arr(zrv)?);
        let za0 = za.first().copied().ok_or(Error::MalformedEncoding)?;
        t = add_broadcast(&t, &za0);
        add_noise(&t, &to_arr(zev)?)
    };
    let cm_eff = sub_commit(&s.cm, &commit_precomputed(antt_pk, &s.recipient));
    let cmp = {
        let mut t = commit_precomputed(antt_m, &to_arr(zrm)?);
        let za0 = za.first().copied().ok_or(Error::MalformedEncoding)?;
        t = add_broadcast(&t, &za0);
        add_noise(&t, &to_arr(zem)?)
    };
    let recomputed = [
        sub_commit(&cvp, &mul_commit_sparse(&c, &s.cv)),
        sub_commit(&cmp, &mul_commit_sparse(&c, &cm_eff)),
    ];
    for (value, digest) in recomputed.iter().zip(d.iter()) {
        if hash(&commitment_bytes(value)) != *digest {
            return Err(Error::VerificationFailed);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Deterministic test samplers.

fn ternary_blocks(seed: &[u8; 32], domain: u8) -> [Poly; 20] {
    let mut input: [u8; 34] = [0; 34];
    put_bytes(&mut input, 0..32, seed);
    put_u8(&mut input, 32, domain);
    let mut stream: [u8; 2048] = [0; 2048];
    let mut out: [Poly; 20] = [[0; NCOEFFS]; 20];
    if xof_into(&input, TAG_MIXED_WITNESS, &mut stream).is_err() {
        return out;
    }
    let mut pos: usize = 0;
    for poly in &mut out {
        for c in poly.iter_mut() {
            *c = match stream.get(pos % stream.len()).copied().unwrap_or(0) % 3 {
                0 => 0,
                1 => 1,
                _ => Q - 1,
            };
            pos += 1;
        }
    }
    out
}

fn bits_and_amount(seed: &[u8; 32]) -> (Poly, Poly) {
    let mut input: [u8; 34] = [0; 34];
    put_bytes(&mut input, 0..32, seed);
    put_u8(&mut input, 32, 0xB0);
    let mut stream: [u8; 2048] = [0; 2048];
    let mut b: Poly = [0; NCOEFFS];
    let mut a: Poly = [0; NCOEFFS];
    if xof_into(&input, TAG_MIXED_WITNESS, &mut stream).is_err() {
        return (b, a);
    }
    let mut amount: u64 = 0;
    for k in 0..20 {
        let bit: u32 = u32::from(stream.get(k).copied().unwrap_or(0) & 1);
        poly_set(&mut b, k, bit);
        if bit == 1 {
            amount += 1u64 << k;
        }
    }
    poly_set(&mut a, 0, u32::try_from(amount).unwrap_or(0));
    (b, a)
}

/// Deterministic input witness + statement for tests.
///
/// # Panics
/// Panics only if fixed XOF streams fail (unreachable sizes).
#[must_use]
#[inline]
#[allow(clippy::large_stack_arrays)]
pub fn sample_in_for(m: &MatsIn, seed: &[u8; 32]) -> (WitnessIn, StmtIn) {
    let (b, a) = bits_and_amount(seed);
    let sk: [Poly; 20] = ternary_blocks(seed, 0xB1);
    let rv: [Poly; 20] = ternary_blocks(seed, 0xB2);
    let rm: [Poly; 20] = ternary_blocks(seed, 0xB3);
    let mut ev: [Poly; 20] = [[0; NCOEFFS]; 20];
    let mut em: [Poly; 20] = [[0; NCOEFFS]; 20];
    let mut epk: [Poly; 20] = [[0; NCOEFFS]; 20];
    let mut en: [Poly; 20] = [[0; NCOEFFS]; 20];
    for (i, (((ev_i, em_i), epk_i), en_i)) in ev
        .iter_mut()
        .zip(em.iter_mut())
        .zip(epk.iter_mut())
        .zip(en.iter_mut())
        .enumerate()
    {
        let tag: u8 = u8_of(i);
        *ev_i = crate::v9::commit::sample_noise(seed, 0xC0u8.wrapping_add(tag));
        *em_i = crate::v9::commit::sample_noise(seed, 0xE0u8.wrapping_add(tag));
        *epk_i = crate::v9::commit::sample_noise(seed, 0x40u8.wrapping_add(tag));
        *en_i = crate::v9::commit::sample_noise(seed, 0x60u8.wrapping_add(tag));
    }
    let pk_rhs = add_noise(&crate::v9::commit::commit(&m.ap, &sk), &epk);
    let n_rhs = add_noise(&crate::v9::commit::commit(&m.an, &sk), &en);
    let cv = add_noise(
        &add_broadcast(&crate::v9::commit::commit(&m.av, &rv), &a),
        &ev,
    );
    let link = crate::v9::commit::commit(&m.apk, &pk_rhs);
    let cm = add_noise(
        &add_broadcast(&crate::v9::commit::commit(&m.am, &rm), &a),
        &em,
    );
    let stmt = StmtIn::new(cv, add_commit(&cm, &link), pk_rhs, n_rhs);
    let w = WitnessIn::new(b, a, sk, rv, rm, ev, em, epk, en);
    (w, stmt)
}

fn add_commit(a: &Commitment, b: &Commitment) -> Commitment {
    let mut out: Commitment = [[0; NCOEFFS]; N];
    for (o, (ap, bp)) in out.iter_mut().zip(a.iter().zip(b.iter())) {
        for ((ov, av), bv) in o.iter_mut().zip(ap.iter()).zip(bp.iter()) {
            *ov = add_mod(*av, *bv);
        }
    }
    out
}

/// Deterministic output witness + statement for tests.
///
/// # Panics
/// Panics only if fixed XOF streams fail (unreachable sizes).
#[must_use]
#[inline]
#[allow(clippy::large_stack_arrays)]
pub fn sample_out_for(
    m: &MatsOut,
    recipient: &Commitment,
    seed: &[u8; 32],
) -> (WitnessOut, StmtOut) {
    let (b, a) = bits_and_amount(seed);
    let rv: [Poly; 20] = ternary_blocks(seed, 0xB5);
    let rm: [Poly; 20] = ternary_blocks(seed, 0xB6);
    let mut ev: [Poly; 20] = [[0; NCOEFFS]; 20];
    let mut em: [Poly; 20] = [[0; NCOEFFS]; 20];
    for (i, (ev_i, em_i)) in ev.iter_mut().zip(em.iter_mut()).enumerate() {
        let tag: u8 = u8_of(i);
        *ev_i = crate::v9::commit::sample_noise(seed, 0x20u8.wrapping_add(tag));
        *em_i = crate::v9::commit::sample_noise(seed, 0x80u8.wrapping_add(tag));
    }
    let cv = add_noise(
        &add_broadcast(&crate::v9::commit::commit(&m.av, &rv), &a),
        &ev,
    );
    let link = crate::v9::commit::commit(&m.apk, recipient);
    let cm = add_noise(
        &add_broadcast(&crate::v9::commit::commit(&m.am, &rm), &a),
        &em,
    );
    let stmt = StmtOut::new(cv, add_commit(&cm, &link), *recipient);
    let w = WitnessOut::new(b, a, rv, rm, ev, em);
    (w, stmt)
}

#[cfg(test)]
#[allow(clippy::missing_panics_doc)]
mod tests {
    use super::*;

    const CTX: &[u8] = b"v9-mixed-ctx";
    const ENTROPY: [u8; 32] = [0x6D; 32];

    fn prove_in_ok(prep: &PreparedIn, w: &WitnessIn, s: &StmtIn) -> (MixedProofIn, [u8; 32]) {
        for i in 0..200u32 {
            let mut salt: [u8; 32] = [0x4D; 32];
            salt[..4].copy_from_slice(&i.to_le_bytes());
            if let Ok(p) = prove_in_prepared(prep, w, s, &salt, CTX, &ENTROPY) {
                return (p, salt);
            }
        }
        panic!("no working salt");
    }

    #[test]
    fn mixed_in_roundtrip_and_negatives() {
        let m = derive_mats_in(&[11; 32]).expect("mats");
        let prep = prepare_in(&m);
        let (w, s) = sample_in_for(&m, &[22; 32]);
        assert!(check_relation_in(&m, &w, &s));
        let (p, _) = prove_in_ok(&prep, &w, &s);
        assert_eq!(p.to_bytes().len(), M_IN_BYTES);
        verify_in_prepared(&prep, &s, &p, CTX).expect("roundtrip");
        assert!(verify_in_prepared(&prep, &s, &p, b"other").is_err());
        let mut s2 = s;
        s2.cv[0][0] ^= 1;
        assert!(verify_in_prepared(&prep, &s2, &p, CTX).is_err());
        // Version downgrade.
        let mut raw = p.to_bytes();
        raw[0] = 8;
        assert!(MixedProofIn::from_slice(&raw).is_err());
        // Mutation stride.
        for i in 1..M_IN_BYTES {
            let idx = (i * 7919) % (M_IN_BYTES - 1) + 1;
            let mut tmp = p.to_bytes();
            tmp[idx] ^= 1 << (i % 8);
            let res = MixedProofIn::from_slice(&tmp)
                .and_then(|pp| verify_in_prepared(&prep, &s, &pp, CTX));
            assert!(res.is_err(), "mutant {idx} accepted");
        }
        // Bad witness classes refuse.
        let mut w2 = w.clone();
        w2.ev[0][0] = 6;
        assert!(prove_in_prepared(&prep, &w2, &s, &[1; 32], CTX, &ENTROPY).is_err());
        assert_eq!(
            prove_in_prepared(&prep, &w, &s, &[1; 32], CTX, &[0; 32]),
            Err(Error::EntropyRequired)
        );
    }

    #[test]
    fn mixed_out_roundtrip() {
        let mi = derive_mats_in(&[11; 32]).expect("mats");
        let mo = derive_mats_out(&[11; 32]).expect("mats");
        let prepo = prepare_out(&mo);
        let (_, si) = sample_in_for(&mi, &[22; 32]);
        let (wo, so) = sample_out_for(&mo, &si.pk, &[23; 32]);
        assert!(check_relation_out(&mo, &wo, &so));
        let mut made = None;
        for i in 0..200u32 {
            let mut salt: [u8; 32] = [0x4E; 32];
            salt[..4].copy_from_slice(&i.to_le_bytes());
            if let Ok(p) = prove_out_prepared(&prepo, &wo, &so, &salt, CTX, &ENTROPY) {
                made = Some(p);
                break;
            }
        }
        let p = made.expect("proof");
        assert_eq!(p.to_bytes().len(), M_OUT_BYTES);
        verify_out_prepared(&prepo, &so, &p, CTX).expect("verify");
        let mut so2 = so;
        so2.cm[0][0] ^= 1;
        assert!(verify_out_prepared(&prepo, &so2, &p, CTX).is_err());
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::large_stack_arrays,
    clippy::many_single_char_names
)]
mod edge_tests {
    use super::*;

    const CTX: &[u8] = b"v9-mixed-edge";
    const ENTROPY: [u8; 32] = [0xE1; 32];

    fn salt(i: u32) -> [u8; 32] {
        let mut s = [0x51; 32];
        s[..4].copy_from_slice(&i.to_le_bytes());
        s
    }

    #[test]
    fn constructors_and_debug_redaction() {
        let mi = derive_mats_in(&[11; 32]).expect("mats");
        let mo = derive_mats_out(&[11; 32]).expect("mats");
        let _ = MatsIn::from_boxed(
            mi.av.clone(),
            mi.am.clone(),
            mi.apk.clone(),
            mi.ap.clone(),
            mi.an.clone(),
        );
        let _ = MatsOut::from_boxed(mo.av.clone(), mo.am.clone(), mo.apk.clone());
        let (w, s) = sample_in_for(&mi, &[22; 32]);
        let (wo, so) = sample_out_for(&mo, &s.pk, &[23; 32]);
        assert!(format!("{w:?}").contains("redacted"));
        assert!(format!("{wo:?}").contains("redacted"));
        assert_eq!(StmtIn::new(s.cv, s.cm, s.pk, s.n).cv, s.cv);
        assert_eq!(StmtOut::new(so.cv, so.cm, so.recipient).cv, so.cv);
        let _ = MixedProofIn::new(PROOF_VERSION_V9, [0; M_IN_BYTES - 1]);
        let _ = MixedProofOut::new(PROOF_VERSION_V9, [0; M_OUT_BYTES - 1]);
    }

    #[test]
    fn non_prepared_relations_reject_bad_witnesses() {
        let mi = derive_mats_in(&[11; 32]).expect("mats");
        let mo = derive_mats_out(&[11; 32]).expect("mats");
        let (w, s) = sample_in_for(&mi, &[22; 32]);
        let (wo, so) = sample_out_for(&mo, &s.pk, &[23; 32]);
        assert!(check_relation_in(&mi, &w, &s));
        assert!(check_relation_out(&mo, &wo, &so));

        let mut bad = w.clone();
        bad.b[0] = 2;
        assert!(!check_relation_in(&mi, &bad, &s));
        let mut bad = w.clone();
        bad.b[NCOEFFS - 1] = 1;
        assert!(!check_relation_in(&mi, &bad, &s));
        let mut bad = w.clone();
        bad.sk[0][0] = 2;
        assert!(!check_relation_in(&mi, &bad, &s));
        let mut bad = w.clone();
        bad.ev[0][0] = 6;
        assert!(!check_relation_in(&mi, &bad, &s));
        let mut bad = s;
        bad.cv[0][0] ^= 1;
        assert!(!check_relation_in(&mi, &w, &bad));
        let mut bad = s;
        bad.pk[0][0] ^= 1;
        assert!(!check_relation_in(&mi, &w, &bad));
        let mut bad = s;
        bad.n[0][0] ^= 1;
        assert!(!check_relation_in(&mi, &w, &bad));
        let mut bad = s;
        bad.cm[0][0] ^= 1;
        assert!(!check_relation_in(&mi, &w, &bad));

        let mut bad = wo.clone();
        bad.rv[0][0] = 2;
        assert!(!check_relation_out(&mo, &bad, &so));
        let mut bad = wo.clone();
        bad.ev[0][0] = 6;
        assert!(!check_relation_out(&mo, &bad, &so));
        let mut bad = so;
        bad.cv[0][0] ^= 1;
        assert!(!check_relation_out(&mo, &wo, &bad));
        let mut bad = so;
        bad.cm[0][0] ^= 1;
        assert!(!check_relation_out(&mo, &wo, &bad));
    }

    #[test]
    fn prepared_verifiers_reject_bad_versions_context_and_witnesses() {
        let mi = derive_mats_in(&[11; 32]).expect("mats");
        let mo = derive_mats_out(&[11; 32]).expect("mats");
        let pi = prepare_in(&mi);
        let po = prepare_out(&mo);
        let (w, s) = sample_in_for(&mi, &[22; 32]);
        let (wo, so) = sample_out_for(&mo, &s.pk, &[23; 32]);
        assert!(check_relation_in_prepared(&pi, &w, &s));
        assert!(check_relation_out_prepared(&po, &wo, &so));
        let mut bad = w.clone();
        bad.rm[0][0] = 2;
        assert!(!check_relation_in_prepared(&pi, &bad, &s));
        let mut bad = w.clone();
        bad.rv[0][0] = if bad.rv[0][0] == 0 { Q - 1 } else { 0 };
        assert!(!check_relation_in_prepared(&pi, &bad, &s));
        let mut bad = w.clone();
        bad.sk[0][0] = if bad.sk[0][0] == 0 { Q - 1 } else { 0 };
        assert!(!check_relation_in_prepared(&pi, &bad, &s));
        let mut bad = so;
        bad.recipient[0][0] ^= 1;
        assert!(!check_relation_out_prepared(&po, &wo, &bad));
        let mut bad = wo.clone();
        bad.rv[0][0] = if bad.rv[0][0] == 0 { Q - 1 } else { 0 };
        assert!(!check_relation_out_prepared(&po, &bad, &so));

        let p = MixedProofIn::new(8, [0; M_IN_BYTES - 1]);
        assert!(verify_in_prepared(&pi, &s, &p, CTX).is_err());
        let p = MixedProofOut::new(8, [0; M_OUT_BYTES - 1]);
        assert!(verify_out_prepared(&po, &so, &p, CTX).is_err());

        let mut made = None;
        for i in 0..200u32 {
            if let Ok(p) = prove_in_prepared(&pi, &w, &s, &salt(i), CTX, &ENTROPY) {
                made = Some(p);
                break;
            }
        }
        let p = made.expect("proof");
        assert!(verify_in_prepared(&pi, &s, &p, &[0u8; 2049]).is_err());
        let mut made = None;
        for i in 0..200u32 {
            if let Ok(p) = prove_out_prepared(&po, &wo, &so, &salt(i), CTX, &ENTROPY) {
                made = Some(p);
                break;
            }
        }
        let p = made.expect("proof");
        assert!(verify_out_prepared(&po, &so, &p, &[0u8; 2049]).is_err());
    }

    #[test]
    fn wrappers_and_context_guards() {
        let mi = derive_mats_in(&[11; 32]).expect("mats");
        let mo = derive_mats_out(&[11; 32]).expect("mats");
        let (w, s) = sample_in_for(&mi, &[31; 32]);
        let (wo, so) = sample_out_for(&mo, &s.pk, &[32; 32]);
        let mut pin = None;
        for i in 0..200u32 {
            if let Ok(p) = prove_in(&mi, &w, &s, &salt(i), CTX, &ENTROPY) {
                pin = Some(p);
                break;
            }
        }
        let pin = pin.expect("in proof");
        verify_in(&mi, &s, &pin, CTX).expect("in verify");
        assert!(prove_in(&mi, &w, &s, &salt(0), &[0u8; 2049], &ENTROPY).is_err());
        let mut pout = None;
        for i in 0..200u32 {
            if let Ok(p) = prove_out(&mo, &wo, &so, &salt(i), CTX, &ENTROPY) {
                pout = Some(p);
                break;
            }
        }
        let pout = pout.expect("out proof");
        verify_out(&mo, &so, &pout, CTX).expect("out verify");
        assert!(prove_out(&mo, &wo, &so, &salt(0), &[0u8; 2049], &ENTROPY).is_err());
        assert!(prove_out(&mo, &wo, &so, &salt(0), CTX, &[0; 32]).is_err());
    }
}
