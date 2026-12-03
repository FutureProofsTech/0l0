// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE.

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

use std::boxed::Box;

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

/// Chain matrices for input notes (square, invertible).
#[derive(Debug, Clone)]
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

/// Chain matrices for output notes.
#[derive(Debug, Clone)]
pub struct MatsOut {
    /// Value-commitment matrix.
    pub av: Box<MatrixA>,
    /// Note-commitment matrix.
    pub am: Box<MatrixA>,
    /// Address-link matrix.
    pub apk: Box<MatrixA>,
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
    pub(crate) fn antt_v(&self) -> &MatrixNtt {
        &self.antt_av
    }
    pub(crate) fn antt_m(&self) -> &MatrixNtt {
        &self.antt_am
    }
    pub(crate) fn antt_pk(&self) -> &MatrixNtt {
        &self.antt_apk
    }
    pub(crate) fn antt_p(&self) -> &MatrixNtt {
        &self.antt_ap
    }
    pub(crate) fn antt_n(&self) -> &MatrixNtt {
        &self.antt_an
    }
    pub(crate) fn md(&self) -> &[[u8; 32]; 5] {
        &self.md
    }
}

#[allow(dead_code)]
impl PreparedOut {
    pub(crate) fn antt_v(&self) -> &MatrixNtt {
        &self.antt_av
    }
    pub(crate) fn antt_m(&self) -> &MatrixNtt {
        &self.antt_am
    }
    pub(crate) fn antt_pk(&self) -> &MatrixNtt {
        &self.antt_apk
    }
    pub(crate) fn md(&self) -> &[[u8; 32]; 3] {
        &self.md
    }
}

/// Hoist matrix NTTs and digests for the input verifier/prover.
#[must_use]
#[allow(clippy::large_stack_frames)]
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
    pre[..32].copy_from_slice(seed);
    pre[32] = tag;
    hash(&pre)
}

/// Derive the five input matrices (deterministic, invertible).
///
/// # Errors
/// * Propagates matrix-derivation failure.
#[allow(clippy::large_stack_frames)]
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
pub fn derive_mats_out(seed: &[u8; 32]) -> Result<MatsOut> {
    Ok(MatsOut {
        av: Box::new(derive_matrix(&sub_seed(seed, 11))?),
        am: Box::new(derive_matrix(&sub_seed(seed, 12))?),
        apk: Box::new(derive_matrix(&sub_seed(seed, 13))?),
    })
}

/// Input-note witness blocks.
#[derive(Clone)]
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

impl core::fmt::Debug for WitnessIn {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WitnessIn(<redacted>)")
    }
}

/// Output-note witness blocks.
#[derive(Clone)]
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

impl core::fmt::Debug for WitnessOut {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WitnessOut(<redacted>)")
    }
}

/// Input-note statement.
#[derive(Debug, Clone, Copy)]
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

/// Output-note statement.
#[derive(Debug, Clone, Copy)]
pub struct StmtOut {
    /// Value commitment.
    pub cv: Commitment,
    /// Note commitment.
    pub cm: Commitment,
    /// Recipient address.
    pub recipient: Commitment,
}

/// Input proof container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MixedProofIn {
    /// Version.
    pub version: u8,
    /// Body.
    pub body: [u8; M_IN_BYTES - 1],
}

/// Output proof container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MixedProofOut {
    /// Version.
    pub version: u8,
    /// Body.
    pub body: [u8; M_OUT_BYTES - 1],
}

impl MixedProofIn {
    /// Serialize.
    #[must_use]
    #[allow(clippy::large_stack_arrays)]
    pub fn to_bytes(&self) -> [u8; M_IN_BYTES] {
        let mut out: [u8; M_IN_BYTES] = [0; M_IN_BYTES];
        out[0] = self.version;
        out[1..].copy_from_slice(&self.body);
        out
    }
    /// Parse.
    ///
    /// # Errors
    /// * [`Error::MalformedEncoding`] on length/version mismatch.
    #[allow(clippy::large_stack_arrays)]
    pub fn from_slice(raw: &[u8]) -> Result<Self> {
        if raw.len() != M_IN_BYTES || raw[0] != PROOF_VERSION_V9 {
            return Err(Error::MalformedEncoding);
        }
        let mut body: [u8; M_IN_BYTES - 1] = [0; M_IN_BYTES - 1];
        body.copy_from_slice(&raw[1..]);
        Ok(Self {
            version: raw[0],
            body,
        })
    }
}

impl MixedProofOut {
    /// Serialize.
    #[must_use]
    #[allow(clippy::large_stack_arrays)]
    pub fn to_bytes(&self) -> [u8; M_OUT_BYTES] {
        let mut out: [u8; M_OUT_BYTES] = [0; M_OUT_BYTES];
        out[0] = self.version;
        out[1..].copy_from_slice(&self.body);
        out
    }
    /// Parse.
    ///
    /// # Errors
    /// * [`Error::MalformedEncoding`] on length/version mismatch.
    #[allow(clippy::large_stack_arrays)]
    pub fn from_slice(raw: &[u8]) -> Result<Self> {
        if raw.len() != M_OUT_BYTES || raw[0] != PROOF_VERSION_V9 {
            return Err(Error::MalformedEncoding);
        }
        let mut body: [u8; M_OUT_BYTES - 1] = [0; M_OUT_BYTES - 1];
        body.copy_from_slice(&raw[1..]);
        Ok(Self {
            version: raw[0],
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
    let amount: i64 = centered(a[0]);
    if amount < 0 || amount as u64 != sum {
        return false;
    }
    a[1..].iter().all(|c| *c == 0)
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
    p[0..8].copy_from_slice(&(crate::params_v9::D_V9 as u64).to_le_bytes());
    p[8..12].copy_from_slice(&Q_V9.to_le_bytes());
    p[12..16].copy_from_slice(&BETA_V9.to_le_bytes());
    p[16..20].copy_from_slice(&NOISE_ETA_V9.to_le_bytes());
    p[20..24].copy_from_slice(&MASK_BOUND_V9.to_le_bytes());
    p[24..28].copy_from_slice(&RESP_BOUND_V9.to_le_bytes());
    p[28] = PROOF_VERSION_V9;
    p[29] = N_ROWS_V9 as u8;
    p[30] = M_COLS_V9 as u8;
    // Amount-response mode: 1 = full-field canonical words (perfect
    // hiding of the 20-bit amount), 0 reserved for the old bounded mode.
    p[31] = 1;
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
        tr.absorb(&[b'M', b'0' + i as u8], x)?;
    }
    tr.absorb(b"cv", &hash(&commitment_bytes(&s.cv)))?;
    tr.absorb(b"cm", &hash(&commitment_bytes(&s.cm)))?;
    tr.absorb(b"pk", &hash(&commitment_bytes(&s.pk)))?;
    tr.absorb(b"n", &hash(&commitment_bytes(&s.n)))?;
    tr.absorb(b"ctx", ctx)?;
    tr.absorb(b"salt", salt)?;
    tr.absorb(b"t1cv", &d[0])?;
    tr.absorb(b"t1cm", &d[1])?;
    tr.absorb(b"t1pk", &d[2])?;
    tr.absorb(b"t1n", &d[3])?;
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
        tr.absorb(&[b'M', b'0' + i as u8], x)?;
    }
    tr.absorb(b"cv", &hash(&commitment_bytes(&s.cv)))?;
    tr.absorb(b"cm", &hash(&commitment_bytes(&s.cm)))?;
    tr.absorb(b"rc", &hash(&commitment_bytes(&s.recipient)))?;
    tr.absorb(b"ctx", ctx)?;
    tr.absorb(b"salt", salt)?;
    tr.absorb(b"t1cv", &d[0])?;
    tr.absorb(b"t1cm", &d[1])?;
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
                let v: u32 = u32::from_le_bytes([
                    stream[cursor],
                    stream[cursor + 1],
                    stream[cursor + 2],
                    stream[cursor + 3],
                ]);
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
            for k in 0..NCOEFFS {
                z[k] = add_mod(rp[k], cs[k]);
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
        body[..DIG_IN].copy_from_slice(&d.concat());
        let blocks: [&[Poly]; 8] = [&za, &zsk, &zrv, &zrm, &zev, &zem, &zepk, &zen];
        for (i, b) in blocks.iter().enumerate() {
            if i == 0 {
                pack_full_slice(b, &mut body[IN_OFF[i]..IN_OFF[i + 1]])?;
            } else {
                pack_slice(b, &mut body[IN_OFF[i]..IN_OFF[i + 1]])?;
            }
        }
        body[IN_OFF[8]..IN_OFF[8] + 32].copy_from_slice(salt);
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
        body[..DIG_OUT].copy_from_slice(&d.concat());
        let blocks: [&[Poly]; 5] = [&za, &zrv, &zrm, &zev, &zem];
        for (i, b) in blocks.iter().enumerate() {
            if i == 0 {
                pack_full_slice(b, &mut body[OUT_OFF[i]..OUT_OFF[i + 1]])?;
            } else {
                pack_slice(b, &mut body[OUT_OFF[i]..OUT_OFF[i + 1]])?;
            }
        }
        body[OUT_OFF[5]..OUT_OFF[5] + 32].copy_from_slice(salt);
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
pub fn verify_in(m: &MatsIn, s: &StmtIn, p: &MixedProofIn, ctx: &[u8]) -> Result<()> {
    verify_in_prepared(&prepare_in(m), s, p, ctx)
}

/// Verify an input note with hoisted matrix data.
///
/// # Errors
/// Same contract as [`verify_in`].
#[allow(clippy::large_stack_arrays)]
#[allow(clippy::too_many_lines)]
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
        slot.copy_from_slice(&p.body[i * 32..(i + 1) * 32]);
    }
    let mut salt: [u8; 32] = [0; 32];
    salt.copy_from_slice(&p.body[IN_OFF[8]..IN_OFF[8] + 32]);
    let mut z: Vec<Poly> = vec![[0; NCOEFFS]; 141];
    let mut at: usize = 0;
    for i in 0..8 {
        let n: usize = IN_BLOCKS[i];
        if i == 0 {
            unpack_full_slice(&p.body[IN_OFF[i]..IN_OFF[i + 1]], &mut z[at..at + n])?;
        } else {
            unpack_slice(&p.body[IN_OFF[i]..IN_OFF[i + 1]], &mut z[at..at + n])?;
        }
        at += n;
    }
    let za = &z[0..1];
    let zsk = &z[1..21];
    let zrv = &z[21..41];
    let zrm = &z[41..61];
    let zev = &z[61..81];
    let zem = &z[81..101];
    let zepk = &z[101..121];
    let zen = &z[121..141];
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
        t = add_broadcast(&t, &za[0]);
        add_noise(&t, &to_arr(zev)?)
    };
    let cm_eff = sub_commit(&s.cm, &commit_precomputed(antt_pk, &s.pk));
    let cmp = {
        let mut t = commit_precomputed(antt_m, &to_arr(zrm)?);
        t = add_broadcast(&t, &za[0]);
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
    for i in 0..4 {
        if hash(&commitment_bytes(&recomputed[i])) != d[i] {
            return Err(Error::VerificationFailed);
        }
    }
    Ok(())
}

/// Verify an output note.
///
/// # Errors
/// Same contract as [`verify_in`].
pub fn verify_out(m: &MatsOut, s: &StmtOut, p: &MixedProofOut, ctx: &[u8]) -> Result<()> {
    verify_out_prepared(&prepare_out(m), s, p, ctx)
}

/// Verify an output note with hoisted matrix data.
///
/// # Errors
/// Same contract as [`verify_out`].
#[allow(clippy::large_stack_arrays)]
#[allow(clippy::too_many_lines)]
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
        slot.copy_from_slice(&p.body[i * 32..(i + 1) * 32]);
    }
    let mut salt: [u8; 32] = [0; 32];
    salt.copy_from_slice(&p.body[OUT_OFF[5]..OUT_OFF[5] + 32]);
    let mut z: Vec<Poly> = vec![[0; NCOEFFS]; 81];
    let mut at: usize = 0;
    for i in 0..5 {
        let n: usize = OUT_BLOCKS[i];
        if i == 0 {
            unpack_full_slice(&p.body[OUT_OFF[i]..OUT_OFF[i + 1]], &mut z[at..at + n])?;
        } else {
            unpack_slice(&p.body[OUT_OFF[i]..OUT_OFF[i + 1]], &mut z[at..at + n])?;
        }
        at += n;
    }
    let za = &z[0..1];
    let zrv = &z[1..21];
    let zrm = &z[21..41];
    let zev = &z[41..61];
    let zem = &z[61..81];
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
        t = add_broadcast(&t, &za[0]);
        add_noise(&t, &to_arr(zev)?)
    };
    let cm_eff = sub_commit(&s.cm, &commit_precomputed(antt_pk, &s.recipient));
    let cmp = {
        let mut t = commit_precomputed(antt_m, &to_arr(zrm)?);
        t = add_broadcast(&t, &za[0]);
        add_noise(&t, &to_arr(zem)?)
    };
    let recomputed = [
        sub_commit(&cvp, &mul_commit_sparse(&c, &s.cv)),
        sub_commit(&cmp, &mul_commit_sparse(&c, &cm_eff)),
    ];
    for i in 0..2 {
        if hash(&commitment_bytes(&recomputed[i])) != d[i] {
            return Err(Error::VerificationFailed);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Deterministic test samplers.

fn ternary_blocks(seed: &[u8; 32], domain: u8, count: usize) -> Vec<Poly> {
    let mut input: [u8; 34] = [0; 34];
    input[..32].copy_from_slice(seed);
    input[32] = domain;
    let mut stream: [u8; 2048] = [0; 2048];
    xof_into(&input, TAG_MIXED_WITNESS, &mut stream).expect("stream");
    let mut out: Vec<Poly> = vec![[0; NCOEFFS]; count];
    let mut pos: usize = 0;
    for poly in &mut out {
        for c in poly.iter_mut() {
            *c = match stream[pos % stream.len()] % 3 {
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
    input[..32].copy_from_slice(seed);
    input[32] = 0xB0;
    let mut stream: [u8; 2048] = [0; 2048];
    xof_into(&input, TAG_MIXED_WITNESS, &mut stream).expect("stream");
    let mut b: Poly = [0; NCOEFFS];
    let mut amount: u64 = 0;
    for k in 0..20 {
        let bit: u32 = u32::from(stream[k] & 1);
        b[k] = bit;
        if bit == 1 {
            amount += 1u64 << k;
        }
    }
    let mut a: Poly = [0; NCOEFFS];
    a[0] = u32::try_from(amount).expect("20 bits");
    (b, a)
}

/// Deterministic input witness + statement for tests.
///
/// # Panics
/// Panics only if fixed XOF streams fail (unreachable sizes).
#[must_use]
#[allow(clippy::large_stack_arrays)]
pub fn sample_in_for(m: &MatsIn, seed: &[u8; 32]) -> (WitnessIn, StmtIn) {
    let (b, a) = bits_and_amount(seed);
    let sk: [Poly; 20] = ternary_blocks(seed, 0xB1, 20).try_into().expect("20");
    let rv: [Poly; 20] = ternary_blocks(seed, 0xB2, 20).try_into().expect("20");
    let rm: [Poly; 20] = ternary_blocks(seed, 0xB3, 20).try_into().expect("20");
    let mut ev: [Poly; 20] = [[0; NCOEFFS]; 20];
    let mut em: [Poly; 20] = [[0; NCOEFFS]; 20];
    let mut epk: [Poly; 20] = [[0; NCOEFFS]; 20];
    let mut en: [Poly; 20] = [[0; NCOEFFS]; 20];
    for i in 0..20 {
        ev[i] = crate::v9::commit::sample_noise(seed, 0xC0 + u8::try_from(i).expect("small"));
        em[i] = crate::v9::commit::sample_noise(seed, 0xE0 + u8::try_from(i).expect("small"));
        epk[i] = crate::v9::commit::sample_noise(seed, 0x40 + u8::try_from(i).expect("small"));
        en[i] = crate::v9::commit::sample_noise(seed, 0x60 + u8::try_from(i).expect("small"));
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
    let stmt = StmtIn {
        cv,
        cm: add_commit(&cm, &link),
        pk: pk_rhs,
        n: n_rhs,
    };
    let w = WitnessIn {
        b,
        a,
        sk,
        rv,
        rm,
        ev,
        em,
        epk,
        en,
    };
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
#[allow(clippy::large_stack_arrays)]
pub fn sample_out_for(
    m: &MatsOut,
    recipient: &Commitment,
    seed: &[u8; 32],
) -> (WitnessOut, StmtOut) {
    let (b, a) = bits_and_amount(seed);
    let rv: [Poly; 20] = ternary_blocks(seed, 0xB5, 20).try_into().expect("20");
    let rm: [Poly; 20] = ternary_blocks(seed, 0xB6, 20).try_into().expect("20");
    let mut ev: [Poly; 20] = [[0; NCOEFFS]; 20];
    let mut em: [Poly; 20] = [[0; NCOEFFS]; 20];
    for i in 0..20 {
        ev[i] = crate::v9::commit::sample_noise(seed, 0x20 + u8::try_from(i).expect("small"));
        em[i] = crate::v9::commit::sample_noise(seed, 0x80 + u8::try_from(i).expect("small"));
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
    let stmt = StmtOut {
        cv,
        cm: add_commit(&cm, &link),
        recipient: *recipient,
    };
    let w = WitnessOut {
        b,
        a,
        rv,
        rm,
        ev,
        em,
    };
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
