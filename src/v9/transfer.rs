// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! v9 transfer-level proof: all input/output note equations plus an
//! aggregate value-balance equation under one challenge.
//!
//! The aggregate equation is
//! `Σ cv_in − Σ cv_out − fee·1 = A_v·Δrv + Δa + Δe`, with
//! `Δrv = Σ rv_in − Σ rv_out`, `Δa = Σ a_in − Σ a_out`,
//! `Δe = Σ e_in − Σ e_out`. The verifier recomputes the aggregate
//! `t1` from the same responses as the per-note equations and checks its
//! digest; together with the per-note equations this forces
//! `Δa = fee·1` (exact algebraic value balance). A caller-supplied
//! `Δe` is not used.
//!
//! **O-RANGE (open):** `b` is not carried and binaryness/range is not
//! verified; `a` can be any field element that sums to the fee. This is
//! the linear/balance layer only; do not use it for value-bearing
//! consensus until the range equation lands.

use crate::error::{Error, Result};
use crate::hash::hash;
use crate::params_v9::{
    BETA_V9, MASK_BOUND_V9, MAX_FEE_V9, M_COLS_V9, NOISE_ETA_V9, N_ROWS_V9, PROOF_VERSION_V9, Q_V9,
    RESP_BOUND_V9,
};
use crate::transcript::Transcript;
use crate::v9::commit::{
    add_noise, commit_precomputed, derive_matrix, twisted_ntt_matrix, Commitment, MatrixA,
    MatrixNtt,
};
use crate::v9::mixed::{
    add_broadcast, check_relation_in_prepared, check_relation_out_prepared, commitment_bytes,
    sample_full, sub_commit, PreparedIn, PreparedOut, StmtIn, StmtOut, WitnessIn, WitnessOut,
};
use crate::v9::proof::{
    pack_full_slice, pack_slice, unpack_full_slice, unpack_slice, Z_POLY_BYTES,
};
use crate::v9::ring::{
    add_mod, centered, challenge_invertible, expand_challenge_full, mul_mod, poly_mul_nwc, sub_mod,
    Poly, NCOEFFS, Q,
};

use std::sync::OnceLock;

const TAG_PROJ: u8 = 0x50;
const SAMPLING_RETRIES: u8 = 8;

/// Max inputs per transfer (consensus cap).
pub const MAX_IN: usize = 8;
/// Max outputs per transfer.
pub const MAX_OUT: usize = 8;

/// Input response blocks: a, sk, rv, rm, ev, em, epk, en.
const IN_BLOCKS: [usize; 8] = [1, 20, 20, 20, 20, 20, 20, 20];
/// Output response blocks: a, rv, rm, ev, em.
const OUT_BLOCKS: [usize; 5] = [1, 20, 20, 20, 20];
const IN_POLYS: usize = 141;
const OUT_POLYS: usize = 81;
const IN_RESP_BYTES: usize = IN_POLYS * Z_POLY_BYTES;
const OUT_RESP_BYTES: usize = OUT_POLYS * Z_POLY_BYTES;

/// Range public block per note: `C_b` (20) + `t0` + `t1`.
const RANGE_PUB_POLYS: usize = 22;
/// Range response block per note: `z_b` (20) + `z_dummy` + `z_e_b` (20).
const RANGE_RESP_POLYS: usize = 41;
const RANGE_PUB_BYTES: usize = RANGE_PUB_POLYS * Z_POLY_BYTES;
const RANGE_RESP_BYTES: usize = RANGE_RESP_POLYS * Z_POLY_BYTES;
const RANGE_DIGEST_BYTES: usize = 32;
const BITS: usize = 20;

/// Maximum wire bytes (8-in/8-out).
pub const MAX_PROOF_BYTES: usize = 3
    + 128 * MAX_IN
    + 64 * MAX_OUT
    + 32
    + RANGE_DIGEST_BYTES * (MAX_IN + MAX_OUT)
    + RANGE_PUB_BYTES * (MAX_IN + MAX_OUT)
    + MAX_IN * IN_RESP_BYTES
    + MAX_OUT * OUT_RESP_BYTES
    + RANGE_RESP_BYTES * (MAX_IN + MAX_OUT)
    + 32;

#[inline]
fn put_bytes_at(dst: &mut [u8], range: core::ops::Range<usize>, src: &[u8]) {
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
fn put_at(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<()> {
    let end: usize = offset
        .checked_add(src.len())
        .ok_or(Error::MalformedEncoding)?;
    let slot = dst.get_mut(offset..end).ok_or(Error::MalformedEncoding)?;
    slot.copy_from_slice(src);
    Ok(())
}

#[inline]
fn pack_at(
    dst: &mut [u8],
    offset: usize,
    count: usize,
    block: &[Poly],
    full: bool,
) -> Result<usize> {
    if block.len() != count {
        return Err(Error::MalformedEncoding);
    }
    let nbytes: usize = count
        .checked_mul(Z_POLY_BYTES)
        .ok_or(Error::MalformedEncoding)?;
    let end: usize = offset.checked_add(nbytes).ok_or(Error::MalformedEncoding)?;
    let slot = dst.get_mut(offset..end).ok_or(Error::MalformedEncoding)?;
    if full {
        pack_full_slice(block, slot)?;
    } else {
        pack_slice(block, slot)?;
    }
    Ok(end)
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
fn u8_of(value: usize) -> u8 {
    u8::try_from(value).unwrap_or(0)
}

#[inline]
fn u32_of(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(0)
}

type InMasks = (
    [Poly; 1],
    [Poly; 20],
    [Poly; 20],
    [Poly; 20],
    [Poly; 20],
    [Poly; 20],
    [Poly; 20],
    [Poly; 20],
);

type OutMasks = ([Poly; 1], [Poly; 20], [Poly; 20], [Poly; 20], [Poly; 20]);

const fn proof_len(n_in: usize, n_out: usize) -> Result<usize> {
    if n_in == 0 || n_in > MAX_IN || n_out == 0 || n_out > MAX_OUT {
        return Err(Error::InvalidParams);
    }
    Ok(3 + 128 * n_in
        + 64 * n_out
        + 32
        + RANGE_DIGEST_BYTES * (n_in + n_out)
        + RANGE_PUB_BYTES * (n_in + n_out)
        + n_in * IN_RESP_BYTES
        + n_out * OUT_RESP_BYTES
        + RANGE_RESP_BYTES * (n_in + n_out)
        + 32)
}

/// NUMS matrix for the bit commitment `C_b = A_b·b + e_b`.
#[allow(clippy::large_stack_frames)]
fn range_mats() -> Result<&'static (MatrixA, MatrixNtt)> {
    static MATS: OnceLock<(MatrixA, MatrixNtt)> = OnceLock::new();
    if let Some(mats) = MATS.get() {
        return Ok(mats);
    }
    let a: MatrixA = derive_matrix(&hash(b"0l0-chain/v9/range-bits"))?;
    let antt: MatrixNtt = twisted_ntt_matrix(&a);
    let _ = MATS.set((a, antt));
    MATS.get().ok_or(Error::InvalidParams)
}

fn range_ntt() -> Result<&'static MatrixNtt> {
    Ok(&range_mats()?.1)
}

/// Dense challenge product (full-field challenge).
pub(crate) fn respond_full(c: &Poly, r: &[Poly], w: &[Poly]) -> Vec<Poly> {
    r.iter()
        .zip(w.iter())
        .map(|(rp, wp)| {
            let cw: Poly = poly_mul_nwc(c, wp);
            let mut z: Poly = [0; NCOEFFS];
            for ((dst, a), b) in z.iter_mut().zip(rp.iter()).zip(cw.iter()) {
                *dst = add_mod(*a, *b);
            }
            z
        })
        .collect()
}

/// Dense `c · commitment` (full-field challenge).
pub(crate) fn mul_commit_full(c: &Poly, y: &Commitment) -> Commitment {
    let mut out: Commitment = [[0; NCOEFFS]; 20];
    for (o, p) in out.iter_mut().zip(y.iter()) {
        *o = poly_mul_nwc(c, p);
    }
    out
}

/// Unit encoding `s_k = 2·b_k − 1 ∈ {−1,1}` of a bit vector.
fn unit_vector(b: &Poly) -> [Poly; BITS] {
    let mut out: [Poly; BITS] = [[0; NCOEFFS]; BITS];
    for (p, value) in out.iter_mut().zip(b.iter()) {
        let v: i64 = centered(*value);
        let bit: u32 = u32::from(v == 1);
        let mut q: Poly = [0; NCOEFFS];
        poly_set(&mut q, 0, if bit == 1 { 1 } else { Q - 1 });
        *p = q;
    }
    out
}

const fn one_poly() -> Poly {
    let mut p: Poly = [0; NCOEFFS];
    p[0] = 1;
    p
}

fn range_pub_hash(c_b: &Commitment, t0: &Poly, t1: &Poly) -> [u8; 32] {
    let mut v: Vec<u8> = Vec::with_capacity(22 * NCOEFFS * 4);
    for p in c_b {
        for c in p {
            v.extend_from_slice(&c.to_le_bytes());
        }
    }
    for c in t0.iter().chain(t1.iter()) {
        v.extend_from_slice(&c.to_le_bytes());
    }
    hash(&v)
}

struct RangeMasks {
    bits: [Poly; BITS],
    e_b: [Poly; 20],
    c_b: Commitment,
    t0: Poly,
    t1: Poly,
    d_b: [u8; 32],
    rb: [Poly; BITS],
    rdummy: Poly,
    reb: [Poly; 20],
}

fn range_noise(seed: &[u8; 32], kind: u8, idx: usize) -> [Poly; 20] {
    let mut pre: [u8; 34] = [0; 34];
    put_bytes_at(&mut pre, 0..32, seed);
    put_u8(&mut pre, 32, kind);
    put_u8(&mut pre, 33, u8_of(idx));
    let s: [u8; 32] = hash(&pre);
    let mut out: [Poly; 20] = [[0; NCOEFFS]; 20];
    for (i, p) in out.iter_mut().enumerate() {
        *p = crate::v9::commit::sample_noise(&s, 0xE0u8.wrapping_add(u8_of(i)));
    }
    out
}

fn range_t0_t1(rb: &[Poly; BITS], rdummy: &Poly, units: &[Poly; BITS]) -> (Poly, Poly) {
    let mut t0: Poly = [0; NCOEFFS];
    let mut t1: Poly = [0; NCOEFFS];
    for (rp, unit) in rb.iter().zip(units.iter()) {
        let s: u32 = poly_get(unit, 0);
        for ((t0j, t1j), r) in t0.iter_mut().zip(t1.iter_mut()).zip(rp.iter()) {
            *t0j = add_mod(*t0j, mul_mod(*r, *r));
            *t1j = add_mod(*t1j, mul_mod(*r, s));
        }
    }
    for ((t0j, t1j), r) in t0.iter_mut().zip(t1.iter_mut()).zip(rdummy.iter()) {
        *t0j = add_mod(*t0j, mul_mod(*r, *r));
        *t1j = add_mod(*t1j, *r); // dummy unit = 1
    }
    (t0, t1)
}

/// Amount mask from unit masks: `Σ 2^k r_k / 2`.
fn amount_mask(rb: &[Poly; BITS]) -> Poly {
    let inv2: u32 = Q.div_ceil(2);
    let mut sum: Poly = [0; NCOEFFS];
    let mut pow: u32 = 1;
    for p in rb {
        for (a, b) in sum.iter_mut().zip(p.iter()) {
            *a = add_mod(*a, mul_mod(pow, *b));
        }
        pow = mul_mod(pow, 2);
    }
    for c in &mut sum {
        *c = mul_mod(*c, inv2);
    }
    sum
}

/// Transfer statement: input/output note statements + transparent fee.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TransferStmt {
    /// Input notes (`cv`, `cm`, `pk`, `n`).
    pub inputs: Vec<StmtIn>,
    /// Output notes (`cv`, `cm`, recipient).
    pub outputs: Vec<StmtOut>,
    /// Transparent fee.
    pub fee: u32,
}

impl TransferStmt {
    /// Build a transfer statement.
    #[must_use]
    #[inline]
    pub const fn new(inputs: Vec<StmtIn>, outputs: Vec<StmtOut>, fee: u32) -> Self {
        Self {
            inputs,
            outputs,
            fee,
        }
    }
}

/// Transfer witness: per-note mixed witnesses.
#[derive(Clone)]
#[non_exhaustive]
pub struct TransferWitness {
    /// Input witnesses.
    pub inputs: Vec<WitnessIn>,
    /// Output witnesses.
    pub outputs: Vec<WitnessOut>,
}

impl TransferWitness {
    /// Build a transfer witness.
    #[must_use]
    #[inline]
    pub const fn new(inputs: Vec<WitnessIn>, outputs: Vec<WitnessOut>) -> Self {
        Self { inputs, outputs }
    }
}

impl core::fmt::Debug for TransferWitness {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TransferWitness(<redacted>)")
    }
}

/// Opaque transfer proof bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferProof {
    bytes: Vec<u8>,
}

impl TransferProof {
    /// Wire bytes (version + counts + digests + responses + salt).
    #[must_use]
    #[inline]
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Input-note count encoded in the proof.
    #[must_use]
    #[inline]
    pub fn n_in(&self) -> usize {
        usize::from(self.bytes.get(1).copied().unwrap_or(0))
    }

    /// Output-note count encoded in the proof.
    #[must_use]
    #[inline]
    pub fn n_out(&self) -> usize {
        usize::from(self.bytes.get(2).copied().unwrap_or(0))
    }

    /// Parse and shape-check a transfer proof.
    ///
    /// # Errors
    /// * [`Error::MalformedEncoding`] on version, count, or length mismatch.
    #[inline]
    pub fn from_slice(raw: &[u8]) -> Result<Self> {
        if raw.len() < 3 || raw.first().copied() != Some(PROOF_VERSION_V9) {
            return Err(Error::MalformedEncoding);
        }
        let n_in: usize = usize::from(raw.get(1).copied().unwrap_or(0));
        let n_out: usize = usize::from(raw.get(2).copied().unwrap_or(0));
        if n_in == 0 || n_in > MAX_IN || n_out == 0 || n_out > MAX_OUT {
            return Err(Error::MalformedEncoding);
        }
        if proof_len(n_in, n_out).map_err(|_| Error::MalformedEncoding)? != raw.len() {
            return Err(Error::MalformedEncoding);
        }
        Ok(Self {
            bytes: raw.to_vec(),
        })
    }
}

const fn check_shape(stmt: &TransferStmt) -> Result<()> {
    if stmt.inputs.is_empty()
        || stmt.inputs.len() > MAX_IN
        || stmt.outputs.is_empty()
        || stmt.outputs.len() > MAX_OUT
    {
        return Err(Error::InvalidParams);
    }
    if stmt.fee > MAX_FEE_V9 {
        return Err(Error::InvalidParams);
    }
    Ok(())
}

fn amount_value(a: &Poly) -> Result<u64> {
    let mut nonzero: u64 = 0;
    for c in a.get(1..).unwrap_or(&[]) {
        nonzero |= u64::from(*c != 0);
    }
    let v: i64 = centered(poly_get(a, 0));
    if nonzero != 0 || v < 0 {
        return Err(Error::UnsatisfiedRelation);
    }
    u64::try_from(v).map_err(|_| Error::UnsatisfiedRelation)
}

fn value_balance_ok(stmt: &TransferStmt, wit: &TransferWitness) -> Result<()> {
    let mut sum_in: u64 = 0;
    for w in &wit.inputs {
        sum_in = sum_in
            .checked_add(amount_value(&w.a)?)
            .ok_or(Error::UnsatisfiedRelation)?;
    }
    let mut sum_out: u64 = 0;
    for w in &wit.outputs {
        sum_out = sum_out
            .checked_add(amount_value(&w.a)?)
            .ok_or(Error::UnsatisfiedRelation)?;
    }
    if sum_in != sum_out + u64::from(stmt.fee) {
        return Err(Error::UnsatisfiedRelation);
    }
    Ok(())
}

fn params_block() -> [u8; 40] {
    let mut p: [u8; 40] = [0; 40];
    put_bytes_at(
        &mut p,
        0..8,
        &u64::try_from(crate::params_v9::D_V9)
            .unwrap_or(0)
            .to_le_bytes(),
    );
    put_bytes_at(&mut p, 8..12, &Q_V9.to_le_bytes());
    put_bytes_at(&mut p, 12..16, &BETA_V9.to_le_bytes());
    put_bytes_at(&mut p, 16..20, &NOISE_ETA_V9.to_le_bytes());
    put_bytes_at(&mut p, 20..24, &MASK_BOUND_V9.to_le_bytes());
    put_bytes_at(&mut p, 24..28, &RESP_BOUND_V9.to_le_bytes());
    put_u8(&mut p, 28, PROOF_VERSION_V9);
    put_u8(&mut p, 29, u8::try_from(N_ROWS_V9).unwrap_or(0));
    put_u8(&mut p, 30, u8::try_from(M_COLS_V9).unwrap_or(0));
    put_u8(&mut p, 31, 1);
    p
}

fn stmt_digest(stmt: &TransferStmt) -> Vec<u8> {
    let mut v: Vec<u8> =
        Vec::with_capacity(4 * 32 * stmt.inputs.len() + 3 * 32 * stmt.outputs.len() + 4);
    for s in &stmt.inputs {
        v.extend_from_slice(&hash(&commitment_bytes(&s.cv)));
        v.extend_from_slice(&hash(&commitment_bytes(&s.cm)));
        v.extend_from_slice(&hash(&commitment_bytes(&s.pk)));
        v.extend_from_slice(&hash(&commitment_bytes(&s.n)));
    }
    for s in &stmt.outputs {
        v.extend_from_slice(&hash(&commitment_bytes(&s.cv)));
        v.extend_from_slice(&hash(&commitment_bytes(&s.cm)));
        v.extend_from_slice(&hash(&commitment_bytes(&s.recipient)));
    }
    v.extend_from_slice(&stmt.fee.to_le_bytes());
    v
}

#[allow(clippy::too_many_arguments)]
fn transfer_challenge(
    pin: &PreparedIn,
    pout: &PreparedOut,
    stmt: &TransferStmt,
    ctx: &[u8],
    salt: &[u8; 32],
    d_in: &[[u8; 32]],
    d_out: &[[u8; 32]],
    d_bal: &[u8; 32],
    d_b: &[[u8; 32]],
    range_hashes: &[[u8; 32]],
) -> Result<[u8; 32]> {
    let mut tr: Transcript = Transcript::new(b"sq-pq/v9/R*-transfer-A");
    tr.absorb(b"params", &params_block())?;
    tr.absorb(
        b"Ab",
        &hash(&crate::v9::prover::flat_matrix(&range_mats()?.0)),
    )?;
    for (i, x) in pin.md().iter().enumerate() {
        tr.absorb(&[b'M', u8_of(i)], x)?;
    }
    for (i, x) in pout.md().iter().enumerate() {
        tr.absorb(&[b'P', u8_of(i)], x)?;
    }
    tr.absorb(b"stmt", &stmt_digest(stmt))?;
    tr.absorb(b"nin", &u32_of(stmt.inputs.len()).to_le_bytes())?;
    tr.absorb(b"nout", &u32_of(stmt.outputs.len()).to_le_bytes())?;
    tr.absorb(b"fee", &stmt.fee.to_le_bytes())?;
    tr.absorb(b"ctx", ctx)?;
    tr.absorb(b"salt", salt)?;
    for (i, x) in d_in.iter().enumerate() {
        tr.absorb(&[b'i', u8_of(i)], x)?;
    }
    for (i, x) in d_out.iter().enumerate() {
        tr.absorb(&[b'o', u8_of(i)], x)?;
    }
    tr.absorb(b"bal", d_bal)?;
    for (i, x) in d_b.iter().enumerate() {
        tr.absorb(&[b'b', u8_of(i)], x)?;
    }
    for (i, x) in range_hashes.iter().enumerate() {
        tr.absorb(&[b'R', u8_of(i)], x)?;
    }
    tr.challenge32(TAG_PROJ)
}

fn push_poly(v: &mut Vec<u8>, p: &Poly) {
    for c in p {
        v.extend_from_slice(&c.to_le_bytes());
    }
}

fn hedge_transfer(
    wit: &TransferWitness,
    stmt: &TransferStmt,
    pin: &PreparedIn,
    pout: &PreparedOut,
    ctx: &[u8],
    salt: &[u8; 32],
    entropy: &[u8; 32],
) -> Result<[u8; 32]> {
    if entropy == &[0; 32] {
        return Err(Error::EntropyRequired);
    }
    let mut v: Vec<u8> = Vec::with_capacity(500_000);
    v.extend_from_slice(b"0l0-hedge-v9tfr");
    for w in &wit.inputs {
        push_poly(&mut v, &w.b);
        push_poly(&mut v, &w.a);
        for p in
            w.sk.iter()
                .chain(w.rv.iter())
                .chain(w.rm.iter())
                .chain(w.ev.iter())
                .chain(w.em.iter())
                .chain(w.epk.iter())
                .chain(w.en.iter())
        {
            push_poly(&mut v, p);
        }
    }
    for w in &wit.outputs {
        push_poly(&mut v, &w.b);
        push_poly(&mut v, &w.a);
        for p in
            w.rv.iter()
                .chain(w.rm.iter())
                .chain(w.ev.iter())
                .chain(w.em.iter())
        {
            push_poly(&mut v, p);
        }
    }
    for x in pin.md() {
        v.extend_from_slice(x);
    }
    for x in pout.md() {
        v.extend_from_slice(x);
    }
    v.extend_from_slice(&stmt_digest(stmt));
    v.extend_from_slice(&hash(ctx));
    v.extend_from_slice(salt);
    v.extend_from_slice(entropy);
    Ok(hash(&v))
}

fn block_seed(base: &[u8; 32], block: u8) -> [u8; 32] {
    let mut pre: [u8; 33] = [0; 33];
    pre[..32].copy_from_slice(base);
    pre[32] = block;
    hash(&pre)
}

fn note_seed(base: &[u8; 32], kind: u8, idx: usize) -> [u8; 32] {
    let mut pre: [u8; 34] = [0; 34];
    put_bytes_at(&mut pre, 0..32, base);
    put_u8(&mut pre, 32, kind);
    put_u8(&mut pre, 33, u8_of(idx));
    hash(&pre)
}

fn small_ok(blocks: &[&[Poly]]) -> bool {
    let bound: i64 = i64::from(RESP_BOUND_V9);
    let mut bad: u64 = 0;
    for b in blocks {
        for poly in *b {
            for c in poly {
                let v: i64 = centered(*c);
                bad |= u64::from(v < -bound) | u64::from(v > bound);
            }
        }
    }
    bad == 0
}

fn sum_polys(acc: &mut [Poly; 20], x: &[Poly; 20], sub: bool) {
    for (a, b) in acc.iter_mut().zip(x.iter()) {
        for (av, bv) in a.iter_mut().zip(b.iter()) {
            *av = if sub {
                sub_mod(*av, *bv)
            } else {
                add_mod(*av, *bv)
            };
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_range(
    za: &Poly,
    z_b: &[Poly],
    z_dummy: &Poly,
    z_e_b: &[Poly],
    c_b: &Commitment,
    t0: &Poly,
    t1: &Poly,
    c: &Poly,
    d_b: &[u8; 32],
) -> bool {
    // b-commitment equation.
    let Ok(z_b_arr) = <&[Poly; BITS]>::try_from(z_b) else {
        return false;
    };
    let Ok(z_e_noise) = <&[Poly; 20]>::try_from(z_e_b) else {
        return false;
    };
    let Ok(ntt) = range_ntt() else {
        return false;
    };
    let mut t1p: Commitment = commit_precomputed(ntt, z_b_arr);
    t1p = add_noise(&t1p, z_e_noise);
    t1p = sub_commit(&t1p, &mul_commit_full(c, c_b));
    if hash(&commitment_bytes(&t1p)) != *d_b {
        return false;
    }
    // Amount consistency: 2·za = Σ2^k z_k + c·(2^20−1).
    let mut acc: Poly = [0; NCOEFFS];
    let mut pow: u32 = 1;
    for p in z_b {
        for (a, b) in acc.iter_mut().zip(p.iter()) {
            *a = add_mod(*a, mul_mod(pow, *b));
        }
        pow = mul_mod(pow, 2);
    }
    let span: u32 = (1 << 20) - 1;
    let mut bad: u64 = 0;
    for ((accj, zj), cj) in acc.iter().zip(za.iter()).zip(c.iter()) {
        let lhs: u32 = mul_mod(2, *zj);
        let rhs: u32 = add_mod(*accj, mul_mod(*cj, span));
        bad |= u64::from(lhs != rhs);
    }
    if bad != 0 {
        return false;
    }
    // Coefficient-wise unit quadratic identity: z² = r² + 2c·r·s + c².
    let count: u32 = u32::try_from(BITS + 1).unwrap_or(0);
    bad = 0;
    for j in 0..NCOEFFS {
        let mut lhs: u32 = 0;
        for p in z_b {
            let v: u32 = poly_get(p, j);
            lhs = add_mod(lhs, mul_mod(v, v));
        }
        let v: u32 = poly_get(z_dummy, j);
        lhs = add_mod(lhs, mul_mod(v, v));
        let cj: u32 = poly_get(c, j);
        let rhs: u32 = add_mod(
            add_mod(poly_get(t0, j), mul_mod(mul_mod(2, cj), poly_get(t1, j))),
            mul_mod(mul_mod(cj, cj), count),
        );
        bad |= u64::from(lhs != rhs);
    }
    if !small_ok(&[z_e_noise]) {
        return false;
    }
    bad == 0
}

fn ensure_shared(pin: &PreparedIn, pout: &PreparedOut) -> Result<()> {
    if pin.md()[0..3] != pout.md()[0..3] {
        return Err(Error::InvalidParams);
    }
    Ok(())
}

/// Prove a transfer.
///
/// # Errors
/// * [`Error::InvalidParams`] on shape/count/matrix mismatch or fee.
/// * [`Error::UnsatisfiedRelation`] on a bad witness or amount imbalance.
/// * [`Error::SamplingExhausted`] if all mask attempts are rejected.
/// * [`Error::EntropyRequired`] if `entropy` is all zeros.
/// * [`Error::TranscriptError`] if `ctx.len() > 2048`.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn prove_transfer(
    pin: &PreparedIn,
    pout: &PreparedOut,
    stmt: &TransferStmt,
    wit: &TransferWitness,
    salt: &[u8; 32],
    ctx: &[u8],
    entropy: &[u8; 32],
) -> Result<TransferProof> {
    prove_transfer_inner(pin, pout, stmt, wit, salt, ctx, entropy, true)
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
#[allow(clippy::large_stack_arrays, clippy::large_stack_frames)]
fn prove_transfer_inner(
    pin: &PreparedIn,
    pout: &PreparedOut,
    stmt: &TransferStmt,
    wit: &TransferWitness,
    salt: &[u8; 32],
    ctx: &[u8],
    entropy: &[u8; 32],
    enforce_balance: bool,
) -> Result<TransferProof> {
    check_shape(stmt)?;
    ensure_shared(pin, pout)?;
    if ctx.len() > 2048 {
        return Err(Error::TranscriptError);
    }
    if stmt.inputs.len() != wit.inputs.len() || stmt.outputs.len() != wit.outputs.len() {
        return Err(Error::InvalidParams);
    }
    for (w, s) in wit.inputs.iter().zip(stmt.inputs.iter()) {
        if !check_relation_in_prepared(pin, w, s) {
            return Err(Error::UnsatisfiedRelation);
        }
    }
    for (w, s) in wit.outputs.iter().zip(stmt.outputs.iter()) {
        if !check_relation_out_prepared(pout, w, s) {
            return Err(Error::UnsatisfiedRelation);
        }
    }
    if enforce_balance {
        value_balance_ok(stmt, wit)?;
    }
    let base = hedge_transfer(wit, stmt, pin, pout, ctx, salt, entropy)?;
    let n_in = stmt.inputs.len();
    let n_out = stmt.outputs.len();
    let total = proof_len(n_in, n_out)?;
    let ntt = range_ntt()?;
    for attempt in 0..SAMPLING_RETRIES {
        let seed: [u8; 32] = hash(&{
            let mut si: [u8; 33] = [0; 33];
            si[..32].copy_from_slice(&base);
            si[32] = attempt;
            si
        });
        let mut d_in: Vec<[u8; 32]> = Vec::with_capacity(4 * n_in);
        let mut d_out: Vec<[u8; 32]> = Vec::with_capacity(2 * n_out);
        let mut sum_rv_mask: [Poly; 20] = [[0; NCOEFFS]; 20];

        let mut sum_noise_mask: [Poly; 20] = [[0; NCOEFFS]; 20];
        // Per-note masks and t1 digests; keep responses later.
        let mut in_masks: Vec<InMasks> = Vec::with_capacity(n_in);
        let mut out_masks: Vec<OutMasks> = Vec::with_capacity(n_out);
        let mut in_range: Vec<RangeMasks> = Vec::with_capacity(n_in);
        let mut out_range: Vec<RangeMasks> = Vec::with_capacity(n_out);
        let mut range_hashes: Vec<[u8; 32]> = Vec::with_capacity(n_in + n_out);
        for (i, w) in wit.inputs.iter().enumerate() {
            let nb = note_seed(&seed, 1, i);
            let bits: [Poly; BITS] = unit_vector(&w.b);
            let e_b: [Poly; 20] = range_noise(&seed, 1, i);
            let rb: [Poly; BITS] = sample_full::<BITS>(&block_seed(&nb, 27))?;
            let rdummy: [Poly; 1] = sample_full::<1>(&block_seed(&nb, 28))?;
            let reb: [Poly; 20] =
                crate::v9::prover::sample_masks::<20>(&block_seed(&nb, 29), MASK_BOUND_V9)?;
            let ra: [Poly; 1] = [amount_mask(&rb)];
            let c_b: Commitment = add_noise(&commit_precomputed(ntt, &bits), &e_b);
            let t1_b: Commitment = add_noise(&commit_precomputed(ntt, &rb), &reb);
            let d_b: [u8; 32] = hash(&commitment_bytes(&t1_b));
            let (t0, t1) = range_t0_t1(&rb, &rdummy[0], &bits);
            range_hashes.push(range_pub_hash(&c_b, &t0, &t1));
            in_range.push(RangeMasks {
                bits,
                e_b,
                c_b,
                t0,
                t1,
                d_b,
                rb,
                rdummy: rdummy[0],
                reb,
            });
            let rsk: [Poly; 20] =
                crate::v9::prover::sample_masks::<20>(&block_seed(&nb, 3), MASK_BOUND_V9)?;
            let rrv: [Poly; 20] =
                crate::v9::prover::sample_masks::<20>(&block_seed(&nb, 4), MASK_BOUND_V9)?;
            let rrm: [Poly; 20] =
                crate::v9::prover::sample_masks::<20>(&block_seed(&nb, 5), MASK_BOUND_V9)?;
            let rev: [Poly; 20] =
                crate::v9::prover::sample_masks::<20>(&block_seed(&nb, 6), MASK_BOUND_V9)?;
            let rem: [Poly; 20] =
                crate::v9::prover::sample_masks::<20>(&block_seed(&nb, 7), MASK_BOUND_V9)?;
            let repk: [Poly; 20] =
                crate::v9::prover::sample_masks::<20>(&block_seed(&nb, 8), MASK_BOUND_V9)?;
            let ren: [Poly; 20] =
                crate::v9::prover::sample_masks::<20>(&block_seed(&nb, 9), MASK_BOUND_V9)?;
            let value_c = add_noise(
                &add_broadcast(&commit_precomputed(pin.antt_v(), &rrv), &ra[0]),
                &rev,
            );
            let note_c = add_noise(
                &add_broadcast(&commit_precomputed(pin.antt_m(), &rrm), &ra[0]),
                &rem,
            );
            let key_c = add_noise(&commit_precomputed(pin.antt_p(), &rsk), &repk);
            let serial_c = add_noise(&commit_precomputed(pin.antt_n(), &rsk), &ren);
            d_in.push(hash(&commitment_bytes(&value_c)));
            d_in.push(hash(&commitment_bytes(&note_c)));
            d_in.push(hash(&commitment_bytes(&key_c)));
            d_in.push(hash(&commitment_bytes(&serial_c)));
            sum_polys(&mut sum_rv_mask, &rrv, false);
            sum_polys(&mut sum_noise_mask, &rev, false);
            in_masks.push((ra, rsk, rrv, rrm, rev, rem, repk, ren));
        }
        for (i, w) in wit.outputs.iter().enumerate() {
            let nb = note_seed(&seed, 2, i);
            let bits: [Poly; BITS] = unit_vector(&w.b);
            let e_b: [Poly; 20] = range_noise(&seed, 2, i);
            let rb: [Poly; BITS] = sample_full::<BITS>(&block_seed(&nb, 47))?;
            let rdummy: [Poly; 1] = sample_full::<1>(&block_seed(&nb, 48))?;
            let reb: [Poly; 20] =
                crate::v9::prover::sample_masks::<20>(&block_seed(&nb, 49), MASK_BOUND_V9)?;
            let ra: [Poly; 1] = [amount_mask(&rb)];
            let c_b: Commitment = add_noise(&commit_precomputed(ntt, &bits), &e_b);
            let t1_b: Commitment = add_noise(&commit_precomputed(ntt, &rb), &reb);
            let d_b: [u8; 32] = hash(&commitment_bytes(&t1_b));
            let (t0, t1) = range_t0_t1(&rb, &rdummy[0], &bits);
            range_hashes.push(range_pub_hash(&c_b, &t0, &t1));
            out_range.push(RangeMasks {
                bits,
                e_b,
                c_b,
                t0,
                t1,
                d_b,
                rb,
                rdummy: rdummy[0],
                reb,
            });
            let rrv: [Poly; 20] =
                crate::v9::prover::sample_masks::<20>(&block_seed(&nb, 23), MASK_BOUND_V9)?;
            let rrm: [Poly; 20] =
                crate::v9::prover::sample_masks::<20>(&block_seed(&nb, 24), MASK_BOUND_V9)?;
            let rev: [Poly; 20] =
                crate::v9::prover::sample_masks::<20>(&block_seed(&nb, 25), MASK_BOUND_V9)?;
            let rem: [Poly; 20] =
                crate::v9::prover::sample_masks::<20>(&block_seed(&nb, 26), MASK_BOUND_V9)?;
            let value_c = add_noise(
                &add_broadcast(&commit_precomputed(pout.antt_v(), &rrv), &ra[0]),
                &rev,
            );
            let note_c = add_noise(
                &add_broadcast(&commit_precomputed(pout.antt_m(), &rrm), &ra[0]),
                &rem,
            );
            d_out.push(hash(&commitment_bytes(&value_c)));
            d_out.push(hash(&commitment_bytes(&note_c)));
            sum_polys(&mut sum_rv_mask, &rrv, true);
            sum_polys(&mut sum_noise_mask, &rev, true);
            out_masks.push((ra, rrv, rrm, rev, rem));
        }
        let agg_c = add_noise(
            &commit_precomputed(pin.antt_v(), &sum_rv_mask),
            &sum_noise_mask,
        );
        let d_bal: [u8; 32] = hash(&commitment_bytes(&agg_c));
        let d_b: Vec<[u8; 32]> = in_range
            .iter()
            .chain(out_range.iter())
            .map(|r| r.d_b)
            .collect();
        let c_seed = transfer_challenge(
            pin,
            pout,
            stmt,
            ctx,
            salt,
            &d_in,
            &d_out,
            &d_bal,
            &d_b,
            &range_hashes,
        )?;
        let c = expand_challenge_full(&c_seed);
        if !challenge_invertible(&c) {
            continue;
        }
        let mut small_blocks: Vec<Vec<Poly>> = Vec::with_capacity(n_in + n_out);
        let mut in_resp: Vec<Vec<Poly>> = Vec::with_capacity(n_in);
        let mut out_resp: Vec<Vec<Poly>> = Vec::with_capacity(n_out);
        let mut in_range_resp: Vec<Vec<Poly>> = Vec::with_capacity(n_in);
        let mut out_range_resp: Vec<Vec<Poly>> = Vec::with_capacity(n_out);
        let one: Poly = one_poly();
        for ((w, m), r) in wit.inputs.iter().zip(in_masks.iter()).zip(in_range.iter()) {
            let za = respond_full(&c, &m.0, core::slice::from_ref(&w.a));
            let zsk = respond_full(&c, &m.1, &w.sk);
            let zrv = respond_full(&c, &m.2, &w.rv);
            let zrm = respond_full(&c, &m.3, &w.rm);
            let zev = respond_full(&c, &m.4, &w.ev);
            let zem = respond_full(&c, &m.5, &w.em);
            let zepk = respond_full(&c, &m.6, &w.epk);
            let zen = respond_full(&c, &m.7, &w.en);
            let z_b = respond_full(&c, &r.rb, &r.bits);
            let z_dummy = respond_full(
                &c,
                core::slice::from_ref(&r.rdummy),
                core::slice::from_ref(&one),
            );
            let z_e_b = respond_full(&c, &r.reb, &r.e_b);
            let small: Vec<Poly> = zsk
                .iter()
                .chain(zrv.iter())
                .chain(zrm.iter())
                .chain(zev.iter())
                .chain(zem.iter())
                .chain(zepk.iter())
                .chain(zen.iter())
                .chain(z_e_b.iter())
                .copied()
                .collect();
            small_blocks.push(small);
            let _ = one;
            in_resp.push([za, zsk, zrv, zrm, zev, zem, zepk, zen].concat());
            in_range_resp.push([z_b, z_dummy, z_e_b].concat());
        }
        for ((w, m), r) in wit
            .outputs
            .iter()
            .zip(out_masks.iter())
            .zip(out_range.iter())
        {
            let za = respond_full(&c, &m.0, core::slice::from_ref(&w.a));
            let zrv = respond_full(&c, &m.1, &w.rv);
            let zrm = respond_full(&c, &m.2, &w.rm);
            let zev = respond_full(&c, &m.3, &w.ev);
            let zem = respond_full(&c, &m.4, &w.em);
            let z_b = respond_full(&c, &r.rb, &r.bits);
            let z_dummy = respond_full(
                &c,
                core::slice::from_ref(&r.rdummy),
                core::slice::from_ref(&one),
            );
            let z_e_b = respond_full(&c, &r.reb, &r.e_b);
            let small: Vec<Poly> = zrv
                .iter()
                .chain(zrm.iter())
                .chain(zev.iter())
                .chain(zem.iter())
                .chain(z_e_b.iter())
                .copied()
                .collect();
            small_blocks.push(small);
            out_resp.push([za, zrv, zrm, zev, zem].concat());
            out_range_resp.push([z_b, z_dummy, z_e_b].concat());
        }
        if !small_blocks.iter().all(|b| small_ok(&[b])) {
            continue;
        }
        let mut out: Vec<u8> = vec![0; total];
        put_u8(&mut out, 0, PROOF_VERSION_V9);
        put_u8(&mut out, 1, u8_of(n_in));
        put_u8(&mut out, 2, u8_of(n_out));
        let mut off: usize = 3;
        for x in &d_in {
            put_at(&mut out, off, x)?;
            off += 32;
        }
        for x in &d_out {
            put_at(&mut out, off, x)?;
            off += 32;
        }
        put_at(&mut out, off, &d_bal)?;
        off += 32;
        for x in &d_b {
            put_at(&mut out, off, x)?;
            off += 32;
        }
        for r in in_range.iter().chain(out_range.iter()) {
            off = pack_at(&mut out, off, 20, &r.c_b, true)?;
            off = pack_at(&mut out, off, 1, core::slice::from_ref(&r.t0), true)?;
            off = pack_at(&mut out, off, 1, core::slice::from_ref(&r.t1), true)?;
        }
        for r in &in_resp {
            let mut pi: usize = 0;
            for (i, b) in IN_BLOCKS.iter().enumerate() {
                let block = r.get(pi..pi + b).ok_or(Error::MalformedEncoding)?;
                off = pack_at(&mut out, off, *b, block, i == 0)?;
                pi += b;
            }
        }
        for r in &out_resp {
            let mut pi: usize = 0;
            for (i, b) in OUT_BLOCKS.iter().enumerate() {
                let block = r.get(pi..pi + b).ok_or(Error::MalformedEncoding)?;
                off = pack_at(&mut out, off, *b, block, i == 0)?;
                pi += b;
            }
        }
        for r in in_range_resp.iter().chain(out_range_resp.iter()) {
            let z_b = r.get(0..20).ok_or(Error::MalformedEncoding)?;
            off = pack_at(&mut out, off, 20, z_b, true)?;
            let z_dummy = r.get(20..21).ok_or(Error::MalformedEncoding)?;
            off = pack_at(&mut out, off, 1, z_dummy, true)?;
            let z_e_b = r.get(21..41).ok_or(Error::MalformedEncoding)?;
            off = pack_at(&mut out, off, 20, z_e_b, false)?;
        }
        put_at(&mut out, off, salt)?;
        return Ok(TransferProof { bytes: out });
    }
    Err(Error::SamplingExhausted)
}

/// Verify a transfer proof against all note statements and the fee.
///
/// # Errors
/// * [`Error::MalformedEncoding`] on parse/length/version failure.
/// * [`Error::VerificationFailed`] on any equation, aggregate balance,
///   challenge, or response-bound failure.
/// * [`Error::InvalidParams`] on shape/matrix mismatch.
/// * [`Error::TranscriptError`] if `ctx.len() > 2048`.
#[allow(clippy::too_many_lines)]
#[allow(clippy::large_stack_arrays)]
#[inline]
pub fn verify_transfer(
    pin: &PreparedIn,
    pout: &PreparedOut,
    stmt: &TransferStmt,
    proof: &TransferProof,
    ctx: &[u8],
) -> Result<()> {
    check_shape(stmt)?;
    ensure_shared(pin, pout)?;
    if ctx.len() > 2048 {
        return Err(Error::TranscriptError);
    }
    if proof.n_in() != stmt.inputs.len() || proof.n_out() != stmt.outputs.len() {
        return Err(Error::MalformedEncoding);
    }
    let raw = proof.to_bytes();
    let n_in = stmt.inputs.len();
    let n_out = stmt.outputs.len();
    if raw.len() != proof_len(n_in, n_out)? {
        return Err(Error::MalformedEncoding);
    }
    let mut off: usize = 3;
    let mut d_in: Vec<[u8; 32]> = Vec::with_capacity(4 * n_in);
    for _ in 0..4 * n_in {
        d_in.push(read32(raw, off));
        off += 32;
    }
    let mut d_out: Vec<[u8; 32]> = Vec::with_capacity(2 * n_out);
    for _ in 0..2 * n_out {
        d_out.push(read32(raw, off));
        off += 32;
    }
    let d_bal: [u8; 32] = read32(raw, off);
    off += 32;
    let notes = n_in + n_out;
    let mut d_b: Vec<[u8; 32]> = Vec::with_capacity(notes);
    for _ in 0..notes {
        d_b.push(read32(raw, off));
        off += 32;
    }
    let mut range_pub: Vec<(Commitment, Poly, Poly)> = Vec::with_capacity(notes);
    let mut range_hashes: Vec<[u8; 32]> = Vec::with_capacity(notes);
    for _ in 0..notes {
        let mut c_b: Commitment = [[0; NCOEFFS]; 20];
        let c_end = off
            .checked_add(20 * Z_POLY_BYTES)
            .ok_or(Error::MalformedEncoding)?;
        unpack_full_slice(
            raw.get(off..c_end).ok_or(Error::MalformedEncoding)?,
            &mut c_b,
        )?;
        off = c_end;
        let mut t0: [Poly; 1] = [[0; NCOEFFS]; 1];
        let t0_end = off
            .checked_add(Z_POLY_BYTES)
            .ok_or(Error::MalformedEncoding)?;
        unpack_full_slice(
            raw.get(off..t0_end).ok_or(Error::MalformedEncoding)?,
            &mut t0,
        )?;
        off = t0_end;
        let mut t1: [Poly; 1] = [[0; NCOEFFS]; 1];
        let t1_end = off
            .checked_add(Z_POLY_BYTES)
            .ok_or(Error::MalformedEncoding)?;
        unpack_full_slice(
            raw.get(off..t1_end).ok_or(Error::MalformedEncoding)?,
            &mut t1,
        )?;
        off = t1_end;
        let t0_first = t0.first().copied().ok_or(Error::MalformedEncoding)?;
        let t1_first = t1.first().copied().ok_or(Error::MalformedEncoding)?;
        range_hashes.push(range_pub_hash(&c_b, &t0_first, &t1_first));
        range_pub.push((c_b, t0_first, t1_first));
    }
    let salt: [u8; 32] = read32(
        raw,
        raw.len().checked_sub(32).ok_or(Error::MalformedEncoding)?,
    );
    let c_seed = transfer_challenge(
        pin,
        pout,
        stmt,
        ctx,
        &salt,
        &d_in,
        &d_out,
        &d_bal,
        &d_b,
        &range_hashes,
    )?;
    let c = expand_challenge_full(&c_seed);
    if !challenge_invertible(&c) {
        return Err(Error::VerificationFailed);
    }

    let mut sum_rv_resp: [Poly; 20] = [[0; NCOEFFS]; 20];
    let mut sum_noise_resp: [Poly; 20] = [[0; NCOEFFS]; 20];
    let mut za_in: Vec<[Poly; 1]> = Vec::with_capacity(n_in);
    let mut za_out: Vec<[Poly; 1]> = Vec::with_capacity(n_out);
    for (i, s) in stmt.inputs.iter().enumerate() {
        let mut za: [Poly; 1] = [[0; NCOEFFS]; 1];
        let mut zsk: [Poly; 20] = [[0; NCOEFFS]; 20];
        let mut zrv: [Poly; 20] = [[0; NCOEFFS]; 20];
        let mut zrm: [Poly; 20] = [[0; NCOEFFS]; 20];
        let mut zev: [Poly; 20] = [[0; NCOEFFS]; 20];
        let mut zem: [Poly; 20] = [[0; NCOEFFS]; 20];
        let mut zepk: [Poly; 20] = [[0; NCOEFFS]; 20];
        let mut zen: [Poly; 20] = [[0; NCOEFFS]; 20];
        let mut p: usize = 0;
        for (b, n) in IN_BLOCKS.iter().enumerate() {
            let end = p + n * Z_POLY_BYTES;
            let dst: &mut [Poly] = match b {
                0 => &mut za,
                1 => &mut zsk,
                2 => &mut zrv,
                3 => &mut zrm,
                4 => &mut zev,
                5 => &mut zem,
                6 => &mut zepk,
                _ => &mut zen,
            };
            let src = raw
                .get(off..off + end - p)
                .ok_or(Error::MalformedEncoding)?;
            if b == 0 {
                unpack_full_slice(src, dst)?;
            } else {
                unpack_slice(src, dst)?;
            }
            off += end - p;
            p = end;
        }
        if !small_ok(&[&zsk, &zrv, &zrm, &zev, &zem, &zepk, &zen]) {
            return Err(Error::VerificationFailed);
        }
        let za0 = za.first().copied().ok_or(Error::MalformedEncoding)?;
        za_in.push(za);
        let cvp = {
            let mut t = commit_precomputed(pin.antt_v(), &zrv);
            t = add_broadcast(&t, &za0);
            add_noise(&t, &zev)
        };
        let cm_eff = sub_commit(&s.cm, &commit_precomputed(pin.antt_pk(), &s.pk));
        let cmp = {
            let mut t = commit_precomputed(pin.antt_m(), &zrm);
            t = add_broadcast(&t, &za0);
            add_noise(&t, &zem)
        };
        let pkp = add_noise(&commit_precomputed(pin.antt_p(), &zsk), &zepk);
        let np = add_noise(&commit_precomputed(pin.antt_n(), &zsk), &zen);
        let vals = [
            sub_commit(&cvp, &mul_commit_full(&c, &s.cv)),
            sub_commit(&cmp, &mul_commit_full(&c, &cm_eff)),
            sub_commit(&pkp, &mul_commit_full(&c, &s.pk)),
            sub_commit(&np, &mul_commit_full(&c, &s.n)),
        ];
        for (j, x) in vals.iter().enumerate() {
            let want = d_in
                .get(i * 4 + j)
                .copied()
                .ok_or(Error::MalformedEncoding)?;
            if hash(&commitment_bytes(x)) != want {
                return Err(Error::VerificationFailed);
            }
        }
        sum_polys(&mut sum_rv_resp, &zrv, false);

        sum_polys(&mut sum_noise_resp, &zev, false);
    }
    for (i, s) in stmt.outputs.iter().enumerate() {
        let mut za: [Poly; 1] = [[0; NCOEFFS]; 1];
        let mut zrv: [Poly; 20] = [[0; NCOEFFS]; 20];
        let mut zrm: [Poly; 20] = [[0; NCOEFFS]; 20];
        let mut zev: [Poly; 20] = [[0; NCOEFFS]; 20];
        let mut zem: [Poly; 20] = [[0; NCOEFFS]; 20];
        let mut p: usize = 0;
        for (b, n) in OUT_BLOCKS.iter().enumerate() {
            let end = p + n * Z_POLY_BYTES;
            let dst: &mut [Poly] = match b {
                0 => &mut za,
                1 => &mut zrv,
                2 => &mut zrm,
                3 => &mut zev,
                _ => &mut zem,
            };
            let src = raw
                .get(off..off + end - p)
                .ok_or(Error::MalformedEncoding)?;
            if b == 0 {
                unpack_full_slice(src, dst)?;
            } else {
                unpack_slice(src, dst)?;
            }
            off += end - p;
            p = end;
        }
        if !small_ok(&[&zrv, &zrm, &zev, &zem]) {
            return Err(Error::VerificationFailed);
        }
        let za0 = za.first().copied().ok_or(Error::MalformedEncoding)?;
        za_out.push(za);
        let cvp = {
            let mut t = commit_precomputed(pout.antt_v(), &zrv);
            t = add_broadcast(&t, &za0);
            add_noise(&t, &zev)
        };
        let cm_eff = sub_commit(&s.cm, &commit_precomputed(pout.antt_pk(), &s.recipient));
        let cmp = {
            let mut t = commit_precomputed(pout.antt_m(), &zrm);
            t = add_broadcast(&t, &za0);
            add_noise(&t, &zem)
        };
        let vals = [
            sub_commit(&cvp, &mul_commit_full(&c, &s.cv)),
            sub_commit(&cmp, &mul_commit_full(&c, &cm_eff)),
        ];
        for (j, x) in vals.iter().enumerate() {
            let want = d_out
                .get(i * 2 + j)
                .copied()
                .ok_or(Error::MalformedEncoding)?;
            if hash(&commitment_bytes(x)) != want {
                return Err(Error::VerificationFailed);
            }
        }
        sum_polys(&mut sum_rv_resp, &zrv, true);

        sum_polys(&mut sum_noise_resp, &zev, true);
    }
    let mut range_resp: Vec<([Poly; BITS], [Poly; 1], [Poly; 20])> =
        Vec::with_capacity(n_in + n_out);
    for _ in 0..(n_in + n_out) {
        let mut z_b: [Poly; BITS] = [[0; NCOEFFS]; BITS];
        let z_b_end = off
            .checked_add(BITS * Z_POLY_BYTES)
            .ok_or(Error::MalformedEncoding)?;
        unpack_full_slice(
            raw.get(off..z_b_end).ok_or(Error::MalformedEncoding)?,
            &mut z_b,
        )?;
        off = z_b_end;
        let mut z_dummy: [Poly; 1] = [[0; NCOEFFS]; 1];
        let dummy_end = off
            .checked_add(Z_POLY_BYTES)
            .ok_or(Error::MalformedEncoding)?;
        unpack_full_slice(
            raw.get(off..dummy_end).ok_or(Error::MalformedEncoding)?,
            &mut z_dummy,
        )?;
        off = dummy_end;
        let mut z_e_b: [Poly; 20] = [[0; NCOEFFS]; 20];
        let z_e_b_end = off
            .checked_add(20 * Z_POLY_BYTES)
            .ok_or(Error::MalformedEncoding)?;
        unpack_slice(
            raw.get(off..z_e_b_end).ok_or(Error::MalformedEncoding)?,
            &mut z_e_b,
        )?;
        off = z_e_b_end;
        range_resp.push((z_b, z_dummy, z_e_b));
    }
    let expected_end: usize = raw.len().checked_sub(32).ok_or(Error::MalformedEncoding)?;
    if off != expected_end {
        return Err(Error::MalformedEncoding);
    }
    for (((c_b, t0, t1), (z_b, z_dummy, z_e_b)), (za, digest)) in range_pub
        .iter()
        .zip(range_resp.iter())
        .zip(za_in.iter().zip(d_b.iter()))
        .take(n_in)
    {
        let za_first = za.first().ok_or(Error::MalformedEncoding)?;
        let z_dummy_first = z_dummy.first().ok_or(Error::MalformedEncoding)?;
        if !check_range(za_first, z_b, z_dummy_first, z_e_b, c_b, t0, t1, &c, digest) {
            return Err(Error::VerificationFailed);
        }
    }
    for (((c_b, t0, t1), (z_b, z_dummy, z_e_b)), (za, digest)) in range_pub
        .iter()
        .skip(n_in)
        .zip(range_resp.iter().skip(n_in))
        .zip(za_out.iter().zip(d_b.iter().skip(n_in)))
    {
        let za_first = za.first().ok_or(Error::MalformedEncoding)?;
        let z_dummy_first = z_dummy.first().ok_or(Error::MalformedEncoding)?;
        if !check_range(za_first, z_b, z_dummy_first, z_e_b, c_b, t0, t1, &c, digest) {
            return Err(Error::VerificationFailed);
        }
    }

    let mut stmt_sum: Commitment = [[0; NCOEFFS]; 20];
    for s in &stmt.inputs {
        for (acc, p) in stmt_sum.iter_mut().zip(s.cv.iter()) {
            for (a, b) in acc.iter_mut().zip(p.iter()) {
                *a = add_mod(*a, *b);
            }
        }
    }
    for s in &stmt.outputs {
        for (acc, p) in stmt_sum.iter_mut().zip(s.cv.iter()) {
            for (a, b) in acc.iter_mut().zip(p.iter()) {
                *a = sub_mod(*a, *b);
            }
        }
    }
    for row in &mut stmt_sum {
        if let Some(fee_slot) = row.first_mut() {
            *fee_slot = sub_mod(*fee_slot, stmt.fee % Q);
        }
    }
    let az = commit_precomputed(pin.antt_v(), &sum_rv_resp);
    let t1_bal = add_noise(&az, &sum_noise_resp);
    let bal = sub_commit(&t1_bal, &mul_commit_full(&c, &stmt_sum));
    if hash(&commitment_bytes(&bal)) != d_bal {
        return Err(Error::VerificationFailed);
    }
    if off != expected_end {
        return Err(Error::MalformedEncoding);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::missing_panics_doc)]
mod tests {
    use super::*;
    use crate::v9::commit::commit;
    use crate::v9::mixed::{
        derive_mats_in, prepare_in, prepare_out, sample_in_for, sample_out_for, MatsIn, MatsOut,
    };

    const CTX: &[u8] = b"v9-transfer-ctx";
    const ENTROPY: [u8; 32] = [0xD4; 32];

    fn bits_of(amount: u32) -> Poly {
        let mut b: Poly = [0; NCOEFFS];
        for (k, c) in b.iter_mut().take(20).enumerate() {
            *c = (amount >> k) & 1;
        }
        b
    }

    fn amount_elem(amount: u32) -> Poly {
        let mut a: Poly = [0; NCOEFFS];
        a[0] = amount;
        a
    }

    fn add_comm(mut a: Commitment, b: &Commitment) -> Commitment {
        for (dst, src) in a.iter_mut().zip(b.iter()) {
            for (d, s) in dst.iter_mut().zip(src.iter()) {
                *d = add_mod(*d, *s);
            }
        }
        a
    }

    fn rebuild_out(
        mo: &MatsOut,
        mut w: WitnessOut,
        recipient: &Commitment,
        amount: u32,
    ) -> (WitnessOut, StmtOut) {
        w.b = bits_of(amount);
        w.a = amount_elem(amount);
        let cv = add_noise(&add_broadcast(&commit(&mo.av, &w.rv), &w.a), &w.ev);
        let cm0 = add_noise(&add_broadcast(&commit(&mo.am, &w.rm), &w.a), &w.em);
        let link = commit(&mo.apk, recipient);
        let cm = add_comm(cm0, &link);
        (
            w,
            StmtOut {
                cv,
                cm,
                recipient: *recipient,
            },
        )
    }

    fn make_input(mi: &MatsIn, seed: &[u8; 32], amount: u32) -> (WitnessIn, StmtIn) {
        let (mut w, s) = sample_in_for(mi, seed);
        w.b = bits_of(amount);
        w.a = amount_elem(amount);
        let cv = add_noise(&add_broadcast(&commit(&mi.av, &w.rv), &w.a), &w.ev);
        let cm0 = add_noise(&add_broadcast(&commit(&mi.am, &w.rm), &w.a), &w.em);
        let link = commit(&mi.apk, &s.pk);
        let cm = add_comm(cm0, &link);
        (
            w,
            StmtIn {
                cv,
                cm,
                pk: s.pk,
                n: s.n,
            },
        )
    }

    pub(super) fn setup() -> (PreparedIn, PreparedOut, TransferStmt, TransferWitness) {
        let mi = derive_mats_in(&[11; 32]).expect("mats");
        // The transfer aggregate uses one value matrix for inputs and
        // outputs: share av/am/apk (as the chain does).
        let mo = MatsOut {
            av: mi.av.clone(),
            am: mi.am.clone(),
            apk: mi.apk.clone(),
        };
        let pin = prepare_in(&mi);
        let pout = prepare_out(&mo);
        let (wi, si) = make_input(&mi, &[22; 32], 1000);
        let (wo0, _) = sample_out_for(&mo, &si.pk, &[23; 32]);
        let (wo, so) = rebuild_out(&mo, wo0, &si.pk, 993);
        let stmt = TransferStmt {
            inputs: vec![si],
            outputs: vec![so],
            fee: 7,
        };
        let wit = TransferWitness {
            inputs: vec![wi],
            outputs: vec![wo],
        };
        (pin, pout, stmt, wit)
    }

    #[test]
    fn transfer_roundtrip_and_balance() {
        let (pin, pout, stmt, wit) = setup();
        assert!(check_relation_in_prepared(
            &pin,
            &wit.inputs[0],
            &stmt.inputs[0]
        ));
        assert!(check_relation_out_prepared(
            &pout,
            &wit.outputs[0],
            &stmt.outputs[0]
        ));
        let mut made = None;
        for i in 0..100u32 {
            let mut salt: [u8; 32] = [0x81; 32];
            salt[..4].copy_from_slice(&i.to_le_bytes());
            if let Ok(p) = prove_transfer(&pin, &pout, &stmt, &wit, &salt, CTX, &ENTROPY) {
                made = Some(p);
                break;
            }
        }
        let p = made.expect("proof");
        assert_eq!(p.n_in(), 1);
        assert_eq!(p.n_out(), 1);
        assert_eq!(p.to_bytes().len(), proof_len(1, 1).expect("len"));
        verify_transfer(&pin, &pout, &stmt, &p, CTX).expect("verify");
        // Wrong fee rejects.
        let mut bad = stmt.clone();
        bad.fee += 1;
        assert!(verify_transfer(&pin, &pout, &bad, &p, CTX).is_err());
        // Wrong ctx rejects.
        assert!(verify_transfer(&pin, &pout, &stmt, &p, b"other").is_err());
        // Tamper a response byte rejects.
        let mut raw = p.to_bytes().to_vec();
        let idx = raw.len() / 2;
        raw[idx] ^= 1;
        let bad = TransferProof::from_slice(&raw).expect("shape");
        assert!(verify_transfer(&pin, &pout, &stmt, &bad, CTX).is_err());
        // Wrong statement cv rejects.
        let mut bad_stmt = stmt;
        bad_stmt.inputs[0].cv[0][0] ^= 1;
        assert!(verify_transfer(&pin, &pout, &bad_stmt, &p, CTX).is_err());
    }

    #[test]
    fn range_quadratic_rejects_non_unit() {
        // Direct anchor: a non-unit "bit" (s=2) satisfies the amount
        // relation but must fail the quadratic identity.
        let c: Poly = [1; NCOEFFS];
        let mut units: [Poly; BITS] = [[0; NCOEFFS]; BITS];
        units[1][0] = 2;
        let e_b: [Poly; 20] = [[0; NCOEFFS]; 20];
        let c_b: Commitment = commit_precomputed(range_ntt().expect("range ntt"), &units);
        let t1_b: Commitment = [[0; NCOEFFS]; 20];
        let d_b: [u8; 32] = hash(&commitment_bytes(&t1_b));
        let rb: [Poly; BITS] = [[0; NCOEFFS]; BITS];
        let rdummy: Poly = [0; NCOEFFS];
        let reb: [Poly; 20] = [[0; NCOEFFS]; 20];
        let z_b: Vec<Poly> = respond_full(&c, &rb, &units);
        let z_dummy: Vec<Poly> = respond_full(
            &c,
            core::slice::from_ref(&rdummy),
            core::slice::from_ref(&one_poly()),
        );
        let z_e_b: Vec<Poly> = respond_full(&c, &reb, &e_b);
        let (t0, t1) = range_t0_t1(&rb, &rdummy, &units);
        // a = (sum 2^k s_k + 2^20-1)/2; only s_1=2 contributes.
        let a_val: u32 = mul_mod(add_mod(2, (1 << 20) - 1), Q.div_ceil(2));
        let mut a_poly: Poly = [0; NCOEFFS];
        a_poly[0] = a_val;
        let za: Vec<Poly> = respond_full(
            &c,
            core::slice::from_ref(&rdummy),
            core::slice::from_ref(&a_poly),
        );
        assert!(!check_range(
            &za[0],
            &z_b,
            &z_dummy[0],
            &z_e_b,
            &c_b,
            &t0,
            &t1,
            &c,
            &d_b
        ));
    }

    #[test]
    fn transfer_wire_limits() {
        assert_eq!(proof_len(8, 8).expect("max"), MAX_PROOF_BYTES);
        let mut raw = vec![0u8; MAX_PROOF_BYTES];
        raw[0] = PROOF_VERSION_V9;
        raw[1] = 8;
        raw[2] = 8;
        assert!(TransferProof::from_slice(&raw).is_ok());
        assert!(proof_len(0, 1).is_err());
        assert!(proof_len(9, 1).is_err());
        assert!(proof_len(1, 0).is_err());
        assert!(proof_len(1, 9).is_err());
    }

    #[test]
    fn transfer_1x2_roundtrip() {
        let mi = derive_mats_in(&[11; 32]).expect("mats");
        let mo = MatsOut {
            av: mi.av.clone(),
            am: mi.am.clone(),
            apk: mi.apk.clone(),
        };
        let pin = prepare_in(&mi);
        let pout = prepare_out(&mo);
        let (wi, si) = make_input(&mi, &[61; 32], 1000);
        let recipient = si.pk;
        let (wo0, so0) = {
            let (w, _) = sample_out_for(&mo, &recipient, &[62; 32]);
            rebuild_out(&mo, w, &recipient, 500)
        };
        let (wo1, so1) = {
            let (w, _) = sample_out_for(&mo, &recipient, &[63; 32]);
            rebuild_out(&mo, w, &recipient, 493)
        };
        let stmt = TransferStmt {
            inputs: vec![si],
            outputs: vec![so0, so1],
            fee: 7,
        };
        let wit = TransferWitness {
            inputs: vec![wi],
            outputs: vec![wo0, wo1],
        };
        let mut made = None;
        for i in 0..200u32 {
            let mut salt: [u8; 32] = [0x85; 32];
            salt[..4].copy_from_slice(&i.to_le_bytes());
            if let Ok(p) = prove_transfer(&pin, &pout, &stmt, &wit, &salt, CTX, &ENTROPY) {
                made = Some(p);
                break;
            }
        }
        let p = made.expect("proof");
        assert_eq!(p.to_bytes().len(), proof_len(1, 2).expect("len"));
        verify_transfer(&pin, &pout, &stmt, &p, CTX).expect("verify 1x2");
    }

    #[test]
    fn transfer_multi_note_roundtrip() {
        let mi = derive_mats_in(&[11; 32]).expect("mats");
        let mo = MatsOut {
            av: mi.av.clone(),
            am: mi.am.clone(),
            apk: mi.apk.clone(),
        };
        let pin = prepare_in(&mi);
        let pout = prepare_out(&mo);
        let (wi0, si0) = make_input(&mi, &[41; 32], 600);
        let (wi1, si1) = make_input(&mi, &[42; 32], 400);
        let recipient = si0.pk;
        let (wo0, so0) = {
            let (w, _) = sample_out_for(&mo, &recipient, &[43; 32]);
            rebuild_out(&mo, w, &recipient, 500)
        };
        let (wo1, so1) = {
            let (w, _) = sample_out_for(&mo, &recipient, &[44; 32]);
            rebuild_out(&mo, w, &recipient, 493)
        };
        let stmt = TransferStmt {
            inputs: vec![si0, si1],
            outputs: vec![so0, so1],
            fee: 7,
        };
        let wit = TransferWitness {
            inputs: vec![wi0, wi1],
            outputs: vec![wo0, wo1],
        };
        assert!(value_balance_ok(&stmt, &wit).is_ok());
        let mut made = None;
        for i in 0..200u32 {
            let mut salt: [u8; 32] = [0x82; 32];
            salt[..4].copy_from_slice(&i.to_le_bytes());
            if let Ok(p) = prove_transfer(&pin, &pout, &stmt, &wit, &salt, CTX, &ENTROPY) {
                made = Some(p);
                break;
            }
        }
        let p = made.expect("proof");
        assert_eq!(p.to_bytes().len(), proof_len(2, 2).expect("len"));
        verify_transfer(&pin, &pout, &stmt, &p, CTX).expect("verify 2x2");
        // Swapping note order breaks the statement/response binding.
        let mut swapped = stmt;
        swapped.inputs.swap(0, 1);
        assert!(verify_transfer(&pin, &pout, &swapped, &p, CTX).is_err());
    }

    #[test]
    fn transfer_rejects_unbalanced_aggregate() {
        let (pin, pout, mut stmt, wit) = setup();
        // Amounts are 1000 in / 993 out; claim fee 0 instead of 7. The
        // per-note relations still hold, so only the aggregate can catch
        // this; generate with the balance guard disabled (test-only).
        stmt.fee = 0;
        let mut made = None;
        for i in 0..200u32 {
            let mut salt: [u8; 32] = [0x83; 32];
            salt[..4].copy_from_slice(&i.to_le_bytes());
            if let Ok(p) =
                prove_transfer_inner(&pin, &pout, &stmt, &wit, &salt, CTX, &ENTROPY, false)
            {
                made = Some(p);
                break;
            }
        }
        let p = made.expect("unchecked proof");
        assert!(
            verify_transfer(&pin, &pout, &stmt, &p, CTX).is_err(),
            "aggregate accepted an imbalanced transfer"
        );
    }

    #[test]
    fn transfer_mutation_and_wire_binding() {
        let (pin, pout, stmt, wit) = setup();
        let mut made = None;
        for i in 0..100u32 {
            let mut salt: [u8; 32] = [0x84; 32];
            salt[..4].copy_from_slice(&i.to_le_bytes());
            if let Ok(p) = prove_transfer(&pin, &pout, &stmt, &wit, &salt, CTX, &ENTROPY) {
                made = Some(p);
                break;
            }
        }
        let p = made.expect("proof");
        let raw = p.to_bytes().to_vec();
        let mut positions: Vec<usize> = (1..raw.len() - 1).step_by(4093).collect();
        let range_start = 3 + 128 + 64 + 32 + 64;
        let existing_start = range_start + 4400;
        let range_resp_start = existing_start + 28_200 + 16_200;
        positions.extend([
            1,
            2,
            3,
            4,
            130,
            131,
            194,
            195,
            226,
            227,
            228,
            range_start,
            range_start + 1,
            range_start + 2_200,
            range_start + 4_399,
            existing_start,
            range_resp_start,
            range_resp_start + 1,
            range_resp_start + 4_000,
            range_resp_start + 8_100,
            raw.len() - 33,
            raw.len() - 32,
            raw.len() - 1,
        ]);
        positions.sort_unstable();
        positions.dedup();
        for idx in positions {
            if idx >= raw.len() {
                continue;
            }
            let mut tmp = raw.clone();
            tmp[idx] ^= 1 << (idx % 8);
            let res = TransferProof::from_slice(&tmp)
                .and_then(|pp| verify_transfer(&pin, &pout, &stmt, &pp, CTX));
            assert!(res.is_err(), "mutant {idx} accepted");
        }
        // Truncation and count/length mismatch.
        assert!(TransferProof::from_slice(&raw[..raw.len() - 1]).is_err());
        let mut bad = raw;
        bad[1] = 2;
        assert!(TransferProof::from_slice(&bad).is_err());
        // Wrong matrix pair (different value matrix) refuses.
        let other_mi = derive_mats_in(&[77; 32]).expect("mats");
        let other_pin = prepare_in(&other_mi);
        assert!(verify_transfer(&other_pin, &pout, &stmt, &p, CTX).is_err());
    }

    #[test]
    fn transfer_refuses_bad_witness_and_shape() {
        let (pin, pout, mut stmt, wit) = setup();
        stmt.fee = MAX_FEE_V9 + 1;
        assert_eq!(
            prove_transfer(&pin, &pout, &stmt, &wit, &[1; 32], CTX, &ENTROPY),
            Err(Error::InvalidParams)
        );
        let (pin, pout, stmt, mut wit) = setup();
        wit.inputs[0].ev[0][0] = 6;
        assert_eq!(
            prove_transfer(&pin, &pout, &stmt, &wit, &[1; 32], CTX, &ENTROPY),
            Err(Error::UnsatisfiedRelation)
        );
        let (pin, pout, stmt, mut wit) = setup();
        wit.outputs[0].a[0] = wit.outputs[0].a[0].wrapping_add(1);
        assert_eq!(
            prove_transfer(&pin, &pout, &stmt, &wit, &[1; 32], CTX, &ENTROPY),
            Err(Error::UnsatisfiedRelation)
        );
        let (pin, pout, stmt, wit) = setup();
        assert_eq!(
            prove_transfer(&pin, &pout, &stmt, &wit, &[1; 32], CTX, &[0; 32]),
            Err(Error::EntropyRequired)
        );
        let mut empty = stmt;
        empty.inputs.clear();
        assert_eq!(
            prove_transfer(&pin, &pout, &empty, &wit, &[1; 32], CTX, &ENTROPY),
            Err(Error::InvalidParams)
        );
        let mut raw = vec![0u8; 3];
        raw[0] = PROOF_VERSION_V9;
        raw[1] = 1;
        raw[2] = 1;
        assert!(TransferProof::from_slice(&raw).is_err());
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
    use super::tests::setup;
    use super::*;

    const CTX: &[u8] = b"v9-transfer-edge";

    #[test]
    fn constructors_debug_and_shape_errors() {
        let (pin, pout, stmt, wit) = setup();
        let _ = TransferStmt::new(stmt.inputs.clone(), stmt.outputs.clone(), stmt.fee);
        let _ = TransferWitness::new(wit.inputs.clone(), wit.outputs.clone());
        assert!(format!("{wit:?}").contains("redacted"));
        assert_eq!(proof_len(0, 1), Err(Error::InvalidParams));
        assert_eq!(proof_len(9, 1), Err(Error::InvalidParams));
        assert_eq!(proof_len(1, 0), Err(Error::InvalidParams));
        assert_eq!(proof_len(1, 9), Err(Error::InvalidParams));
        let mut scratch = [0u8; 100];
        assert!(pack_at(&mut scratch, 0, 2, &[], true).is_err());
        assert!(TransferProof::from_slice(&[]).is_err());
        assert!(TransferProof::from_slice(&[0u8; 3]).is_err());
        assert!(TransferProof::from_slice(&[PROOF_VERSION_V9, 0, 1]).is_err());

        let mut a: Poly = [0; NCOEFFS];
        a[0] = Q - 1;
        assert_eq!(amount_value(&a), Err(Error::UnsatisfiedRelation));
        let mut a: Poly = [0; NCOEFFS];
        a[1] = 1;
        assert_eq!(amount_value(&a), Err(Error::UnsatisfiedRelation));

        let bad = TransferProof {
            bytes: vec![PROOF_VERSION_V9, 1, 1],
        };
        assert_eq!(bad.n_in(), 1);
        assert_eq!(bad.n_out(), 1);
        assert_eq!(
            verify_transfer(&pin, &pout, &stmt, &bad, CTX),
            Err(Error::MalformedEncoding)
        );
        assert!(TransferProof::from_slice(&bad.bytes).is_err());
        let _ = ensure_shared(&pin, &pout);

        let mut bad_wit = wit;
        bad_wit.outputs[0].a[0] = bad_wit.outputs[0].a[0].wrapping_add(1);
        assert_eq!(
            value_balance_ok(&stmt, &bad_wit),
            Err(Error::UnsatisfiedRelation)
        );
    }

    #[test]
    fn context_count_and_length_guards() {
        let (pin, pout, stmt, wit) = setup();
        assert_eq!(
            prove_transfer_inner(
                &pin,
                &pout,
                &stmt,
                &wit,
                &[1; 32],
                &[0u8; 2049],
                &[2; 32],
                true
            ),
            Err(Error::TranscriptError)
        );
        let mut stmt_bad = stmt.clone();
        stmt_bad.inputs.push(stmt.inputs[0]);
        assert_eq!(
            prove_transfer(&pin, &pout, &stmt_bad, &wit, &[1; 32], CTX, &[2; 32]),
            Err(Error::InvalidParams)
        );

        let p = TransferProof { bytes: vec![0; 3] };
        assert!(verify_transfer(&pin, &pout, &stmt, &p, CTX).is_err());
        let p = TransferProof {
            bytes: vec![PROOF_VERSION_V9, 9, 1],
        };
        assert!(verify_transfer(&pin, &pout, &stmt, &p, CTX).is_err());
        let mut raw = vec![0u8; 3];
        raw[0] = PROOF_VERSION_V9;
        raw[1] = 1;
        raw[2] = 1;
        let p = TransferProof { bytes: raw };
        assert_eq!(
            verify_transfer(&pin, &pout, &stmt, &p, &[0u8; 2049]),
            Err(Error::TranscriptError)
        );
    }

    #[test]
    fn digest_tampering_is_rejected() {
        let (pin, pout, stmt, wit) = setup();
        let mut made = None;
        for i in 0..200u32 {
            let mut salt = [0x91; 32];
            salt[..4].copy_from_slice(&i.to_le_bytes());
            if let Ok(p) = prove_transfer(&pin, &pout, &stmt, &wit, &salt, CTX, &[0x92; 32]) {
                made = Some(p);
                break;
            }
        }
        let p = made.expect("proof");
        let raw = p.to_bytes();
        for off in [3, 3 + 128, 3 + 128 + 64, 3 + 128 + 64 + 32] {
            let mut bad = raw.to_vec();
            bad[off] ^= 1;
            let bad = TransferProof::from_slice(&bad).expect("shape");
            assert!(verify_transfer(&pin, &pout, &stmt, &bad, CTX).is_err());
        }
    }
}

#[cfg(kani)]
mod kani_v9 {
    use super::*;

    /// Binary inputs produce unit encodings with only coefficient 0 set.
    #[kani::proof]
    fn h_v9_unit_vector_exact() {
        let mut b: Poly = [0; NCOEFFS];
        for c in &mut b {
            *c = kani::any();
            let v = centered(*c);
            kani::assume(v == 0 || v == 1);
        }
        let units = unit_vector(&b);
        for p in &units {
            assert!(p[0] == 1 || p[0] == Q - 1);
            for v in p.iter().skip(1) {
                assert_eq!(*v, 0);
            }
        }
    }

    /// All valid transfer shapes fit the fixed wire bound without overflow.
    #[kani::proof]
    fn h_v9_proof_len_bounded() {
        let n_in: usize = kani::any();
        let n_out: usize = kani::any();
        kani::assume(n_in >= 1 && n_in <= MAX_IN);
        kani::assume(n_out >= 1 && n_out <= MAX_OUT);
        let len = proof_len(n_in, n_out);
        assert!(len.is_ok());
        if let Ok(n) = len {
            assert!(n <= MAX_PROOF_BYTES);
        }
    }
}
