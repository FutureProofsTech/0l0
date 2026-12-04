// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! v9 statement-layer building blocks: 20-wide ternary keys, noisy LWE
//! addresses/serials, and noisy value/note commitments.
//!
//! This module is **not wired into the v8 transaction validator**. It is
//! the chain-side model for the v9 MLWE rebuild: `sq_pq::v9::mixed`
//! proves per-note equations and `sq_pq::v9::transfer` proves the
//! transfer-level linear balance (no caller-supplied `Δe`) plus the
//! verifier-enforced Path-A range equations (unit encoding, quadratic
//! aggregation, amount relation). Independent review and Sage
//! certification are still required before a production label.
//!
//! `V9Tx` models the tx layer (transfer proof + Merkle paths + serial
//! ids + spent set). `V9Tx::validate_consensus` checks the full v9
//! transfer proof; production `tx`/ledger/wallet wiring is still v8.
//!
//! Keys/serials use deterministic small noise derived from the key and
//! chain id (the wallet regenerates it; no extra secret file). The
//! separation argument for PRF-derived noise still needs review.

// Strict gates for the active v9 chain module. std/alloc isolation is not
// part of this crate's contract (the ledger is std by design); every
// safety/panic/style gate is enforced. Test harnesses are exempt only for
// std/panic/indexing needs that never reach production paths.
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
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::as_conversions,
        clippy::cast_lossless,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::float_arithmetic,
        clippy::many_single_char_names
    )
)]

#[cfg(loom)]
use loom::sync::{Arc, Mutex};
use std::collections::{HashMap, HashSet};
#[cfg(loom)]
use std::sync::OnceLock;
#[cfg(not(loom))]
use std::sync::{Arc, Mutex, OnceLock};

use sq_pq::error::{Error, Result};
use sq_pq::hash::{hash, xof_into};
use sq_pq::params_v9::{M_COLS_V9, NOISE_ETA_V9, N_ROWS_V9, Q_V9};
use sq_pq::v9::commit::{
    add_noise, commit_precomputed, derive_matrix, twisted_ntt_matrix, Commitment, MatrixA,
    MatrixNtt, M, N,
};
use sq_pq::v9::mixed::{
    prepare_in, prepare_out, prove_in_prepared, verify_in_prepared, MatsIn, MatsOut, MixedProofIn,
    PreparedIn, PreparedOut, StmtIn, StmtOut, WitnessIn, WitnessOut,
};
use sq_pq::v9::prover::flat_commitment;
use sq_pq::v9::ring::{add_mod, centered, Poly, NCOEFFS, Q};
use sq_pq::v9::transfer::{
    prove_transfer, verify_transfer, TransferProof, TransferStmt, TransferWitness,
};

use crate::merkle::{note_leaf, verify_path, MerklePath};
use crate::nullifier::SerialId;

/// Key width (20 ternary polynomials).
pub const V9_SK_POLYS: usize = V9_M;
/// Address width (20 polynomials).
pub const V9_ADDR_POLYS: usize = V9_N;
/// Serial width (20 polynomials).
pub const V9_SERIAL_POLYS: usize = V9_N;
/// Maximum amount per note (`2^20`).
pub const V9_MAX_AMOUNT: u32 = 1 << 20;
/// Maximum transparent fee (`2^20`).
pub const V9_MAX_FEE: u32 = 1 << 20;
/// Max input notes per transfer (matches the v8 consensus cap).
pub const V9_MAX_IN: usize = 8;
/// Max output notes per transfer.
pub const V9_MAX_OUT: usize = 8;

const V9_M: usize = M;
const V9_N: usize = N;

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
const _: () = {
    assert!(V9_MAX_AMOUNT < Q_V9);
    assert!(V9_MAX_FEE < Q_V9);
    assert!(M_COLS_V9 == 20 && N_ROWS_V9 == 20);
};

/// Domain tags (distinct from every proof/matrix/noise stream).
const TAG_KEY: u8 = 0x6B;
const TAG_ADDR_NOISE: &[u8] = b"0l0-chain/v9/address-noise";
const TAG_SERIAL_NOISE: &[u8] = b"0l0-chain/v9/serial-noise";
const TAG_NOTE_RV: u8 = 0x91;
const TAG_NOTE_RM: u8 = 0x92;
const TAG_NOTE_EV: u8 = 0x93;
const TAG_NOTE_EM: u8 = 0x94;

/// v9 spending key: ternary coefficients.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct V9SpendKey(pub [Poly; V9_SK_POLYS]);

impl V9SpendKey {
    /// Build a spending key from its 20 polynomials.
    #[must_use]
    #[inline]
    pub const fn new(polys: [Poly; V9_SK_POLYS]) -> Self {
        Self(polys)
    }
}

impl core::fmt::Debug for V9SpendKey {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("V9SpendKey(<redacted>)")
    }
}

/// v9 address: `pk = A_p·sk + e_pk` (20 polys).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct V9Address(pub [Poly; V9_ADDR_POLYS]);

impl V9Address {
    /// Build an address from its 20 polynomials.
    #[must_use]
    #[inline]
    pub const fn new(polys: [Poly; V9_ADDR_POLYS]) -> Self {
        Self(polys)
    }
}

/// v9 serial: `n = A_n(cid)·sk + e_n` (20 polys).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct V9Serial(pub [Poly; V9_SERIAL_POLYS]);

impl V9Serial {
    /// Build a serial from its 20 polynomials.
    #[must_use]
    #[inline]
    pub const fn new(polys: [Poly; V9_SERIAL_POLYS]) -> Self {
        Self(polys)
    }
}

/// Cached chain matrix: original + twisted-NTT image (heap-backed).
struct ChainMatrix {
    a: Arc<MatrixA>,
    antt: Arc<MatrixNtt>,
}

#[allow(clippy::large_stack_frames)]
impl ChainMatrix {
    fn derive(seed: &[u8]) -> Self {
        // Deterministic retry: the first candidate is the frozen NUMS
        // matrix; a rejection (probability < 2^-100 per seed) advances to
        // a domain-separated candidate instead of panicking.
        let mut current: [u8; 32] = hash(seed);
        let mut attempt: u8 = 0;
        loop {
            if let Ok(a) = derive_matrix(&current) {
                let antt: Arc<MatrixNtt> = Arc::new(twisted_ntt_matrix(&a));
                return Self {
                    a: Arc::new(a),
                    antt,
                };
            }
            let mut pre: [u8; 33] = [0; 33];
            put_bytes(&mut pre, 0..32, &current);
            put_u8(&mut pre, 32, attempt);
            current = hash(&pre);
            attempt = attempt.wrapping_add(1);
        }
    }
}

static VALUE: OnceLock<ChainMatrix> = OnceLock::new();
static NOTE: OnceLock<ChainMatrix> = OnceLock::new();
static LINK: OnceLock<ChainMatrix> = OnceLock::new();
static ADDRESS: OnceLock<ChainMatrix> = OnceLock::new();

/// Value-commitment matrix `A_v` (NUMS, 20×20).
#[must_use]
#[inline]
pub fn value_matrix() -> &'static MatrixA {
    &VALUE
        .get_or_init(|| ChainMatrix::derive(b"0l0-chain/v9/value"))
        .a
}

/// Note-commitment matrix `A_m` (NUMS, 20×20).
#[must_use]
#[inline]
pub fn note_matrix() -> &'static MatrixA {
    &NOTE
        .get_or_init(|| ChainMatrix::derive(b"0l0-chain/v9/note"))
        .a
}

/// Address-link matrix `A_pk` (NUMS, 20×20).
#[must_use]
#[inline]
pub fn addr_link_matrix() -> &'static MatrixA {
    &LINK
        .get_or_init(|| ChainMatrix::derive(b"0l0-chain/v9/addr-link"))
        .a
}

/// Address matrix `A_p` (NUMS, 20×20).
#[must_use]
#[inline]
pub fn addr_matrix() -> &'static MatrixA {
    &ADDRESS
        .get_or_init(|| ChainMatrix::derive(b"0l0-chain/v9/address"))
        .a
}

fn value_ntt() -> &'static MatrixNtt {
    &VALUE
        .get_or_init(|| ChainMatrix::derive(b"0l0-chain/v9/value"))
        .antt
}

fn note_ntt() -> &'static MatrixNtt {
    &NOTE
        .get_or_init(|| ChainMatrix::derive(b"0l0-chain/v9/note"))
        .antt
}

fn link_ntt() -> &'static MatrixNtt {
    &LINK
        .get_or_init(|| ChainMatrix::derive(b"0l0-chain/v9/addr-link"))
        .antt
}

fn addr_ntt() -> &'static MatrixNtt {
    &ADDRESS
        .get_or_init(|| ChainMatrix::derive(b"0l0-chain/v9/address"))
        .antt
}

/// Chain-bound serial matrix cache (bounded; clear-on-overflow).
const SERIAL_CACHE_MAX: usize = 8;

struct SerialCache {
    map: Mutex<HashMap<Vec<u8>, Arc<ChainMatrix>>>,
}

impl SerialCache {
    #[inline]
    fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }

    #[inline]
    fn get(&self, chain_id: &[u8]) -> Option<Arc<ChainMatrix>> {
        if let Ok(g) = self.map.lock() {
            if let Some(hit) = g.get(chain_id) {
                return Some(Arc::clone(hit));
            }
        }
        None
    }

    #[inline]
    fn insert(&self, chain_id: &[u8], entry: Arc<ChainMatrix>) {
        if let Ok(mut g) = self.map.lock() {
            if g.len() >= SERIAL_CACHE_MAX {
                g.clear();
            }
            g.insert(chain_id.to_vec(), entry);
        }
    }
}

fn serial_cache() -> &'static SerialCache {
    static CACHE: OnceLock<SerialCache> = OnceLock::new();
    CACHE.get_or_init(SerialCache::new)
}

fn serial_entry(chain_id: &[u8]) -> Arc<ChainMatrix> {
    if let Some(hit) = serial_cache().get(chain_id) {
        return hit;
    }
    let mut seed_input: Vec<u8> = Vec::with_capacity(32 + chain_id.len());
    seed_input.extend_from_slice(b"0l0-chain/v9/serial");
    seed_input.extend_from_slice(chain_id);
    let entry = Arc::new(ChainMatrix::derive(&seed_input));
    serial_cache().insert(chain_id, Arc::clone(&entry));
    entry
}

/// Chain-bound serial matrix `A_n(cid)` (NUMS; cached per chain id).
///
/// # Errors
/// * Matrix derivation failure (unreachable for the frozen sizes).
#[inline]
pub fn serial_matrix(chain_id: &[u8]) -> Result<Arc<MatrixA>> {
    Ok(Arc::clone(&serial_entry(chain_id).a))
}

fn serial_ntt(chain_id: &[u8]) -> Arc<MatrixNtt> {
    Arc::clone(&serial_entry(chain_id).antt)
}

/// Sample `count` ternary polynomials from `XOF(seed, domain) mod 3`.
fn ternary_polys(seed: &[u8; 32], domain: u8, count: usize) -> Vec<Poly> {
    let mut input: [u8; 34] = [0; 34];
    put_bytes(&mut input, 0..32, seed);
    put_u8(&mut input, 32, domain);
    let mut stream: [u8; 2048] = [0; 2048];
    let mut out: Vec<Poly> = vec![[0; NCOEFFS]; count];
    if xof_into(&input, TAG_KEY, &mut stream).is_err() {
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

fn to_array20(v: Vec<Poly>) -> [Poly; 20] {
    v.try_into().unwrap_or([[0; NCOEFFS]; 20])
}

/// Generate a v9 spending key from 32 seed bytes.
///
/// # Panics
/// Panics only if the fixed XOF stream fails (unreachable sizes).
#[must_use]
#[inline]
pub fn generate_key(seed: &[u8; 32]) -> V9SpendKey {
    V9SpendKey(to_array20(ternary_polys(seed, 0x6B, V9_SK_POLYS)))
}

/// True iff every coefficient is ternary (centered).
#[must_use]
#[inline]
pub fn is_ternary(ps: &[Poly]) -> bool {
    ps.iter().all(|poly| {
        poly.iter().all(|c| {
            let v: i64 = centered(*c);
            (-1..=1).contains(&v)
        })
    })
}

/// True iff every noise coefficient is in `[-ETA, ETA]`.
#[must_use]
#[inline]
pub fn is_noise(ps: &[Poly]) -> bool {
    ps.iter().all(|poly| {
        poly.iter().all(|c| {
            let v: i64 = centered(*c);
            (-i64::from(NOISE_ETA_V9)..=i64::from(NOISE_ETA_V9)).contains(&v)
        })
    })
}

fn flat_polys(ps: &[Poly]) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::with_capacity(ps.len() * NCOEFFS * 4);
    for poly in ps {
        for c in poly {
            v.extend_from_slice(&c.to_le_bytes());
        }
    }
    v
}

fn noise_polys(domain: &[u8], parts: &[&[Poly]], base: u8) -> [Poly; 20] {
    let mut input: Vec<u8> = Vec::new();
    input.extend_from_slice(domain);
    for p in parts {
        input.extend_from_slice(&flat_polys(p));
    }
    let seed: [u8; 32] = hash(&input);
    let mut out: [Poly; 20] = [[0; NCOEFFS]; 20];
    for (i, p) in out.iter_mut().enumerate() {
        *p =
            sq_pq::v9::commit::sample_noise(&seed, base.wrapping_add(u8::try_from(i).unwrap_or(0)));
    }
    out
}

/// Max `|centered|` over a slice (0 for empty).
///
/// # Panics
/// Never in practice: centered coefficients fit `u32`.
#[must_use]
#[inline]
pub fn max_norm(ps: &[Poly]) -> u32 {
    let mut m: u32 = 0;
    for poly in ps {
        for c in poly {
            let v: i64 = centered(*c);
            let a: u32 = u32::try_from(v.unsigned_abs()).unwrap_or(u32::MAX);
            m = m.max(a);
        }
    }
    m
}

/// Derive the v9 address for `sk`.
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `sk` is not ternary.
#[inline]
pub fn address_of(sk: &V9SpendKey) -> Result<V9Address> {
    if !is_ternary(&sk.0) {
        return Err(Error::UnsatisfiedRelation);
    }
    let epk: [Poly; 20] = noise_polys(TAG_ADDR_NOISE, &[&sk.0], 0x40);
    let pk = add_noise(&commit_precomputed(addr_ntt(), &sk.0), &epk);
    Ok(V9Address(pk))
}

/// Derive the chain-bound v9 serial for `sk`.
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `sk` is not ternary.
/// * Matrix derivation failure (unreachable for the frozen sizes).
#[inline]
pub fn serial_of(sk: &V9SpendKey, chain_id: &[u8]) -> Result<V9Serial> {
    if !is_ternary(&sk.0) {
        return Err(Error::UnsatisfiedRelation);
    }
    let mut noise_input: Vec<u8> = Vec::new();
    noise_input.extend_from_slice(TAG_SERIAL_NOISE);
    noise_input.extend_from_slice(chain_id);
    // `noise_polys` hashes the domain (which includes the chain id) and
    // the key, so serial noise is key- and chain-bound.
    let en: [Poly; 20] = noise_polys(&noise_input, &[&sk.0], 0x60);
    let n = add_noise(
        &commit_precomputed(serial_ntt(chain_id).as_ref(), &sk.0),
        &en,
    );
    Ok(V9Serial(n))
}

/// Amount element: `a` in coefficient 0, all other coefficients zero.
#[must_use]
#[inline]
pub const fn amount_elem(a: u32) -> Poly {
    let mut p: Poly = [0; NCOEFFS];
    p[0] = a % Q;
    p
}

/// Bit decomposition of `a` (20 used; rest zero).
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `a >= V9_MAX_AMOUNT`.
#[inline]
pub fn decompose_amount(a: u32) -> Result<[u32; NCOEFFS]> {
    if a >= V9_MAX_AMOUNT {
        return Err(Error::UnsatisfiedRelation);
    }
    let mut bits: [u32; NCOEFFS] = [0; NCOEFFS];
    for (k, slot) in bits.iter_mut().take(20).enumerate() {
        *slot = (a >> k) & 1;
    }
    Ok(bits)
}

/// Recompose bits `Σ_{k<20} 2^k b_k`; high bits must be zero.
///
/// # Errors
/// * [`Error::MalformedEncoding`] on non-binary low bits or nonzero high bits.
#[inline]
pub fn recompose_amount(bits: &[u32; NCOEFFS]) -> Result<u32> {
    let mut a: u32 = 0;
    for (k, b) in bits.iter().enumerate() {
        if *b != 0 && *b != 1 {
            return Err(Error::MalformedEncoding);
        }
        if k < 20 {
            a |= b << k;
        } else if *b != 0 {
            return Err(Error::MalformedEncoding);
        }
    }
    Ok(a)
}

fn add_amount(mut c: Commitment, a: u32) -> Commitment {
    for poly in &mut c {
        poly[0] = add_mod(poly[0], a % Q);
    }
    c
}

fn add_commit(mut a: Commitment, b: &Commitment) -> Commitment {
    for (dst, src) in a.iter_mut().zip(b.iter()) {
        for (d, s) in dst.iter_mut().zip(src.iter()) {
            *d = add_mod(*d, *s);
        }
    }
    a
}

/// Value commitment `cv = A_v·rv + a·1 + e_v`.
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `a >= V9_MAX_AMOUNT`.
#[inline]
pub fn commit_value(a: u32, rv: &[Poly; 20], ev: &[Poly; 20]) -> Result<Commitment> {
    if a >= V9_MAX_AMOUNT {
        return Err(Error::UnsatisfiedRelation);
    }
    let cv = commit_precomputed(value_ntt(), rv);
    Ok(add_noise(&add_amount(cv, a), ev))
}

/// Note commitment `cm = A_m·rm + a·1 + A_pk·pk + e_m`.
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `a >= V9_MAX_AMOUNT`.
#[inline]
pub fn commit_note(a: u32, pk: &V9Address, rm: &[Poly; 20], em: &[Poly; 20]) -> Result<Commitment> {
    if a >= V9_MAX_AMOUNT {
        return Err(Error::UnsatisfiedRelation);
    }
    let cm = commit_precomputed(note_ntt(), rm);
    let link = commit_precomputed(link_ntt(), &pk.0);
    Ok(add_noise(&add_amount(add_commit(cm, &link), a), em))
}

/// v9 note with all openings (model; not serialized).
#[derive(Clone)]
#[non_exhaustive]
pub struct V9Note {
    /// Amount (`< 2^20`).
    pub amount: u32,
    /// Spending key.
    pub sk: V9SpendKey,
    /// Address.
    pub pk: V9Address,
    /// Chain-bound serial.
    pub serial: V9Serial,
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
    /// Value commitment.
    pub cv: Commitment,
    /// Note commitment.
    pub cm: Commitment,
}

/// Build a v9 note from deterministic test/wallet seeds.
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] on an over-bound amount or a
///   malformed key (the key is generated internally, so only the amount
///   is caller-controlled).
/// * Matrix derivation failure (unreachable for the frozen sizes).
#[inline]
pub fn build_note(
    amount: u32,
    key_seed: &[u8; 32],
    note_seed: &[u8; 32],
    chain_id: &[u8],
) -> Result<V9Note> {
    if amount >= V9_MAX_AMOUNT {
        return Err(Error::UnsatisfiedRelation);
    }
    let sk = generate_key(key_seed);
    let pk = address_of(&sk)?;
    let serial = serial_of(&sk, chain_id)?;
    let rv: [Poly; 20] = to_array20(ternary_polys(note_seed, TAG_NOTE_RV, 20));
    let rm: [Poly; 20] = to_array20(ternary_polys(note_seed, TAG_NOTE_RM, 20));
    let ev: [Poly; 20] = to_array20(ternary_noise(note_seed, TAG_NOTE_EV));
    let em: [Poly; 20] = to_array20(ternary_noise(note_seed, TAG_NOTE_EM));
    let epk: [Poly; 20] = noise_polys(TAG_ADDR_NOISE, &[&sk.0], 0x40);
    let en: [Poly; 20] = {
        let mut noise_input: Vec<u8> = Vec::new();
        noise_input.extend_from_slice(TAG_SERIAL_NOISE);
        noise_input.extend_from_slice(chain_id);
        noise_polys(&noise_input, &[&sk.0], 0x60)
    };
    let cv = commit_value(amount, &rv, &ev)?;
    let cm = commit_note(amount, &pk, &rm, &em)?;
    Ok(V9Note {
        amount,
        sk,
        pk,
        serial,
        rv,
        rm,
        ev,
        em,
        epk,
        en,
        cv,
        cm,
    })
}

impl core::fmt::Debug for V9Note {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("V9Note(<redacted>)")
    }
}

impl V9Note {
    /// Per-note mixed statement `(cv, cm, pk, n)`.
    #[must_use]
    #[inline]
    pub const fn statement(&self) -> StmtIn {
        StmtIn::new(self.cv, self.cm, self.pk.0, self.serial.0)
    }

    /// Per-note mixed witness (bits, amount element, key, randomness,
    /// noise blocks).
    ///
    /// # Errors
    /// * [`Error::UnsatisfiedRelation`] only if the note was constructed
    ///   with an invalid amount (impossible through [`build_note`]).
    #[inline]
    pub fn witness(&self) -> Result<WitnessIn> {
        let bits: [u32; NCOEFFS] = decompose_amount(self.amount)?;
        let mut b: Poly = [0; NCOEFFS];
        for (slot, bit) in b.iter_mut().zip(bits.iter().take(20)) {
            *slot = *bit;
        }
        Ok(WitnessIn::new(
            b,
            amount_elem(self.amount),
            self.sk.0,
            self.rv,
            self.rm,
            self.ev,
            self.em,
            self.epk,
            self.en,
        ))
    }
}

/// v9 output note (recipient-side commitment only, no spending key).
#[derive(Clone)]
#[non_exhaustive]
pub struct V9OutputNote {
    /// Amount (`< 2^20`).
    pub amount: u32,
    /// Recipient address.
    pub recipient: Commitment,
    /// Value randomness.
    pub rv: [Poly; 20],
    /// Note randomness.
    pub rm: [Poly; 20],
    /// Value noise.
    pub ev: [Poly; 20],
    /// Note noise.
    pub em: [Poly; 20],
    /// Value commitment.
    pub cv: Commitment,
    /// Note commitment.
    pub cm: Commitment,
}

impl core::fmt::Debug for V9OutputNote {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("V9OutputNote(<redacted>)\n")
    }
}

impl V9OutputNote {
    /// Public output statement.
    #[must_use]
    #[inline]
    pub const fn statement(&self) -> StmtOut {
        StmtOut::new(self.cv, self.cm, self.recipient)
    }

    /// Mixed output witness.
    ///
    /// # Errors
    /// * [`Error::UnsatisfiedRelation`] if the amount exceeds `2^20`.
    #[inline]
    pub fn witness(&self) -> Result<WitnessOut> {
        let bits: [u32; NCOEFFS] = decompose_amount(self.amount)?;
        let mut b: Poly = [0; NCOEFFS];
        for (slot, bit) in b.iter_mut().zip(bits.iter().take(20)) {
            *slot = *bit;
        }
        Ok(WitnessOut::new(
            b,
            amount_elem(self.amount),
            self.rv,
            self.rm,
            self.ev,
            self.em,
        ))
    }
}

/// Build an output note for `recipient` from deterministic seeds.
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] on an over-bound amount.
#[inline]
pub fn build_output(
    amount: u32,
    recipient: &Commitment,
    note_seed: &[u8; 32],
) -> Result<V9OutputNote> {
    if amount >= V9_MAX_AMOUNT {
        return Err(Error::UnsatisfiedRelation);
    }
    let rv: [Poly; 20] = to_array20(ternary_polys(note_seed, TAG_NOTE_RV, 20));
    let rm: [Poly; 20] = to_array20(ternary_polys(note_seed, TAG_NOTE_RM, 20));
    let ev: [Poly; 20] = to_array20(ternary_noise(note_seed, TAG_NOTE_EV));
    let em: [Poly; 20] = to_array20(ternary_noise(note_seed, TAG_NOTE_EM));
    let cv = commit_value(amount, &rv, &ev)?;
    let cm = commit_note(amount, &V9Address(*recipient), &rm, &em)?;
    Ok(V9OutputNote {
        amount,
        recipient: *recipient,
        rv,
        rm,
        ev,
        em,
        cv,
        cm,
    })
}

/// A v9 transfer model: notes + transparent fee.
#[derive(Clone)]
#[non_exhaustive]
pub struct V9Transfer {
    /// Input notes (spendable).
    pub inputs: Vec<V9Note>,
    /// Output notes.
    pub outputs: Vec<V9OutputNote>,
    /// Transparent fee.
    pub fee: u32,
}

impl core::fmt::Debug for V9Transfer {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("V9Transfer(<redacted>)\n")
    }
}

impl V9Transfer {
    /// Public transfer statement.
    #[must_use]
    #[inline]
    pub fn statement(&self) -> TransferStmt {
        TransferStmt::new(
            self.inputs.iter().map(V9Note::statement).collect(),
            self.outputs.iter().map(V9OutputNote::statement).collect(),
            self.fee,
        )
    }

    /// Transfer witness.
    ///
    /// # Errors
    /// * [`Error::UnsatisfiedRelation`] on an invalid note amount.
    #[inline]
    pub fn witness(&self) -> Result<TransferWitness> {
        let mut inputs: Vec<WitnessIn> = Vec::with_capacity(self.inputs.len());
        for n in &self.inputs {
            inputs.push(n.witness()?);
        }
        let mut outputs: Vec<WitnessOut> = Vec::with_capacity(self.outputs.len());
        for n in &self.outputs {
            outputs.push(n.witness()?);
        }
        Ok(TransferWitness::new(inputs, outputs))
    }

    /// Prove the transfer against the chain matrices.
    ///
    /// # Errors
    /// * Relation/balance/sampling/entropy/matrix failures.
    #[inline]
    pub fn prove(
        &self,
        chain_id: &[u8],
        salt: &[u8; 32],
        ctx: &[u8],
        entropy: &[u8; 32],
    ) -> Result<TransferProof> {
        let pair = prepared_pair(chain_id)?;
        prove_transfer(
            &pair.0,
            &pair.1,
            &self.statement(),
            &self.witness()?,
            salt,
            ctx,
            entropy,
        )
    }
}

/// Verify a v9 transfer statement/proof against the chain matrices.
///
/// # Errors
/// * Proof/statement/context/matrix failures.
#[inline]
pub fn verify_transfer_model(
    chain_id: &[u8],
    stmt: &TransferStmt,
    proof: &TransferProof,
    ctx: &[u8],
) -> Result<()> {
    let pair = prepared_pair(chain_id)?;
    verify_transfer(&pair.0, &pair.1, stmt, proof, ctx)
}

/// v9 tx input: note opening + membership path.
#[derive(Clone)]
#[non_exhaustive]
pub struct V9TxInput {
    /// Spent note.
    pub note: V9Note,
    /// Membership path for `cm` at the tx's root.
    pub path: MerklePath,
}

impl V9TxInput {
    /// Build a tx input from a note opening and membership path.
    #[must_use]
    #[inline]
    pub const fn new(note: V9Note, path: MerklePath) -> Self {
        Self { note, path }
    }
}

impl core::fmt::Debug for V9TxInput {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("V9TxInput(<redacted>)")
    }
}

/// v9 tx failures (fail closed; no secrets in variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V9TxError {
    /// Transfer proof/statement failure.
    Proof(Error),
    /// Merkle path does not reach the declared root.
    Membership,
    /// Two inputs share a serial.
    DuplicateNullifier,
    /// Serial already in the spent set.
    SpentNullifier,
    /// Shape/count/fee failure.
    Shape,
}

impl core::fmt::Display for V9TxError {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Proof(e) => write!(f, "v9 proof: {e}"),
            Self::Membership => f.write_str("v9 membership"),
            Self::DuplicateNullifier => f.write_str("v9 duplicate nullifier"),
            Self::SpentNullifier => f.write_str("v9 spent nullifier"),
            Self::Shape => f.write_str("v9 tx shape"),
        }
    }
}

/// Canonical v9 serial id: `BLAKE3(tag ‖ flat(serial))`.
#[must_use]
#[inline]
pub fn serial_id_v9(s: &V9Serial) -> SerialId {
    let mut flat: Vec<u8> = Vec::with_capacity(20 * NCOEFFS * 4);
    for p in &s.0 {
        for c in p {
            flat.extend_from_slice(&c.to_le_bytes());
        }
    }
    let mut tagged: Vec<u8> = Vec::with_capacity(16 + flat.len());
    tagged.extend_from_slice(b"0l0-v9-serial-id");
    tagged.extend_from_slice(&flat);
    SerialId(hash(&tagged))
}

/// Note-commitment Merkle leaf (same `note_leaf` domain as v8).
#[must_use]
#[inline]
pub fn cm_leaf(cm: &Commitment) -> [u8; 32] {
    note_leaf(&flat_commitment(cm))
}

/// Proof context binding the v9 chain + membership root.
#[must_use]
#[inline]
pub fn tx_ctx(chain_id: &[u8], root: &[u8; 32]) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::with_capacity(17 + chain_id.len() + 32);
    v.extend_from_slice(b"0l0-v9-tx/1");
    v.extend_from_slice(
        &u32::try_from(chain_id.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    v.extend_from_slice(chain_id);
    v.extend_from_slice(root);
    v
}

/// v9 transaction model: inputs + outputs + fee + transfer proof.
#[derive(Clone)]
#[non_exhaustive]
pub struct V9Tx {
    /// Input notes + paths.
    pub inputs: Vec<V9TxInput>,
    /// Output notes.
    pub outputs: Vec<V9OutputNote>,
    /// Transparent fee.
    pub fee: u32,
    /// Transfer proof.
    pub proof: TransferProof,
}

impl V9Tx {
    /// Build a tx model value.
    #[must_use]
    #[inline]
    pub const fn new(
        inputs: Vec<V9TxInput>,
        outputs: Vec<V9OutputNote>,
        fee: u32,
        proof: TransferProof,
    ) -> Self {
        Self {
            inputs,
            outputs,
            fee,
            proof,
        }
    }
}

impl core::fmt::Debug for V9Tx {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("V9Tx(<redacted>)")
    }
}

impl V9Tx {
    /// Build and prove a v9 tx.
    ///
    /// # Errors
    /// * Shape/fee failures, relation/balance failures, sampling/entropy
    ///   failures, matrix derivation.
    #[inline]
    pub fn prove(
        inputs: Vec<V9TxInput>,
        outputs: Vec<V9OutputNote>,
        fee: u32,
        chain_id: &[u8],
        root: &[u8; 32],
        salt: &[u8; 32],
        entropy: &[u8; 32],
    ) -> std::result::Result<Self, V9TxError> {
        if inputs.is_empty()
            || inputs.len() > V9_MAX_IN
            || outputs.is_empty()
            || outputs.len() > V9_MAX_OUT
            || fee > V9_MAX_FEE
        {
            return Err(V9TxError::Shape);
        }
        let transfer = V9Transfer {
            inputs: inputs.iter().map(|i| i.note.clone()).collect(),
            outputs: outputs.clone(),
            fee,
        };
        let ctx: Vec<u8> = tx_ctx(chain_id, root);
        let proof = transfer
            .prove(chain_id, salt, &ctx, entropy)
            .map_err(V9TxError::Proof)?;
        Ok(Self {
            inputs,
            outputs,
            fee,
            proof,
        })
    }

    /// Transfer statement implied by the tx notes.
    #[must_use]
    #[inline]
    pub fn statement(&self) -> TransferStmt {
        TransferStmt::new(
            self.inputs.iter().map(|i| i.note.statement()).collect(),
            self.outputs.iter().map(V9OutputNote::statement).collect(),
            self.fee,
        )
    }

    /// Linear + range validation: transfer proof (including the Path-A
    /// unit/amount equations), membership, nullifier uniqueness/spent set.
    ///
    /// # Errors
    /// * [`V9TxError::Proof`] on the transfer proof.
    /// * [`V9TxError::Membership`] on a bad path/root.
    /// * [`V9TxError::DuplicateNullifier`] / [`V9TxError::SpentNullifier`].
    #[inline]
    pub fn validate_linear(
        &self,
        chain_id: &[u8],
        root: &[u8; 32],
        spent: &HashSet<SerialId>,
    ) -> std::result::Result<(), V9TxError> {
        if self.inputs.is_empty()
            || self.inputs.len() > V9_MAX_IN
            || self.outputs.is_empty()
            || self.outputs.len() > V9_MAX_OUT
            || self.fee > V9_MAX_FEE
        {
            return Err(V9TxError::Shape);
        }
        let ctx: Vec<u8> = tx_ctx(chain_id, root);
        verify_transfer_model(chain_id, &self.statement(), &self.proof, &ctx)
            .map_err(V9TxError::Proof)?;
        let mut seen: HashSet<SerialId> = HashSet::with_capacity(self.inputs.len());
        for input in &self.inputs {
            let leaf: [u8; 32] = cm_leaf(&input.note.cm);
            if !verify_path(&leaf, &input.path, root) {
                return Err(V9TxError::Membership);
            }
            let sid: SerialId = serial_id_v9(&input.note.serial);
            if spent.contains(&sid) {
                return Err(V9TxError::SpentNullifier);
            }
            if !seen.insert(sid) {
                return Err(V9TxError::DuplicateNullifier);
            }
        }
        Ok(())
    }

    /// Consensus validation: transfer proof (including the verifier-
    /// enforced range/amount equations), Merkle paths, serial uniqueness
    /// and spent set.
    ///
    /// # Errors
    /// * Every [`Self::validate_linear`] failure.
    #[inline]
    pub fn validate_consensus(
        &self,
        chain_id: &[u8],
        root: &[u8; 32],
        spent: &HashSet<SerialId>,
    ) -> std::result::Result<(), V9TxError> {
        self.validate_linear(chain_id, root, spent)
    }
}

/// Prepared transfer contexts per chain id (bounded; clear-on-overflow).
const PREPARED_CACHE_MAX: usize = 8;

type PreparedPair = (PreparedIn, PreparedOut);

fn prepared_cache() -> &'static Mutex<HashMap<Vec<u8>, Arc<PreparedPair>>> {
    static CACHE: OnceLock<Mutex<HashMap<Vec<u8>, Arc<PreparedPair>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[allow(clippy::large_stack_frames)]
fn prepared_pair(chain_id: &[u8]) -> Result<Arc<PreparedPair>> {
    if let Ok(cache) = prepared_cache().lock() {
        if let Some(hit) = cache.get(chain_id) {
            return Ok(Arc::clone(hit));
        }
    }
    let mi = mixed_mats(chain_id)?;
    let mo = MatsOut::from_boxed(mi.av.clone(), mi.am.clone(), mi.apk.clone());
    let pair: Arc<PreparedPair> = Arc::new((prepare_in(&mi), prepare_out(&mo)));
    if let Ok(mut cache) = prepared_cache().lock() {
        if cache.len() >= PREPARED_CACHE_MAX {
            cache.clear();
        }
        cache.insert(chain_id.to_vec(), Arc::clone(&pair));
    }
    Ok(pair)
}

/// Build the five v9 mixed matrices for a chain id from the chain NUMS
/// constants (same seeds as the statement layer).
///
/// # Errors
/// * Serial-matrix derivation failure (unreachable for the frozen sizes).
#[allow(clippy::large_stack_frames)]
#[inline]
pub fn mixed_mats(chain_id: &[u8]) -> Result<MatsIn> {
    let an = serial_matrix(chain_id)?;
    Ok(MatsIn::from_boxed(
        Box::new(*value_matrix()),
        Box::new(*note_matrix()),
        Box::new(*addr_link_matrix()),
        Box::new(*addr_matrix()),
        Box::new(*an),
    ))
}

/// Prove a v9 note's mixed equations for `(cv, cm, pk, n)`.
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if the note witness is invalid.
/// * [`Error::SamplingExhausted`] if this salt is rejected; caller retries.
/// * Matrix derivation failure (unreachable for the frozen sizes).
#[inline]
pub fn prove_note(
    note: &V9Note,
    chain_id: &[u8],
    salt: &[u8; 32],
    ctx: &[u8],
    entropy: &[u8; 32],
) -> Result<MixedProofIn> {
    let pair = prepared_pair(chain_id)?;
    prove_in_prepared(
        &pair.0,
        &note.witness()?,
        &note.statement(),
        salt,
        ctx,
        entropy,
    )
}

/// Verify a v9 note proof against its public statement.
///
/// # Errors
/// * Proof/statement mismatch, malformed body, or context failure.
/// * Matrix derivation failure (unreachable for the frozen sizes).
#[inline]
pub fn verify_note(chain_id: &[u8], stmt: &StmtIn, proof: &MixedProofIn, ctx: &[u8]) -> Result<()> {
    let pair = prepared_pair(chain_id)?;
    verify_in_prepared(&pair.0, stmt, proof, ctx)
}

fn ternary_noise(seed: &[u8; 32], domain: u8) -> Vec<Poly> {
    let seed_h: [u8; 32] = hash(&{
        let mut v: Vec<u8> = Vec::with_capacity(33);
        v.extend_from_slice(seed);
        v.push(domain);
        v
    });
    let mut out: Vec<Poly> = vec![[0; NCOEFFS]; 20];
    for (i, p) in out.iter_mut().enumerate() {
        *p = sq_pq::v9::commit::sample_noise(
            &seed_h,
            domain.wrapping_add(u8::try_from(i).unwrap_or(0)),
        );
    }
    out
}

#[cfg(all(test, not(loom)))]
#[allow(clippy::missing_panics_doc, clippy::large_stack_frames)]
mod tests {
    use super::*;

    fn run_big(f: fn()) {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(f)
            .expect("thread")
            .join()
            .expect("join");
    }

    #[test]
    fn key_address_serial_are_deterministic_and_noisy() {
        let sk = generate_key(&[7; 32]);
        assert!(is_ternary(&sk.0));
        assert_eq!(address_of(&sk).expect("pk"), address_of(&sk).expect("pk"));
        assert_eq!(
            serial_of(&sk, b"chain-A").expect("n"),
            serial_of(&sk, b"chain-A").expect("n")
        );
        assert_ne!(
            serial_of(&sk, b"chain-A").expect("n"),
            serial_of(&sk, b"chain-B").expect("n")
        );
        let pk = address_of(&sk).expect("pk");
        let noiseless = commit_precomputed(addr_ntt(), &sk.0);
        assert_ne!(pk.0, noiseless, "address noise must be real");
        let n = serial_of(&sk, b"chain-A").expect("n");
        let n_clean = commit_precomputed(serial_ntt(b"chain-A").as_ref(), &sk.0);
        assert_ne!(n.0, n_clean, "serial noise must be real");
        assert!(is_noise(&{
            let mut d: [Poly; 20] = [[0; NCOEFFS]; 20];
            for (dst, (a, b)) in d.iter_mut().zip(pk.0.iter().zip(noiseless.iter())) {
                for (dv, (av, bv)) in dst.iter_mut().zip(a.iter().zip(b.iter())) {
                    *dv = add_mod(*av, Q - *bv);
                }
            }
            d
        }));
    }

    #[test]
    fn note_commitments_and_openings() {
        let note = build_note(1234, &[11; 32], &[22; 32], b"chain-A").expect("note");
        assert_eq!(
            note.cv,
            commit_value(note.amount, &note.rv, &note.ev).expect("cv")
        );
        assert_eq!(
            note.cm,
            commit_note(note.amount, &note.pk, &note.rm, &note.em).expect("cm")
        );
        assert!(is_ternary(&note.rv));
        assert!(is_ternary(&note.rm));
        assert!(is_noise(&note.ev));
        assert!(is_noise(&note.em));
        assert!(is_noise(&note.epk));
        assert!(is_noise(&note.en));
        assert_ne!(
            note.cv,
            commit_value(note.amount + 1, &note.rv, &note.ev).expect("cv")
        );
        assert_ne!(
            note.cm,
            commit_note(note.amount + 1, &note.pk, &note.rm, &note.em).expect("cm")
        );
    }

    #[test]
    fn amount_codec_and_consensus_headroom() {
        for a in [0, 1, 255, 1 << 19, (1 << 20) - 1] {
            let bits = decompose_amount(a).expect("valid");
            assert_eq!(recompose_amount(&bits).expect("recompose"), a);
        }
        assert!(decompose_amount(1 << 20).is_err());
        let max =
            (V9_MAX_IN + V9_MAX_OUT) as u64 * u64::from(V9_MAX_AMOUNT) + u64::from(V9_MAX_FEE);
        assert!(max < u64::from(Q_V9));
    }

    #[test]
    fn note_end_to_end_mixed_proof() {
        let note = build_note(777, &[11; 32], &[22; 32], b"chain-A").expect("note");
        let ctx: &[u8] = b"v9-chain-note";
        let entropy: [u8; 32] = [0xE1; 32];
        let mut made = None;
        for i in 0..200u32 {
            let mut salt: [u8; 32] = [0x71; 32];
            salt[..4].copy_from_slice(&i.to_le_bytes());
            if let Ok(p) = prove_note(&note, b"chain-A", &salt, ctx, &entropy) {
                made = Some(p);
                break;
            }
        }
        let proof = made.expect("proof");
        verify_note(b"chain-A", &note.statement(), &proof, ctx).expect("verifies");
        let mut bad = note.statement();
        bad.cv[0][0] ^= 1;
        assert!(verify_note(b"chain-A", &bad, &proof, ctx).is_err());
        assert!(verify_note(b"chain-B", &note.statement(), &proof, ctx).is_err());
        assert!(verify_note(b"chain-A", &note.statement(), &proof, b"other-ctx").is_err());
    }

    #[test]
    fn tx_model_proof_membership_and_nullifiers() {
        run_big(tx_model_proof_membership_and_nullifiers_inner);
    }

    fn tx_model_proof_membership_and_nullifiers_inner() {
        use crate::merkle::MerkleTree;
        let in0 = build_note(600, &[31; 32], &[32; 32], b"chain-A").expect("in0");
        let in1 = build_note(400, &[33; 32], &[34; 32], b"chain-A").expect("in1");
        let recipient = in0.pk.0;
        let out0 = build_output(500, &recipient, &[35; 32]).expect("out0");
        let out1 = build_output(493, &recipient, &[36; 32]).expect("out1");
        let mut tree = MerkleTree::new();
        let idx0 = tree.insert(cm_leaf(&in0.cm)).expect("leaf0");
        let idx1 = tree.insert(cm_leaf(&in1.cm)).expect("leaf1");
        let root = tree.root();
        let inputs = vec![
            V9TxInput {
                note: in0,
                path: tree.path(idx0).expect("path0"),
            },
            V9TxInput {
                note: in1,
                path: tree.path(idx1).expect("path1"),
            },
        ];
        let outputs = vec![out0, out1];
        let ctx_entropy: [u8; 32] = [0xE3; 32];
        let mut made = None;
        for i in 0..200u32 {
            let mut salt: [u8; 32] = [0x73; 32];
            salt[..4].copy_from_slice(&i.to_le_bytes());
            match V9Tx::prove(
                inputs.clone(),
                outputs.clone(),
                7,
                b"chain-A",
                &root,
                &salt,
                &ctx_entropy,
            ) {
                Ok(tx) => {
                    made = Some(tx);
                    break;
                }
                Err(V9TxError::Proof(Error::SamplingExhausted)) => {}
                Err(e) => panic!("unexpected prove error: {e:?}"),
            }
        }
        let mut tx = made.expect("tx proof");
        let empty = HashSet::new();
        tx.validate_linear(b"chain-A", &root, &empty)
            .expect("linear");
        tx.validate_consensus(b"chain-A", &root, &empty)
            .expect("consensus");
        // Wrong path rejects after the proof/ctx check.
        let mut bad_path = tx.clone();
        bad_path.inputs[0].path.siblings[0][0] ^= 1;
        assert_eq!(
            bad_path.validate_linear(b"chain-A", &root, &empty),
            Err(V9TxError::Membership)
        );
        // Spent serial rejects.
        let mut spent = HashSet::new();
        spent.insert(serial_id_v9(&tx.inputs[0].note.serial));
        assert_eq!(
            tx.validate_linear(b"chain-A", &root, &spent),
            Err(V9TxError::SpentNullifier)
        );
        // Wrong root fails closed (proof ctx/root binding).
        assert!(tx.validate_linear(b"chain-A", &[0; 32], &empty).is_err());
        // Tampered proof fails.
        let mut raw = tx.proof.to_bytes().to_vec();
        let mid = raw.len() / 2;
        raw[mid] ^= 1;
        tx.proof = TransferProof::from_slice(&raw).expect("shape");
        assert!(tx.validate_linear(b"chain-A", &root, &empty).is_err());
    }

    #[test]
    fn transfer_model_roundtrip() {
        run_big(transfer_model_roundtrip_inner);
    }

    fn transfer_model_roundtrip_inner() {
        let input = build_note(1000, &[11; 32], &[22; 32], b"chain-A").expect("input");
        let output = build_output(993, &input.pk.0, &[23; 32]).expect("output");
        let tx = V9Transfer {
            inputs: vec![input],
            outputs: vec![output],
            fee: 7,
        };
        let ctx: &[u8] = b"v9-chain-transfer";
        let entropy: [u8; 32] = [0xE2; 32];
        let mut made = None;
        for i in 0..200u32 {
            let mut salt: [u8; 32] = [0x72; 32];
            salt[..4].copy_from_slice(&i.to_le_bytes());
            if let Ok(p) = tx.prove(b"chain-A", &salt, ctx, &entropy) {
                made = Some(p);
                break;
            }
        }
        let proof = made.expect("proof");
        let stmt = tx.statement();
        verify_transfer_model(b"chain-A", &stmt, &proof, ctx).expect("verifies");
        let mut bad = stmt.clone();
        bad.fee += 1;
        assert!(verify_transfer_model(b"chain-A", &bad, &proof, ctx).is_err());
        assert!(verify_transfer_model(b"chain-B", &stmt, &proof, ctx).is_err());
        assert!(verify_transfer_model(b"chain-A", &stmt, &proof, b"other").is_err());
        // Imbalanced transfer refuses at prove time.
        let input2 = build_note(1000, &[12; 32], &[25; 32], b"chain-A").expect("input");
        let output2 = build_output(1000, &input2.pk.0, &[24; 32]).expect("output");
        let bad_tx = V9Transfer {
            inputs: vec![input2],
            outputs: vec![output2],
            fee: 7,
        };
        assert_eq!(
            bad_tx.prove(b"chain-A", &[1; 32], ctx, &entropy),
            Err(Error::UnsatisfiedRelation)
        );
    }

    #[test]
    fn serial_cache_is_bounded_and_stable() {
        let m1 = serial_matrix(b"cache-v9").expect("matrix");
        let m2 = serial_matrix(b"cache-v9").expect("matrix");
        assert_eq!(m1, m2);
        for i in 0..=8u8 {
            let mut cid: [u8; 32] = [0xA5; 32];
            cid[0] = i;
            let _ = serial_matrix(&cid).expect("matrix");
        }
        assert_eq!(m1, serial_matrix(b"cache-v9").expect("matrix"));
    }

    #[test]
    fn prepared_context_cache_is_stable() {
        run_big(|| {
            let a = prepared_pair(b"cache-v9-prepared-A").expect("A");
            let b = prepared_pair(b"cache-v9-prepared-A").expect("A again");
            assert!(Arc::ptr_eq(&a, &b));
            let c = prepared_pair(b"cache-v9-prepared-B").expect("B");
            assert!(!Arc::ptr_eq(&a, &c));
        });
    }
}

#[cfg(loom)]
mod loom_tests {
    use super::*;

    fn dummy_entry() -> Arc<ChainMatrix> {
        Arc::new(ChainMatrix {
            a: Arc::new([[[0; NCOEFFS]; M]; N]),
            antt: Arc::new([[[0; NCOEFFS]; M]; N]),
        })
    }

    #[test]
    fn serial_cache_concurrent_insert_and_get() {
        loom::model(|| {
            let cache: Arc<SerialCache> = Arc::new(SerialCache::new());
            let writer = Arc::clone(&cache);
            let reader = Arc::clone(&cache);
            let t1 = loom::thread::Builder::new()
                .stack_size(8 * 1024 * 1024)
                .spawn(move || {
                    writer.insert(b"k", dummy_entry());
                })
                .expect("spawn writer");
            let t2 = loom::thread::Builder::new()
                .stack_size(8 * 1024 * 1024)
                .spawn(move || {
                    let _ = reader.get(b"k");
                })
                .expect("spawn reader");
            t1.join().expect("writer");
            t2.join().expect("reader");
            assert!(cache.get(b"k").is_some());
        });
    }

    #[test]
    fn serial_cache_concurrent_inserts_keep_both() {
        loom::model(|| {
            let cache: Arc<SerialCache> = Arc::new(SerialCache::new());
            let c1 = Arc::clone(&cache);
            let c2 = Arc::clone(&cache);
            let t1 = loom::thread::Builder::new()
                .stack_size(8 * 1024 * 1024)
                .spawn(move || c1.insert(b"a", dummy_entry()))
                .expect("spawn a");
            let t2 = loom::thread::Builder::new()
                .stack_size(8 * 1024 * 1024)
                .spawn(move || c2.insert(b"b", dummy_entry()))
                .expect("spawn b");
            t1.join().expect("t1");
            t2.join().expect("t2");
            assert!(cache.get(b"a").is_some());
            assert!(cache.get(b"b").is_some());
        });
    }
}

#[cfg(kani)]
mod kani_v9 {
    use super::*;

    /// Amount decomposition and recomposition are exact for every valid
    /// amount (`< 2^20`), and all unused coefficients are zero.
    #[kani::proof]
    fn h_v9_amount_roundtrip() {
        let amount: u32 = kani::any();
        kani::assume(amount < V9_MAX_AMOUNT);
        let bits = decompose_amount(amount).expect("valid amount");
        for (k, bit) in bits.iter().enumerate() {
            if k < 20 {
                assert!(*bit == 0 || *bit == 1);
            } else {
                assert_eq!(*bit, 0);
            }
        }
        assert_eq!(recompose_amount(&bits).expect("binary"), amount);
    }

    /// Amounts at/above `2^20` are rejected by decomposition.
    #[kani::proof]
    fn h_v9_amount_rejects_over() {
        let amount: u32 = kani::any();
        kani::assume(amount >= V9_MAX_AMOUNT);
        assert!(decompose_amount(amount).is_err());
    }

    /// A non-binary low bit is rejected by recomposition.
    #[kani::proof]
    fn h_v9_recompose_rejects_non_binary() {
        let mut bits: [u32; NCOEFFS] = [0; NCOEFFS];
        let k: usize = kani::any();
        kani::assume(k < 20);
        let v: u32 = kani::any();
        kani::assume(v != 0 && v != 1);
        bits[k] = v;
        assert!(recompose_amount(&bits).is_err());
    }

    /// `amount_elem` places the amount in coefficient 0 and nothing else.
    #[kani::proof]
    fn h_v9_amount_elem_shape() {
        let amount: u32 = kani::any();
        kani::assume(amount < V9_MAX_AMOUNT);
        let p = amount_elem(amount);
        assert_eq!(p[0], amount);
        for v in p.iter().skip(1) {
            assert_eq!(*v, 0);
        }
    }
}
