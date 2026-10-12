// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE.

//! Prover: [`check_relation`] ground truth + the Lyubashevsky `prove` family
//! (legacy salt-mask entry points gated behind `legacy`; deployments use
//! the `*_ctx_hedged` provers).
//!
//! Proof search per round: short uniform mask `r`, commitment `t1 = A·r`,
//! packing scalar `u = ⟨r,r⟩`, transcript challenge `c` (sparse ternary,
//! weight [`CHAL_WEIGHT`]), response `z = r + c⋆w` with rejection on
//! `‖z‖_∞ ≤ RESP_BOUND`. Accepted responses are exactly uniform (the former
//! `v = ⟨r,c⋆w⟩` wire slots stay zero — its variance leaks `‖cw‖₂`).
//! Two rounds (`TAU`).
//!
//! Soundness note (v3): the linear equations are grinding-bound in
//! the ROM (`≈2^-170` over two rounds); packing closes via extraction
//! (`docs/extraction.md`). Hiding: conditional-uniform responses + marginal
//! computational leg (`docs/lattice-margin.md`).

use crate::commit::{commit, commit_precomputed, twisted_ntt_matrix, Commitment, MatrixA};
use crate::error::{Error, Result};
use crate::hash::{hash, xof_into};
use crate::params::{
    BETA, B_NORM, CHAL_WEIGHT, MASK_BOUND, M_COLS, N_ROWS, PROOF_VERSION, Q, RESP_BOUND,
    SAMPLING_RETRIES, TAU,
};
use crate::proof::{encode_u32, round_off, Proof, CHAL_OFF, PACK_OFF};
use crate::ring::{add_mod, poly_mul_nwc_pre, twist_ntt, Poly, NCOEFFS};
use crate::transcript::{Transcript, TAG_PROJ};

/// XOF domain for the deterministic test/bench witness sampler.
const TAG_WITNESS: u8 = 0x77;

/// Centered representative of `c mod Q` in `[-(Q-1)/2, (Q-1)/2]` as `i64`.
///
/// Branchless (mask arithmetic, no data-dependent branch): `centered(c)` is
/// evaluated on witness/mask/response coefficients, so a comparison branch
/// here would be a timing oracle on secrets (Q8 audit).
#[must_use]
#[allow(clippy::cast_lossless)] // `as` required: int→int `From` is not const-stable
pub const fn centered(c: u32) -> i64 {
    // `m = 1` iff `c > Q/2`: `half - c` underflows exactly then, setting bit 31.
    let half: u32 = Q / 2;
    let m: i64 = (half.wrapping_sub(c) >> 31) as i64;
    (c as i64) - m * (Q as i64)
}

/// Check `R_bin(a, b, y)`: `A·b = y` with binary `b` (all coefficients
/// `0`/`1`) — the range-gadget relation for `0l0_chain` (see the `R_bin`
/// section in `0l0_chain/gadgets.md`).
///
/// Ternary bound + the integer equation `Σ(b_i² − b_i) = 0` forces bit-ness:
/// each term is `2` for `−1` and `0` otherwise, and the sum (`≤ 1280 < q`)
/// vanishes iff no `−1` occurs. Same rewind-extraction architecture as
/// `R*` (the extractor checks all three claims on recovered material).
/// Scope: verification establishes a SHORT preimage; binary-ness is
/// prover-side plus extractor-checked only (O-RANGE class — see
/// `docs/extraction.md` §7, NOT a verifier equation).
#[must_use]
pub fn check_relation_bin(a: &MatrixA, b: &[Poly; M_COLS], y: &Commitment) -> bool {
    // Linear part (fast path).
    let got: Commitment = commit(a, b);
    if got != *y {
        return false;
    }
    // Ternary gate first (bounds every coefficient before squaring).
    for poly in b {
        for c in poly {
            let v: i64 = centered(*c);
            if !(-1..=1).contains(&v) {
                return false;
            }
        }
    }
    // Binary equation over integers: Σ(b²−b) = 2·N_{−1} ≤ 2·640 < q,
    // so exact zero (no modular wrap possible) means bit-ness.
    let mut neg2: u64 = 0;
    let mut sum_sq: u64 = 0;
    for poly in b {
        for c in poly {
            let v: i64 = centered(*c);
            neg2 += (v * (v - 1)) as u64;
            sum_sq += (v * v) as u64;
        }
    }
    if neg2 != 0 {
        return false;
    }
    let b2: u64 = u64::from(B_NORM) * u64::from(B_NORM);
    sum_sq <= b2
}

/// Check `R*(a, w, y, t)`: `A·w = y`, `‖w‖_∞ ≤ BETA`, `‖w‖_2 ≤ B_NORM`,
/// and `⟨w,w⟩ = t (mod Q)` over centered representatives.
///
/// The linear part runs through the fast NTT path; equivalence with the
/// naive ground truth is proven by the `commit_fast_matches_naive`
/// differential test (all profiles).
#[must_use]
pub fn check_relation(a: &MatrixA, w: &[Poly; M_COLS], y: &Commitment, t: u32) -> bool {
    // Linear part (fast path).
    let got: Commitment = commit(a, w);
    if got != *y {
        return false;
    }
    // Infinity-norm gate first: bounds every coefficient before squaring, so
    // the `u64` accumulator below cannot overflow on adversarial inputs
    // (centered values reach `±Q/2 ≈ ±2^29`; their squares would overflow).
    for poly in w {
        for c in poly {
            let v: i64 = centered(*c);
            let beta: i64 = i64::from(BETA);
            if v < -beta || v > beta {
                return false;
            }
        }
    }
    // Shortness + packing over bounded coefficients (`|v| ≤ BETA = 1`, so each
    // square is `≤ 1` and the total over 512 coefficients is `≤ 512`).
    let mut sum_sq: u64 = 0;
    for poly in w {
        for c in poly {
            let v: i64 = centered(*c);
            sum_sq += (v * v) as u64;
        }
    }
    let b2: u64 = u64::from(B_NORM) * u64::from(B_NORM);
    if sum_sq > b2 {
        return false;
    }
    (sum_sq % u64::from(Q)) as u32 == t % Q
}

/// Prove knowledge of `w` for `(a, y, t)` with caller salt.
///
/// Legacy entry point (public-salt masks, SR-1): kept byte-stable for the
/// Python differential, gated behind `legacy` (WS3.1/D18). Deployments
/// MUST use [`prove_ctx_hedged`].
///
/// Deterministic given `salt` (fresh 32 B per proof from the caller);
/// returns [`Error::SamplingExhausted`] if all rejection attempts fail
/// (caller retries with fresh salt). Fails closed on unsatisfied `R*`.
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `!check_relation(a, w, y, t)`.
/// * [`Error::SamplingExhausted`] if rejection sampling fails
///   [`SAMPLING_RETRIES`] attempts in any round.
/// * [`Error::TranscriptError`] on transcript failure (unreachable: all
///   absorbs are within bounds).
#[cfg(feature = "legacy")]
pub fn prove(
    a: &MatrixA,
    w: &[Poly; M_COLS],
    y: &Commitment,
    t: u32,
    salt: &[u8; 32],
) -> Result<Proof> {
    if !check_relation(a, w, y, t) {
        return Err(Error::UnsatisfiedRelation);
    }
    let pubs: Publics = digest_publics(a, y);
    let antt: [[[u32; NCOEFFS]; M_COLS]; N_ROWS] = twisted_ntt_matrix(a);
    let mut body: [u8; crate::params::PROOF_BYTES - 1] = [0; crate::params::PROOF_BYTES - 1];
    let mut uvs: [u32; 2 * TAU] = [0; 2 * TAU];
    for j in 0..TAU {
        let inp: RoundInputs<'_> = RoundInputs {
            w,
            pubs: &pubs,
            t,
            mask_base: salt,
            salt,
            round: j,
            u_bias: 0,
            ctx: None,
            bin: false,
        };
        let (t1, z, u, v): (Commitment, [Poly; M_COLS], u32, u32) = prove_round(&antt, &inp)?;
        store_round(&mut body, j, &t1_digest(&t1), &z)?;
        uvs[2 * j] = u;
        uvs[2 * j + 1] = v;
    }
    finish_proof(&mut body, uvs, salt);
    Ok(Proof {
        version: PROOF_VERSION,
        body,
    })
}

/// Store one round block (`t1 ‖ z_packed`) into the body (shared by [`prove`]
/// and the P8 harness so the two cannot drift apart — audit finding F3).
///
/// # Errors
/// * Propagates [`encode_z_packed`] range errors (unreachable: responses
///   pass [`response_ok`] before storage).
///
/// Mask-commitment digest: `H` over the flat LE32 `t1` bytes (v7).
///
/// This is exactly the byte string v6 absorbed into the transcript (which
/// digests inputs over 1024 B internally), so the digest is the binding
/// commitment — the verifier recomputes it from `t1' = A·z − c⋆y`.
#[must_use]
pub(crate) fn t1_digest(t1: &Commitment) -> [u8; 32] {
    let mut t1bytes: [u8; N_ROWS * NCOEFFS * 4] = [0; N_ROWS * NCOEFFS * 4];
    for (r, poly) in t1.iter().enumerate() {
        for (k, coeff) in poly.iter().enumerate() {
            t1bytes[r * NCOEFFS * 4 + k * 4..r * NCOEFFS * 4 + k * 4 + 4]
                .copy_from_slice(&coeff.to_le_bytes());
        }
    }
    hash(&t1bytes)
}

/// Write one round block (digest + packed response) into the body.
///
/// # Errors
/// * Propagates [`encode_z_packed`] range errors (unreachable: responses
///   pass [`response_ok`] before storage).
fn store_round(
    body: &mut [u8; crate::params::PROOF_BYTES - 1],
    j: usize,
    t1d: &[u8; 32],
    z: &[Poly; M_COLS],
) -> Result<()> {
    use crate::proof::encode_z_packed;
    let base: usize = round_off(j);
    body[base..base + crate::params::T1_DIGEST_BYTES].copy_from_slice(t1d);
    let zb: usize = base + crate::params::T1_DIGEST_BYTES;
    encode_z_packed(z, &mut body[zb..zb + crate::params::Z_PACKED_BYTES])
}

/// Write pack (`u0 v0 u1 v1`) + salt blocks (shared, see [`store_round`]).
fn finish_proof(
    body: &mut [u8; crate::params::PROOF_BYTES - 1],
    uvs: [u32; 2 * TAU],
    salt: &[u8; 32],
) {
    for (i, v) in uvs.iter().enumerate() {
        encode_u32(*v, &mut body[PACK_OFF + i * 4..PACK_OFF + (i + 1) * 4]);
    }
    body[CHAL_OFF..CHAL_OFF + 32].copy_from_slice(salt);
}

/// Per-round prover inputs, bundled so [`prove_round`] stays under the
/// argument-count lint (the bundle itself is plain references, no logic).
struct RoundInputs<'a> {
    w: &'a [Poly; M_COLS],
    pubs: &'a Publics,
    t: u32,
    mask_base: &'a [u8; 32],
    salt: &'a [u8; 32],
    round: usize,
    u_bias: u32,
    ctx: Option<&'a [u8]>,
    /// `R_bin` path (binary relation, no `t`): uses [`round_challenge_bin`].
    bin: bool,
}

/// One round: mask → commit → challenge → respond (with rejection retries).
///
/// `mask_base` seeds mask derivation (`salt` in the unhedged path, the
/// `H(witness ‖ salt ‖ entropy)` digest in the hedged path); `salt` itself
/// is always stored in the body and absorbed into the challenge (the
/// verifier recomputes challenges from it). `ctx` selects the challenge
/// domain: `None` = legacy `R*` domain (byte-identical to v0.3.0),
/// `Some` = `R*-ctx` domain with `ctx` absorbed (Phase 1.7).
///
/// `u_bias` (wrapping-added to `u` before challenge derivation and storage)
/// is 0 in production. The P8 red-team harness passes nonzero bias to prove
/// that the packing scalar is challenge-bound but not equation-checked: the
/// resulting proof still verifies iff the linear equations hold.
fn prove_round(
    antt: &[[[u32; NCOEFFS]; M_COLS]; N_ROWS],
    inp: &RoundInputs<'_>,
) -> Result<(Commitment, [Poly; M_COLS], u32, u32)> {
    let mut attempt: u8 = 0;
    while attempt < SAMPLING_RETRIES {
        let mut seed_in: [u8; 34] = [0; 34];
        seed_in[..32].copy_from_slice(inp.mask_base);
        seed_in[32] = inp.round as u8;
        seed_in[33] = attempt;
        let seed: [u8; 32] = hash(&seed_in);
        let r: [Poly; M_COLS] = sample_mask(&seed)?;
        let t1: Commitment = commit_precomputed(antt, &r);
        let u: u32 = inner_prod(&r, &r).wrapping_add(inp.u_bias);
        let t1d: [u8; 32] = t1_digest(&t1);
        let c_seed: [u8; 32] = if inp.bin {
            round_challenge_bin(inp.pubs, inp.salt, inp.round, &t1d, u, inp.ctx)?
        } else {
            match inp.ctx {
                Some(c) => round_challenge_ctx(inp.pubs, inp.t, inp.salt, inp.round, &t1d, u, c)?,
                None => round_challenge(inp.pubs, inp.t, inp.salt, inp.round, &t1d, u)?,
            }
        };
        let c: Poly = expand_challenge(&c_seed);
        // `cw = c⋆w`, `z = r + cw`, `v = ⟨r,cw⟩`.
        let cntt: Poly = twist_ntt(&c);
        let mut cw: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
        for (dst, src) in cw.iter_mut().zip(inp.w.iter()) {
            *dst = poly_mul_nwc_pre(&cntt, src);
        }
        let mut z: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
        for (dst, (rp, cp)) in z.iter_mut().zip(r.iter().zip(cw.iter())) {
            for k in 0..NCOEFFS {
                dst[k] = add_mod(rp[k], cp[k]);
            }
        }
        // NOTE (Q-closure audit): `v = ⟨r,cw⟩` is deliberately NOT computed
        // or stored (pack `v` slots are zero). Its variance encodes `‖cw‖₂`
        // (e.g. `w = 0` forces `v ≡ 0`), a catastrophic witness distinguisher
        // through the only non-response wire value. Responses `z` and the
        // mask commitment `(t1, u)` are exactly witness-independent (see
        // Theorem 3); `v` was the sole leak. Aggregation follow-ups must
        // use blinded packing scalars with fresh analysis.
        let v: u32 = 0;
        if response_ok(&z) {
            return Ok((t1, z, u, v));
        }
        attempt += 1;
    }
    Err(Error::SamplingExhausted)
}

/// P8 red-team harness (legacy-domain, test-only): identical to the legacy
/// [`prove`] path but adds `bias` to every round's packing scalar before
/// challenge derivation and storage.
///
/// Retired by the v8 `u`-removal (Phase B/D16); until then available under
/// `legacy` for the P8 gap test.
#[cfg(all(test, feature = "legacy"))]
pub(crate) fn prove_with_u_bias(
    a: &MatrixA,
    w: &[Poly; M_COLS],
    y: &Commitment,
    t: u32,
    salt: &[u8; 32],
    bias: u32,
) -> Result<Proof> {
    use crate::params::PROOF_BYTES;
    if !check_relation(a, w, y, t) {
        return Err(Error::UnsatisfiedRelation);
    }
    let pubs: Publics = digest_publics(a, y);
    let antt: [[[u32; NCOEFFS]; M_COLS]; N_ROWS] = twisted_ntt_matrix(a);
    let mut body: [u8; PROOF_BYTES - 1] = [0; PROOF_BYTES - 1];
    let mut uvs: [u32; 2 * TAU] = [0; 2 * TAU];
    for j in 0..TAU {
        let inp: RoundInputs<'_> = RoundInputs {
            w,
            pubs: &pubs,
            t,
            mask_base: salt,
            salt,
            round: j,
            u_bias: bias,
            ctx: None,
            bin: false,
        };
        let (t1, z, u, v): (Commitment, [Poly; M_COLS], u32, u32) = prove_round(&antt, &inp)?;
        store_round(&mut body, j, &t1_digest(&t1), &z)?;
        uvs[2 * j] = u;
        uvs[2 * j + 1] = v;
    }
    finish_proof(&mut body, uvs, salt);
    Ok(Proof {
        version: PROOF_VERSION,
        body,
    })
}

/// Sample `N` mask polys uniform in `[-bound, bound]` (centered mod `Q`).
///
/// Generalized sampler: one 512-byte XOF stream per polynomial (128
/// candidates for 64 slots, rejection bound
/// `(2^32/(2·bound+1))·(2·bound+1)`). Shortfall returns
/// [`Error::SamplingExhausted`] (caller retries). Requires
/// `2·bound+1 < 2^32` and `N ≤ 256` (poly index fits one domain byte).
pub(crate) fn sample_polys<const N: usize>(
    seed: &[u8; 32],
    bound: u32,
) -> Result<[[u32; NCOEFFS]; N]> {
    let range: u32 = 2 * bound + 1;
    let rej: u64 = (u64::from(u32::MAX) / u64::from(range)) * u64::from(range);
    let mut out: [[u32; NCOEFFS]; N] = [[0; NCOEFFS]; N];
    for (c, poly) in out.iter_mut().enumerate() {
        let mut input: [u8; 34] = [0; 34];
        input[..32].copy_from_slice(seed);
        input[32] = 0x6D;
        input[33] = c as u8;
        let mut stream: [u8; 512] = [0; 512];
        xof_into(&input, crate::transcript::TAG_BLIND, &mut stream)?;
        let mut k: usize = 0;
        let mut pos: usize = 0;
        while k < NCOEFFS && pos + 4 <= stream.len() {
            let mut b: [u8; 4] = [0; 4];
            b.copy_from_slice(&stream[pos..pos + 4]);
            pos += 4;
            let v: u64 = u64::from(u32::from_le_bytes(b));
            if v >= rej {
                continue;
            }
            let centered_val: i64 = i64::from((v % u64::from(range)) as u32) - i64::from(bound);
            // Map to mod-`Q` representative (lossless: `|v| ≤ S < Q/2`).
            poly[k] = if centered_val < 0 {
                u32::try_from(i64::from(Q) + centered_val).expect("neg centered + Q < 2^32")
            } else {
                centered_val as u32
            };
            k += 1;
        }
        if k < NCOEFFS {
            return Err(Error::SamplingExhausted);
        }
    }
    Ok(out)
}

/// Sample a mask uniform in `[-MASK_BOUND, MASK_BOUND]` (centered mod `Q`).
///
/// Shortfall returns [`Error::SamplingExhausted`] (caller retries).
fn sample_mask(seed: &[u8; 32]) -> Result<[Poly; M_COLS]> {
    sample_polys(seed, MASK_BOUND)
}

/// Expand a sparse ternary challenge of weight [`CHAL_WEIGHT`].
///
/// First 96 stream bytes choose distinct positions (`byte % 64` is exactly
/// uniform); any unfilled slots after the stream take the lowest free index
/// (hash-degenerate streams only, documented bias note). Last 32 bytes give
/// signs (`+1`/`−1` as `1`/`Q−1`).
pub(crate) fn expand_challenge(seed: &[u8; 32]) -> Poly {
    let mut stream: [u8; 128] = [0; 128];
    // Infallible in practice (128 B ≤ 2048 cap); fall back to zero poly on
    // error so the function stays total (prover then fails downstream).
    if xof_into(seed, TAG_PROJ, &mut stream).is_err() {
        return [0; NCOEFFS];
    }
    let mut used: [bool; NCOEFFS] = [false; NCOEFFS];
    let mut out: Poly = [0; NCOEFFS];
    let mut placed: usize = 0;
    for b in &stream[..96] {
        if placed >= CHAL_WEIGHT {
            break;
        }
        let pos: usize = (*b as usize) % NCOEFFS;
        if !used[pos] {
            used[pos] = true;
            let sign: u32 = if (stream[96 + placed] & 1) == 0 {
                1
            } else {
                Q - 1
            };
            out[pos] = sign;
            placed += 1;
        }
    }
    // Deterministic fill for degenerate streams (probability ≈ 2^-512 input).
    let mut pos: usize = 0;
    while placed < CHAL_WEIGHT && pos < NCOEFFS {
        if !used[pos] {
            used[pos] = true;
            out[pos] = 1;
            placed += 1;
        }
        pos += 1;
    }
    out
}

/// Centered inner product `⟨a,b⟩ mod Q` over all coefficients.
///
/// Accumulator is `i128` (terms `≤ 2^32` in v0.1 call sites, sum `≪ 2^127`).
#[must_use]
pub fn inner_prod(a: &[Poly; M_COLS], b: &[Poly; M_COLS]) -> u32 {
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

/// Accept iff every response coefficient is within `±bound` (centered).
///
/// Constant-scan, branchless flag accumulation — same timing discipline as
/// [`response_ok`] for any block width.
#[must_use]
pub fn response_ok_n<const N: usize>(z: &[[u32; NCOEFFS]; N], bound: i64) -> bool {
    let mut bad: u64 = 0;
    for poly in z {
        for c in poly {
            let v: i64 = centered(*c);
            bad |= u64::from(v < -bound) | u64::from(v > bound);
        }
    }
    bad == 0
}

/// Accept iff every response coefficient is within `±RESP_BOUND` (centered).
///
/// Constant-scan: no early exit, so rejection timing does not reveal the
/// position of the first out-of-bound coefficient (Q8 timing fix — the
/// previous early-return leaked it). Flag accumulation is branchless
/// (`setcc`-class instructions, data-independent latency on `x86_64`).
#[must_use]
pub fn response_ok(z: &[Poly; M_COLS]) -> bool {
    response_ok_n(z, i64::from(RESP_BOUND))
}

/// Flattened public inputs, hashed once per prove/verify call (S1 hoist).
///
/// `round_challenge` absorbs these digests instead of re-flattening and
/// re-hashing 9 KB per round. Binding is preserved by collision resistance
/// (documented composition); challenges are byte-identical to the unhoisted
/// derivation (pinned by the Python differential, which implements the same
/// absorbs).
pub(crate) struct Publics {
    /// `hash(flatten(A))`.
    pub a_digest: [u8; 32],
    /// Flattened `y` (2304 B, absorbed directly).
    pub ybytes: [u8; N_ROWS * NCOEFFS * 4],
}

/// Precompute per-call public transcript material from `(a, y)`.
// 23 KB `abytes` frame: see `commit::derive_matrix` (same rationale).
#[must_use]
#[allow(clippy::large_stack_arrays)]
pub(crate) fn digest_publics(a: &MatrixA, y: &Commitment) -> Publics {
    let mut abytes: [u8; N_ROWS * M_COLS * NCOEFFS * 4] = [0; N_ROWS * M_COLS * NCOEFFS * 4];
    for (r, row) in a.iter().enumerate() {
        for (c, poly) in row.iter().enumerate() {
            for (k, coeff) in poly.iter().enumerate() {
                let o: usize = (r * M_COLS + c) * NCOEFFS * 4 + k * 4;
                abytes[o..o + 4].copy_from_slice(&coeff.to_le_bytes());
            }
        }
    }
    let mut ybytes: [u8; N_ROWS * NCOEFFS * 4] = [0; N_ROWS * NCOEFFS * 4];
    for (r, poly) in y.iter().enumerate() {
        for (k, coeff) in poly.iter().enumerate() {
            ybytes[r * NCOEFFS * 4 + k * 4..r * NCOEFFS * 4 + k * 4 + 4]
                .copy_from_slice(&coeff.to_le_bytes());
        }
    }
    Publics {
        a_digest: hash(&abytes),
        ybytes,
    }
}

/// Round challenge: transcript over all public inputs + round commitments.
///
/// Binds `(params, A, y, t, salt, round, t1, u)` — `A`/`y` via the hoisted
/// [`Publics`]; the response `z` is bound through the linear equation it
/// must satisfy (P6). All absorbs are within transcript bounds.
///
/// # Errors
/// * [`Error::TranscriptError`] (unreachable: fixed sizes).
pub(crate) fn round_challenge(
    pubs: &Publics,
    t: u32,
    salt: &[u8; 32],
    round: usize,
    t1d: &[u8; 32],
    u: u32,
) -> Result<[u8; 32]> {
    let mut tr: Transcript = Transcript::new(b"sq-pq/v0.3/R*");
    // Bind the frozen parameters + proof version first: a proof verified
    // under different params must fail challenge recomputation.
    let mut pbytes: [u8; 32] = [0; 32];
    pbytes[0..8].copy_from_slice(&(crate::params::D as u64).to_le_bytes());
    pbytes[8..12].copy_from_slice(&Q.to_le_bytes());
    pbytes[12..16].copy_from_slice(&BETA.to_le_bytes());
    pbytes[16..20].copy_from_slice(&B_NORM.to_le_bytes());
    pbytes[20..24].copy_from_slice(&RESP_BOUND.to_le_bytes());
    pbytes[24] = TAU as u8;
    pbytes[25] = crate::params::PROOF_VERSION;
    tr.absorb(b"params", &pbytes)?;
    tr.absorb(b"A", &pubs.a_digest)?;
    tr.absorb(b"y", &pubs.ybytes)?;
    tr.absorb(b"t", &t.to_le_bytes())?;
    tr.absorb(b"salt", salt)?;
    tr.absorb(b"round", &[round as u8])?;
    tr.absorb(b"t1", t1d)?;
    tr.absorb(b"u", &u.to_le_bytes())?;
    tr.challenge32(TAG_PROJ)
}

/// Round challenge, context-bound path (Phase 1.7).
///
/// Identical absorbs to [`round_challenge`] under a distinct domain
/// (`sq-pq/v0.3/R*-ctx`) plus `absorb("ctx", ctx)`: proofs made for one
/// context never verify under another (cross-chain replay fails closed),
/// and ctx-path proofs never verify under legacy [`crate::verifier::verify`]
/// or vice versa (domain separation, not version bits).
///
/// Callers assemble `ctx` as `chain_id ‖ protocol_version ‖ tx_hash`
/// (recommended 96 B or less); the transcript caps absorbs at 2048 B and
/// longer contexts fail closed with [`Error::TranscriptError`].
///
/// # Errors
/// * [`Error::TranscriptError`] if `ctx.len() > 2048`.
pub(crate) fn round_challenge_ctx(
    pubs: &Publics,
    t: u32,
    salt: &[u8; 32],
    round: usize,
    t1d: &[u8; 32],
    u: u32,
    ctx: &[u8],
) -> Result<[u8; 32]> {
    let mut tr: Transcript = Transcript::new(b"sq-pq/v0.3/R*-ctx");
    let mut pbytes: [u8; 32] = [0; 32];
    pbytes[0..8].copy_from_slice(&(crate::params::D as u64).to_le_bytes());
    pbytes[8..12].copy_from_slice(&Q.to_le_bytes());
    pbytes[12..16].copy_from_slice(&BETA.to_le_bytes());
    pbytes[16..20].copy_from_slice(&B_NORM.to_le_bytes());
    pbytes[20..24].copy_from_slice(&RESP_BOUND.to_le_bytes());
    pbytes[24] = TAU as u8;
    pbytes[25] = crate::params::PROOF_VERSION;
    tr.absorb(b"params", &pbytes)?;
    tr.absorb(b"A", &pubs.a_digest)?;
    tr.absorb(b"y", &pubs.ybytes)?;
    tr.absorb(b"t", &t.to_le_bytes())?;
    tr.absorb(b"ctx", ctx)?;
    tr.absorb(b"salt", salt)?;
    tr.absorb(b"round", &[round as u8])?;
    tr.absorb(b"t1", t1d)?;
    tr.absorb(b"u", &u.to_le_bytes())?;
    tr.challenge32(TAG_PROJ)
}

/// Round challenge, `R_bin` path (binary relation, no `t`).
///
/// Own domains (`sq-pq/v0.3/R*-bin`, `.../R*-bin-ctx` with `ctx` absorbed):
/// `R_bin` proofs never verify under any `R*` entry point or vice versa.
/// Absorbs the params block, `A`, `y`, optional `ctx`, `salt`, `round`,
/// `t1`, `u`, plus the relation label `R-bin` (defense in depth alongside
/// the domain). There is no `t`: the binary equation has no free scalar.
///
/// # Errors
/// * [`Error::TranscriptError`] if `ctx.len() > 2048`.
pub(crate) fn round_challenge_bin(
    pubs: &Publics,
    salt: &[u8; 32],
    round: usize,
    t1d: &[u8; 32],
    u: u32,
    ctx: Option<&[u8]>,
) -> Result<[u8; 32]> {
    let mut tr: Transcript = Transcript::new(match ctx {
        Some(_) => b"sq-pq/v0.3/R*-bin-ctx",
        None => b"sq-pq/v0.3/R*-bin",
    });
    let mut pbytes: [u8; 32] = [0; 32];
    pbytes[0..8].copy_from_slice(&(crate::params::D as u64).to_le_bytes());
    pbytes[8..12].copy_from_slice(&Q.to_le_bytes());
    pbytes[12..16].copy_from_slice(&BETA.to_le_bytes());
    pbytes[16..20].copy_from_slice(&B_NORM.to_le_bytes());
    pbytes[20..24].copy_from_slice(&RESP_BOUND.to_le_bytes());
    pbytes[24] = TAU as u8;
    pbytes[25] = crate::params::PROOF_VERSION;
    tr.absorb(b"params", &pbytes)?;
    tr.absorb(b"rel", b"R-bin")?;
    tr.absorb(b"A", &pubs.a_digest)?;
    tr.absorb(b"y", &pubs.ybytes)?;
    if let Some(c) = ctx {
        tr.absorb(b"ctx", c)?;
    }
    tr.absorb(b"salt", salt)?;
    tr.absorb(b"round", &[round as u8])?;
    tr.absorb(b"t1", t1d)?;
    tr.absorb(b"u", &u.to_le_bytes())?;
    tr.challenge32(TAG_PROJ)
}
const _: () = assert!(b"0l0-hedge-R*".len() == 12, "R* hedge tag width");
const _: () = assert!(b"0l0-hedge-Rbin".len() == 14, "Rbin hedge tag width");

/// Mask randomness derives from the full statement, not salt alone (WS3.2):
/// equal `(w, salt)` under different `ctx` (or different statements)
/// yields different masks, closing the SR-1b cross-context subtraction.
/// The digest is prover-local (masks never leave the prover except through
/// `t1`/`u`/`z`), so hedging changes no wire byte and needs no verifier
/// change — hedged proofs verify under the matching verifier.
/// `entropy` MUST be 32 fresh caller bytes per proof; all-zero entropy
/// fails closed with [`Error::EntropyRequired`] — the library never
/// silently degrades to deterministic hedging (D19: zero-dep +
/// `forbid(unsafe)` forbid an internal OS-RNG, so freshness is the
/// caller's duty, enforced here).
/// Hedged mask base: `H(tag ‖ flatten(w) ‖ a_digest ‖ y_digest ‖ t ‖
/// ctx_digest ‖ salt ‖ entropy)` (all fields fixed-size — unambiguous).
///
/// # Errors
/// * [`Error::EntropyRequired`] if `entropy` is all zeros.
fn hedge_digest(
    w: &[Poly; M_COLS],
    pubs: &Publics,
    t: u32,
    ctx: Option<&[u8]>,
    salt: &[u8; 32],
    entropy: &[u8; 32],
) -> Result<[u8; 32]> {
    if entropy == &[0; 32] {
        return Err(Error::EntropyRequired);
    }
    let mut input: [u8; 12 + M_COLS * NCOEFFS * 4 + 32 * 5 + 4] = [0; 2736];
    input[..12].copy_from_slice(b"0l0-hedge-R*");
    for (c, poly) in w.iter().enumerate() {
        for (k, coeff) in poly.iter().enumerate() {
            let o: usize = 12 + (c * NCOEFFS + k) * 4;
            input[o..o + 4].copy_from_slice(&coeff.to_le_bytes());
        }
    }
    let flat: usize = 12 + M_COLS * NCOEFFS * 4;
    input[flat..flat + 32].copy_from_slice(&pubs.a_digest);
    input[flat + 32..flat + 64].copy_from_slice(&hash(&pubs.ybytes));
    input[flat + 64..flat + 68].copy_from_slice(&t.to_le_bytes());
    let ctx_digest: [u8; 32] = hash(ctx.unwrap_or(&[]));
    input[flat + 68..flat + 100].copy_from_slice(&ctx_digest);
    input[flat + 100..flat + 132].copy_from_slice(salt);
    input[flat + 132..flat + 164].copy_from_slice(entropy);
    Ok(hash(&input))
}

/// Hedged mask base for the `R_bin` path (no `t` scalar — the relation
/// label in the tag separates the domain instead).
///
/// # Errors
/// * [`Error::EntropyRequired`] if `entropy` is all zeros.
fn hedge_digest_bin(
    b: &[Poly; M_COLS],
    pubs: &Publics,
    ctx: Option<&[u8]>,
    salt: &[u8; 32],
    entropy: &[u8; 32],
) -> Result<[u8; 32]> {
    if entropy == &[0; 32] {
        return Err(Error::EntropyRequired);
    }
    let mut input: [u8; 14 + M_COLS * NCOEFFS * 4 + 32 * 5] = [0; 2734];
    input[..14].copy_from_slice(b"0l0-hedge-Rbin");
    for (c, poly) in b.iter().enumerate() {
        for (k, coeff) in poly.iter().enumerate() {
            let o: usize = 14 + (c * NCOEFFS + k) * 4;
            input[o..o + 4].copy_from_slice(&coeff.to_le_bytes());
        }
    }
    let flat: usize = 14 + M_COLS * NCOEFFS * 4;
    input[flat..flat + 32].copy_from_slice(&pubs.a_digest);
    input[flat + 32..flat + 64].copy_from_slice(&hash(&pubs.ybytes));
    let ctx_digest: [u8; 32] = hash(ctx.unwrap_or(&[]));
    input[flat + 64..flat + 96].copy_from_slice(&ctx_digest);
    input[flat + 96..flat + 128].copy_from_slice(salt);
    input[flat + 128..flat + 160].copy_from_slice(entropy);
    Ok(hash(&input))
}

/// Shared body of the context/hedged provers (legacy [`prove`] keeps its
/// own path so its bytes stay pinned by the Python differential).
///
/// `entropy = Some` selects the hedged mask base (`hedge_digest`, fail
/// closed on all-zero entropy); `None` keeps the legacy public-salt masks
/// (gated behind `legacy` with the callers).
fn prove_path(
    a: &MatrixA,
    w: &[Poly; M_COLS],
    y: &Commitment,
    t: u32,
    salt: &[u8; 32],
    ctx: Option<&[u8]>,
    entropy: Option<&[u8; 32]>,
) -> Result<Proof> {
    if !check_relation(a, w, y, t) {
        return Err(Error::UnsatisfiedRelation);
    }
    if let Some(c) = ctx {
        if c.len() > 2048 {
            return Err(Error::TranscriptError);
        }
    }
    let pubs: Publics = digest_publics(a, y);
    let antt: [[[u32; NCOEFFS]; M_COLS]; N_ROWS] = twisted_ntt_matrix(a);
    let mask_base: [u8; 32] = match entropy {
        Some(e) => hedge_digest(w, &pubs, t, ctx, salt, e)?,
        None => *salt,
    };
    let mut body: [u8; crate::params::PROOF_BYTES - 1] = [0; crate::params::PROOF_BYTES - 1];
    let mut uvs: [u32; 2 * TAU] = [0; 2 * TAU];
    for j in 0..TAU {
        let inp: RoundInputs<'_> = RoundInputs {
            w,
            pubs: &pubs,
            t,
            mask_base: &mask_base,
            salt,
            round: j,
            u_bias: 0,
            ctx,
            bin: false,
        };
        let (t1, z, u, v): (Commitment, [Poly; M_COLS], u32, u32) = prove_round(&antt, &inp)?;
        store_round(&mut body, j, &t1_digest(&t1), &z)?;
        uvs[2 * j] = u;
        uvs[2 * j + 1] = v;
    }
    finish_proof(&mut body, uvs, salt);
    Ok(Proof {
        version: PROOF_VERSION,
        body,
    })
}

/// Prove with context binding (Phase 1.7): `ctx` (chain id, protocol
/// version, tx hash) feeds every round challenge under a dedicated domain.
///
/// Legacy entry point (public-salt masks, SR-1): gated behind `legacy`
/// (WS3.1/D18). Deployments MUST use [`prove_ctx_hedged`].
///
/// A proof made for `ctx_a` fails under any `ctx_b != ctx_a`, and never
/// verifies under the legacy verifier (or vice versa).
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `!check_relation(a, w, y, t)`.
/// * [`Error::SamplingExhausted`] if rejection sampling fails.
/// * [`Error::TranscriptError`] if `ctx.len() > 2048`.
#[cfg(feature = "legacy")]
pub fn prove_ctx(
    a: &MatrixA,
    w: &[Poly; M_COLS],
    y: &Commitment,
    t: u32,
    salt: &[u8; 32],
    ctx: &[u8],
) -> Result<Proof> {
    prove_path(a, w, y, t, salt, Some(ctx), None)
}

/// Prove with hedged masking randomness (Phase 1.6).
///
/// Legacy entry point (no context binding, SR-1b): gated behind `legacy`
/// (WS3.1/D18). Deployments MUST use [`prove_ctx_hedged`].
///
/// Masks derive from the full statement digest instead of salt alone
/// (`hedge_digest`), so reusing a salt (caller bug) no longer reuses
/// masks across different witnesses, and fresh per-proof `entropy`
/// (caller OS randomness) makes even same-witness salt reuse safe. Wire
/// format unchanged: verifies under the matching verifier.
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `!check_relation(a, w, y, t)`.
/// * [`Error::SamplingExhausted`] if rejection sampling fails.
/// * [`Error::EntropyRequired`] if `entropy` is all zeros (fail closed).
#[cfg(feature = "legacy")]
pub fn prove_hedged(
    a: &MatrixA,
    w: &[Poly; M_COLS],
    y: &Commitment,
    t: u32,
    salt: &[u8; 32],
    entropy: &[u8; 32],
) -> Result<Proof> {
    prove_path(a, w, y, t, salt, None, Some(entropy))
}

/// Prove with both context binding and hedged masks (deployment entry
/// point: Phase 1.6 + 1.7 combined). Verifies under
/// [`crate::verifier::verify_ctx`] with the same `ctx`.
///
/// Masks bind the full statement (`hedge_digest`); all-zero `entropy`
/// fails closed.
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `!check_relation(a, w, y, t)`.
/// * [`Error::SamplingExhausted`] if rejection sampling fails.
/// * [`Error::EntropyRequired`] if `entropy` is all zeros (fail closed).
/// * [`Error::TranscriptError`] if `ctx.len() > 2048`.
pub fn prove_ctx_hedged(
    a: &MatrixA,
    w: &[Poly; M_COLS],
    y: &Commitment,
    t: u32,
    salt: &[u8; 32],
    ctx: &[u8],
    entropy: &[u8; 32],
) -> Result<Proof> {
    prove_path(a, w, y, t, salt, Some(ctx), Some(entropy))
}

/// Shared body of the `R_bin` provers (binary relation for `0l0_chain`
/// range gadgets; same wire format, dedicated challenge domains).
///
/// `entropy = Some` selects the hedged mask base (`hedge_digest_bin`,
/// fail closed on all-zero entropy); `None` keeps the legacy public-salt
/// masks (gated behind `legacy` with the callers).
fn prove_bin_path(
    a: &MatrixA,
    b: &[Poly; M_COLS],
    y: &Commitment,
    salt: &[u8; 32],
    ctx: Option<&[u8]>,
    entropy: Option<&[u8; 32]>,
) -> Result<Proof> {
    if !check_relation_bin(a, b, y) {
        return Err(Error::UnsatisfiedRelation);
    }
    if let Some(c) = ctx {
        if c.len() > 2048 {
            return Err(Error::TranscriptError);
        }
    }
    let pubs: Publics = digest_publics(a, y);
    let antt: [[[u32; NCOEFFS]; M_COLS]; N_ROWS] = twisted_ntt_matrix(a);
    let mask_base: [u8; 32] = match entropy {
        Some(e) => hedge_digest_bin(b, &pubs, ctx, salt, e)?,
        None => *salt,
    };
    let mut body: [u8; crate::params::PROOF_BYTES - 1] = [0; crate::params::PROOF_BYTES - 1];
    let mut uvs: [u32; 2 * TAU] = [0; 2 * TAU];
    for j in 0..TAU {
        let inp: RoundInputs<'_> = RoundInputs {
            w: b,
            pubs: &pubs,
            t: 0,
            mask_base: &mask_base,
            salt,
            round: j,
            u_bias: 0,
            ctx,
            bin: true,
        };
        let (t1, z, u, v): (Commitment, [Poly; M_COLS], u32, u32) = prove_round(&antt, &inp)?;
        store_round(&mut body, j, &t1_digest(&t1), &z)?;
        uvs[2 * j] = u;
        uvs[2 * j + 1] = v;
    }
    finish_proof(&mut body, uvs, salt);
    Ok(Proof {
        version: PROOF_VERSION,
        body,
    })
}

/// Prove knowledge of a (prover-attested binary) witness for `(a, y)`
/// (`R_bin`: `A·b = y` with all coefficients `0`/`1`).
///
/// Legacy entry point (public-salt masks, SR-1): gated behind `legacy`
/// (WS3.1/D18). Deployments MUST use [`prove_bin_ctx_hedged`].
///
/// Same response machinery and wire format as the legacy prover, dedicated
/// challenge domain (`R*-bin`): proofs never verify under any `R*` entry
/// point or vice versa. Range-gadget relation for `0l0_chain`.
/// Scope: the binary equation is enforced prover-side
/// ([`Error::UnsatisfiedRelation`]) and extractor-side only —
/// verification establishes a SHORT preimage (O-RANGE class, see
/// `docs/extraction.md` §7).
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `!check_relation_bin(a, b, y)`
///   (in particular any `−1` coefficient fails the binary equation).
/// * [`Error::SamplingExhausted`] if rejection sampling fails
///   [`SAMPLING_RETRIES`] attempts in any round.
#[cfg(feature = "legacy")]
pub fn prove_bin(
    a: &MatrixA,
    b: &[Poly; M_COLS],
    y: &Commitment,
    salt: &[u8; 32],
) -> Result<Proof> {
    prove_bin_path(a, b, y, salt, None, None)
}

/// Context-bound `R_bin` prover.
///
/// Legacy entry point (public-salt masks, SR-1): gated behind `legacy`
/// (WS3.1/D18). Deployments MUST use [`prove_bin_ctx_hedged`].
/// Verifies under the legacy `R_bin` verifier with the same `ctx`.
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `!check_relation_bin(a, b, y)`.
/// * [`Error::SamplingExhausted`] if rejection sampling fails.
/// * [`Error::TranscriptError`] if `ctx.len() > 2048`.
#[cfg(feature = "legacy")]
pub fn prove_bin_ctx(
    a: &MatrixA,
    b: &[Poly; M_COLS],
    y: &Commitment,
    salt: &[u8; 32],
    ctx: &[u8],
) -> Result<Proof> {
    prove_bin_path(a, b, y, salt, Some(ctx), None)
}

/// Hedged `R_bin` prover (deployment entry point for range gadgets).
/// Masks bind the full statement (`hedge_digest_bin`); all-zero
/// `entropy` fails closed. Verifies under the legacy `R_bin` verifier.
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `!check_relation_bin(a, b, y)`.
/// * [`Error::SamplingExhausted`] if rejection sampling fails.
/// * [`Error::EntropyRequired`] if `entropy` is all zeros (fail closed).
pub fn prove_bin_hedged(
    a: &MatrixA,
    b: &[Poly; M_COLS],
    y: &Commitment,
    salt: &[u8; 32],
    entropy: &[u8; 32],
) -> Result<Proof> {
    prove_bin_path(a, b, y, salt, None, Some(entropy))
}

/// Context-bound hedged `R_bin` prover (deployment entry point).
/// Verifies under [`crate::verifier::verify_bin_ctx`] with the same `ctx`.
///
/// # Errors
/// * [`Error::UnsatisfiedRelation`] if `!check_relation_bin(a, b, y)`.
/// * [`Error::SamplingExhausted`] if rejection sampling fails.
/// * [`Error::EntropyRequired`] if `entropy` is all zeros (fail closed).
/// * [`Error::TranscriptError`] if `ctx.len() > 2048`.
pub fn prove_bin_ctx_hedged(
    a: &MatrixA,
    b: &[Poly; M_COLS],
    y: &Commitment,
    salt: &[u8; 32],
    ctx: &[u8],
    entropy: &[u8; 32],
) -> Result<Proof> {
    prove_bin_path(a, b, y, salt, Some(ctx), Some(entropy))
}

/// Deterministic ternary witness sampler for tests/benches.
///
/// Coefficients from `XOF(seed) mod 3` → `{0, 1, Q-1}`; `y = commit(a, w)`,
/// `t = ⟨w,w⟩ mod Q` (= support weight for ternary `w`).
///
/// # Panics
/// Panics if the fixed 1024-byte XOF stream fails (unreachable: under the
/// 2048-byte cap by construction).
#[must_use]
pub fn sample_witness_for(a: &MatrixA, seed: &[u8; 32]) -> ([Poly; M_COLS], Commitment, u32) {
    let mut stream: [u8; 1024] = [0; 1024];
    xof_into(seed, TAG_WITNESS, &mut stream).expect("fixed 1024B stream");
    let mut w: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    let mut pos: usize = 0;
    for poly in &mut w {
        for c in poly.iter_mut() {
            *c = match stream[pos % stream.len()] % 3 {
                0 => 0,
                1 => 1,
                _ => Q - 1,
            };
            pos += 1;
        }
    }
    let y: Commitment = commit(a, &w);
    let t: u32 = inner_prod(&w, &w);
    (w, y, t)
}

/// Deterministic binary witness sampler for `R_bin` tests.
///
/// Coefficients from `XOF(seed) mod 2` → `{0, 1}`; `y = commit(a, b)`.
/// Bit-ness holds by construction (`check_relation_bin` must accept).
///
/// # Panics
/// Panics if the fixed 1024-byte XOF stream fails (unreachable: under the
/// 2048-byte cap by construction).
#[must_use]
pub fn sample_binary_for(a: &MatrixA, seed: &[u8; 32]) -> ([Poly; M_COLS], Commitment) {
    let mut stream: [u8; 1024] = [0; 1024];
    xof_into(seed, TAG_WITNESS, &mut stream).expect("fixed 1024B stream");
    let mut b: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
    let mut pos: usize = 0;
    for poly in &mut b {
        for c in poly.iter_mut() {
            *c = u32::from(stream[pos % stream.len()] % 2);
            pos += 1;
        }
    }
    let y: Commitment = commit(a, &b);
    (b, y)
}

#[cfg(test)]
#[allow(clippy::missing_panics_doc)]
#[allow(clippy::cast_precision_loss)] // test statistics only; all values « 2^53, exact
mod tests {
    use super::{
        centered, check_relation, expand_challenge, response_ok, sample_mask, sample_witness_for,
    };
    use crate::params::{MASK_BOUND, Q};
    use crate::ring::{poly_mul_nwc, Poly, NCOEFFS};

    /// Witness width (coefficients) for the SR-2 least-squares exhibit.
    const SR2_DIM: usize = crate::params::M_COLS * crate::ring::NCOEFFS;

    // 23 KB test-only zero matrix: see `commit::derive_matrix` rationale.
    #[allow(clippy::large_stack_arrays)]
    fn zero_matrix() -> crate::commit::MatrixA {
        [[[0; NCOEFFS]; crate::params::M_COLS]; crate::params::N_ROWS]
    }

    #[test]
    fn centered_smoke() {
        assert_eq!(centered(0), 0);
        assert_eq!(centered(1), 1);
        assert_eq!(centered(Q - 1), -1);
    }

    #[test]
    fn zero_witness_zero_commitment_passes() {
        let a: crate::commit::MatrixA = zero_matrix();
        let w: [Poly; crate::params::M_COLS] = [[0; NCOEFFS]; crate::params::M_COLS];
        let y: crate::commit::Commitment = [[0; NCOEFFS]; crate::params::N_ROWS];
        assert!(check_relation(&a, &w, &y, 0));
    }

    #[test]
    fn norm_violation_fails() {
        let a: crate::commit::MatrixA = zero_matrix();
        let mut w: [Poly; crate::params::M_COLS] = [[0; NCOEFFS]; crate::params::M_COLS];
        w[0][0] = 2; // BETA = 1 exceeded
        let y: crate::commit::Commitment = [[0; NCOEFFS]; crate::params::N_ROWS];
        assert!(!check_relation(&a, &w, &y, 4));
    }

    /// P7: masks respect `±MASK_BOUND` by construction (32 seeds).
    #[test]
    fn masks_within_bound() {
        let bound: i64 = i64::from(MASK_BOUND);
        for i in 0..32u8 {
            let mut seed: [u8; 32] = [9; 32];
            seed[0] = i;
            let r: [Poly; crate::params::M_COLS] = sample_mask(&seed).expect("mask samples");
            for poly in &r {
                for c in poly {
                    let v: i64 = centered(*c);
                    assert!(v >= -bound && v <= bound);
                }
            }
        }
    }

    /// P7: rejection acceptance rate in the analyzed band.
    ///
    /// Per-coefficient accept `p = (2·RESP+1)/(2·MASK+1) = 25945/26001`;
    /// per-640-coeff response `p^640 ≈ 0.252`. Asserts the measured rate
    /// over 40 masks lands in `[0.05, 0.475]` (documents `M ≈ 3.97`).
    #[test]
    fn response_acceptance_in_band() {
        let mut ok: u32 = 0;
        let n: u32 = 40;
        for i in 0..n {
            let mut seed: [u8; 32] = [5; 32];
            seed[0] = i as u8;
            let r: [Poly; crate::params::M_COLS] = sample_mask(&seed).expect("mask samples");
            if response_ok(&r) {
                ok += 1;
            }
        }
        assert!((2..=19).contains(&ok), "accept {ok}/{n}, want 2..=19");
    }

    /// P7: challenge-times-witness shift premise for the hiding review.
    ///
    /// `‖c⋆w‖_∞ ≤ CHAL_WEIGHT` for ternary `w` (each output coefficient sums
    /// at most 26 signed `±1` products). Per-coefficient statistical shift
    /// is therefore `≤ 26` over width `26001` (`≈2^-10.0`); the joint
    /// 640-coefficient union bound is vacuous — hiding rests on exact
    /// conditional uniformity (`accepted_response_uniform_chi2`), abort
    /// locality, and the unique-SVP mask leg (see `docs/lattice-margin.md`).
    #[test]
    fn challenge_shift_bounded() {
        let a: crate::commit::MatrixA = zero_matrix();
        let (w, _, _): (
            [Poly; crate::params::M_COLS],
            crate::commit::Commitment,
            u32,
        ) = sample_witness_for(&a, &[77; 32]);
        for i in 0..8u8 {
            let mut seed: [u8; 32] = [3; 32];
            seed[0] = i;
            let c: Poly = expand_challenge(&seed);
            for src in &w {
                let cw: Poly = poly_mul_nwc(&c, src);
                for coeff in &cw {
                    let v: i64 = centered(*coeff);
                    assert!((-26..=26).contains(&v), "shift {v} exceeds 26");
                }
            }
        }
        // Weight premise itself: exactly CHAL_WEIGHT nonzero ±1 coefficients.
        let c0: Poly = expand_challenge(&[3; 32]);
        let mut nz: u32 = 0;
        for coeff in &c0 {
            assert!(*coeff == 0 || *coeff == 1 || *coeff == Q - 1);
            if *coeff != 0 {
                nz += 1;
            }
        }
        assert_eq!(nz as usize, crate::params::CHAL_WEIGHT);
    }

    /// P7/Q3: joint statistical-hiding bound, integer-exact — RETIRED as a
    /// strength claim in v3 (kept as an arithmetic pin with honest verdict).
    ///
    /// Per-coefficient shift `≤ 26` over mask width `2·MASK_BOUND+1 = 26001`
    /// gives joint union bound `640·26/26001 ≈ 0.64` — VACUOUS (it was
    /// `< 2^-4` only because v2 masks were huge). This test pins the new
    /// arithmetic and the exact-uniformity premise that replaces it:
    /// `MASK_BOUND − RESP_BOUND ≥ CHAL_WEIGHT` (window containment, the
    /// theorem behind `accepted_response_uniform_chi2`). Statistical hiding
    /// now rests on exact conditional uniformity of accepted responses plus
    /// abort locality (rejection events never leave the prover); the
    /// unconditional `(t1, u)` signal is a computational question answered
    /// by the unique-SVP mask leg (`docs/lattice-margin.md`).
    #[test]
    fn hiding_joint_tv_bound() {
        use crate::params::{BETA, CHAL_WEIGHT, MASK_BOUND, M_COLS, RESP_BOUND};
        use crate::ring::NCOEFFS;
        // Window containment (exact-uniformity premise, integer-exact).
        assert!(MASK_BOUND - RESP_BOUND >= (CHAL_WEIGHT as u32) * BETA);
        // Honest arithmetic pin: union bound = 16640/26001 ≈ 0.64, vacuous
        // as a TV claim (kept pinned so any future param change revisits it).
        let num: u64 = M_COLS as u64 * NCOEFFS as u64 * CHAL_WEIGHT as u64;
        let den: u64 = 2 * u64::from(MASK_BOUND) + 1;
        assert_eq!((num, den), (16_640, 26_001));
    }

    /// Brutal: 1000 challenge seeds — weight exactly 26, coefficients in
    /// `{0, ±1}`, never the zero polynomial (which would void soundness).
    #[test]
    fn challenge_distribution_1000() {
        use super::expand_challenge;
        for i in 0..1000u32 {
            let mut seed: [u8; 32] = [0xC4; 32];
            seed[..4].copy_from_slice(&i.to_le_bytes());
            let c: Poly = expand_challenge(&seed);
            let mut nz: u32 = 0;
            for coeff in &c {
                assert!(*coeff == 0 || *coeff == 1 || *coeff == Q - 1);
                if *coeff != 0 {
                    nz += 1;
                }
            }
            assert_eq!(nz as usize, crate::params::CHAL_WEIGHT, "seed {i}");
        }
        // Determinism: same seed twice, same challenge.
        assert_eq!(expand_challenge(&[9; 32]), expand_challenge(&[9; 32]));
    }

    /// Brutal: Euclidean edge — exactly 64 unit coefficients give
    /// `‖w‖₂² = 64`, exactly at `B_NORM`, and must PASS with `t = 64`.
    /// (65 is unreachable without an infinity-norm violation: 64 ternary
    /// slots of `±1` max out at 64. The infinity edge is covered by
    /// `norm_violation_fails`.)
    #[test]
    fn euclidean_edge_exactly_64() {
        use crate::commit::{commit, Commitment};
        let a: crate::commit::MatrixA = zero_matrix();
        let mut w: [Poly; crate::params::M_COLS] = [[0; NCOEFFS]; crate::params::M_COLS];
        w[0] = [1; NCOEFFS];
        let y: Commitment = commit(&a, &w);
        assert!(check_relation(&a, &w, &y, 64));
    }

    /// Q-closure: accepted responses are EXACTLY uniform (χ² exhibit).
    ///
    /// For fixed shift `|s| ≤ S−B` (here worst-case constant `s = +24`),
    /// acceptance `|r+s| ≤ B` keeps exactly the `2B+1` values mapping
    /// bijectively onto `[-B, B]` — the conditional output distribution is
    /// uniform with total-variation distance ZERO, not merely bounded.
    /// This supersedes the union-bound argument: per-proof responses leak
    /// nothing statistically; the remaining hiding question is purely
    /// computational (mask recovery, `docs/lattice-margin.md`).
    /// Masks here come from splitmix (distribution-equivalent uniform
    /// input; XOF→uniform separately KAT-pinned, acceptance-tested above).
    #[test]
    fn accepted_response_uniform_chi2() {
        use crate::params::{MASK_BOUND, RESP_BOUND};
        const NB: usize = 64;
        let s: i64 = 24;
        let bound: i64 = i64::from(RESP_BOUND);
        let width: u64 = 2 * u64::from(RESP_BOUND) + 1;
        // Exact bucket sizes for the partition `b = (v+B)*64 // width`.
        let mut expected: [u64; NB] = [0; NB];
        let mut v: i64 = -bound;
        while v <= bound {
            let b: usize = ((v + bound) as u64 * NB as u64 / width) as usize;
            expected[b.min(NB - 1)] += 1;
            v += 1;
        }
        let mut obs: [u64; NB] = [0; NB];
        let mut rng: u64 = 0x5EED_1234_5678_9ABC;
        let mut accepted: u32 = 0;
        let target: u32 = 20_000;
        while accepted < target {
            // Uniform r in [-S, S] via 64-bit splitmix reduced mod width.
            rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut x: u64 = rng;
            x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            x ^= x >> 31;
            let r: i64 = (x % (2 * u64::from(MASK_BOUND) + 1)) as i64 - i64::from(MASK_BOUND);
            let z: i64 = r + s;
            if z < -bound || z > bound {
                continue;
            }
            let b: usize = ((z + bound) as u64 * NB as u64 / width) as usize;
            obs[b.min(NB - 1)] += 1;
            accepted += 1;
        }
        let mut chi2: f64 = 0.0;
        for b in 0..NB {
            let scale: f64 = f64::from(accepted) / width as f64;
            let e: f64 = expected[b] as f64 * scale;
            let d: f64 = obs[b] as f64 - e;
            chi2 += d * d / e;
        }
        // χ²_63: 99.9% critical ≈ 109; threshold 130 ⇒ false-alarm ≈ 1e-5.
        assert!(chi2 < 130.0, "non-uniform accepted responses? chi2={chi2}");
    }

    /// Solve `c⋆x = b` (negacyclic) mod `Q` by Gauss–Jordan elimination.
    ///
    /// Returns `None` when `c` is not invertible (hash-degenerate
    /// challenges only — the caller retries with a fresh salt).
    fn solve_negacyclic(c: &Poly, b: &Poly) -> Option<Poly> {
        let q: u64 = u64::from(Q);
        let mut m: Vec<[u64; 65]> = vec![[0; 65]; 64];
        for (k, row) in m.iter_mut().enumerate() {
            for (j, cell) in row.iter_mut().take(64).enumerate() {
                let cc: u32 = if j <= k { c[k - j] } else { c[NCOEFFS + k - j] };
                // Negacyclic wrap contributes with a minus sign.
                *cell = if j <= k {
                    u64::from(cc)
                } else {
                    (q - u64::from(cc)) % q
                };
            }
            row[64] = u64::from(b[k]);
        }
        for col in 0..64 {
            let mut piv: usize = col;
            while piv < 64 && m[piv][col] == 0 {
                piv += 1;
            }
            if piv == 64 {
                return None;
            }
            m.swap(col, piv);
            // `Q` prime: Fermat inverse of the pivot.
            let inv: u64 = mod_pow(m[col][col], u64::from(Q) - 2, q);
            for j in col..65 {
                m[col][j] = m[col][j] * inv % q;
            }
            for row in 0..64 {
                if row != col && m[row][col] != 0 {
                    let f: u64 = m[row][col];
                    for j in col..65 {
                        // Products `< Q² < 2^60`: no `u64` overflow.
                        m[row][j] = (m[row][j] + q - f * m[col][j] % q) % q;
                    }
                }
            }
        }
        let mut x: Poly = [0; NCOEFFS];
        for (xc, row) in x.iter_mut().zip(m.iter()) {
            *xc = row[64] as u32; // `< Q < 2^32`, exact
        }
        Some(x)
    }

    /// `base^exp mod m` (binary powering).
    fn mod_pow(mut base: u64, mut exp: u64, m: u64) -> u64 {
        let mut out: u64 = 1;
        base %= m;
        while exp > 0 {
            if exp & 1 == 1 {
                out = out * base % m;
            }
            base = base * base % m;
            exp >>= 1;
        }
        out
    }

    /// SR-1 exhibit (WS3.5 negative test — KEEP: pins the gated legacy
    /// path): the public salt in the proof body re-derives the mask.
    ///
    /// For legacy salt-mask output (the `entropy = None` path, now behind
    /// the `legacy` feature), exactly one of the 8
    /// `H(salt‖round‖attempt)` candidates commits to the stored `t1`
    /// digest; `cw = z − r` is then short (`‖·‖∞ ≤ 26`), and solving
    /// `c⋆w = cw` per polynomial recovers the full witness with no
    /// lattice work. The same attack finds NO candidate against
    /// [`prove_ctx_hedged`](super::prove_ctx_hedged) (masks bind the full
    /// statement + entropy).
    #[test]
    fn sr1_public_salt_recovers_witness_unhedged_only() {
        use super::{digest_publics, prove_ctx_hedged, prove_path, round_challenge, t1_digest};
        use crate::commit::{commit, derive_matrix, Commitment, MatrixA};
        use crate::hash::hash;
        use crate::params::{M_COLS, T1_DIGEST_BYTES, Z_PACKED_BYTES};
        use crate::proof::{decode_u32, decode_z_packed, round_off, Proof, CHAL_OFF, PACK_OFF};

        let a: MatrixA = derive_matrix(&[11; 32]).expect("matrix");
        let (w, y, t): ([Poly; M_COLS], Commitment, u32) = sample_witness_for(&a, &[22; 32]);
        // Attacker view: one legacy salt-mask proof, salt read from the body.
        let mut found: Option<Proof> = None;
        for i in 0..50u32 {
            let mut salt: [u8; 32] = [7; 32];
            salt[..4].copy_from_slice(&i.to_le_bytes());
            if let Ok(p) = prove_path(&a, &w, &y, t, &salt, None, None) {
                found = Some(p);
                break;
            }
        }
        let p: Proof = found.expect("a working salt in 50 tries");
        let pubs = digest_publics(&a, &y);
        let base: usize = round_off(0);
        let mut t1d: [u8; 32] = [0; 32];
        t1d.copy_from_slice(&p.body[base..base + T1_DIGEST_BYTES]);
        let zb: usize = base + T1_DIGEST_BYTES;
        let z: [Poly; M_COLS] =
            decode_z_packed(&p.body[zb..zb + Z_PACKED_BYTES]).expect("decode z");
        let u: u32 = decode_u32(&p.body[PACK_OFF..PACK_OFF + 4]).expect("decode u");
        let mut salt_pub: [u8; 32] = [0; 32];
        salt_pub.copy_from_slice(&p.body[CHAL_OFF..CHAL_OFF + 32]);
        let c: Poly =
            expand_challenge(&round_challenge(&pubs, t, &salt_pub, 0, &t1d, u).expect("challenge"));
        // All 8 public-salt mask candidates; exactly one commits to `t1d`.
        let mut hits: u32 = 0;
        let mut recovered: [Poly; M_COLS] = [[0; NCOEFFS]; M_COLS];
        for att in 0..8u8 {
            let mut seed_in: [u8; 34] = [0; 34];
            seed_in[..32].copy_from_slice(&salt_pub);
            seed_in[32] = 0;
            seed_in[33] = att;
            let r: [Poly; M_COLS] = sample_mask(&hash(&seed_in)).expect("mask samples");
            if t1_digest(&commit(&a, &r)) != t1d {
                continue;
            }
            hits += 1;
            for (dst, (zp, rp)) in recovered.iter_mut().zip(z.iter().zip(r.iter())) {
                let mut b: Poly = [0; NCOEFFS];
                for (bc, (zc, rc)) in b.iter_mut().zip(zp.iter().zip(rp.iter())) {
                    *bc = (zc + Q - rc) % Q;
                }
                *dst = solve_negacyclic(&c, &b).expect("challenge invertible");
            }
        }
        assert_eq!(hits, 1, "exactly the accepted attempt re-derives");
        assert_eq!(recovered, w, "SR-1: public salt yields the full witness");
        // Hedged proof (deployment path) under fresh salts: no
        // salt-derived candidate matches.
        let mut hedged: Option<Proof> = None;
        for i in 0..50u32 {
            let mut salt: [u8; 32] = [0x48; 32];
            salt[..4].copy_from_slice(&i.to_le_bytes());
            if let Ok(hp) = prove_ctx_hedged(&a, &w, &y, t, &salt, b"sr1-ctx", &[99; 32]) {
                hedged = Some(hp);
                break;
            }
        }
        let hp: Proof = hedged.expect("a working hedged salt in 50 tries");
        let mut ht1d: [u8; 32] = [0; 32];
        ht1d.copy_from_slice(&hp.body[base..base + T1_DIGEST_BYTES]);
        let mut hsalt: [u8; 32] = [0; 32];
        hsalt.copy_from_slice(&hp.body[CHAL_OFF..CHAL_OFF + 32]);
        let mut hmasks: u32 = 0;
        for att in 0..8u8 {
            let mut seed_in: [u8; 34] = [0; 34];
            seed_in[..32].copy_from_slice(&hsalt);
            seed_in[32] = 0;
            seed_in[33] = att;
            let r: [Poly; M_COLS] = sample_mask(&hash(&seed_in)).expect("mask samples");
            if t1_digest(&commit(&a, &r)) == ht1d {
                hmasks += 1;
            }
        }
        assert_eq!(hmasks, 0, "hedged masks are not salt-derived");
    }

    /// One SR-2 observation from a real deployment-path proof: decode
    /// `(u, z)`, pin the `‖z‖² − u = 2⟨z,c⋆w⟩ − ‖c⋆w‖²` equation against
    /// ground truth, and return the adjoint row `ṽ` (+1 intercept) with
    /// regression target `D/2`. Returns `None` when the prover rejects
    /// (fresh-salt retry).
    fn sr2_observe(
        a: &crate::commit::MatrixA,
        w: &[Poly; crate::params::M_COLS],
        y: &crate::commit::Commitment,
        t: u32,
        salt: &[u8; 32],
        ctx: &[u8],
        entropy: &[u8; 32],
    ) -> Option<([f64; SR2_DIM + 1], f64)> {
        use super::{digest_publics, prove_ctx_hedged, round_challenge_ctx};
        use crate::params::{M_COLS, T1_DIGEST_BYTES, Z_PACKED_BYTES};
        use crate::proof::{decode_u32, decode_z_packed, round_off, CHAL_OFF, PACK_OFF};

        let pubs = digest_publics(a, y);
        let Ok(p) = prove_ctx_hedged(a, w, y, t, salt, ctx, entropy) else {
            return None;
        };
        let base: usize = round_off(0);
        let mut t1d: [u8; 32] = [0; 32];
        t1d.copy_from_slice(&p.body[base..base + T1_DIGEST_BYTES]);
        let zb: usize = base + T1_DIGEST_BYTES;
        let z: [Poly; M_COLS] =
            decode_z_packed(&p.body[zb..zb + Z_PACKED_BYTES]).expect("decode z");
        let u: u32 = decode_u32(&p.body[PACK_OFF..PACK_OFF + 4]).expect("decode u");
        let mut salt_pub: [u8; 32] = [0; 32];
        salt_pub.copy_from_slice(&p.body[CHAL_OFF..CHAL_OFF + 32]);
        let c: Poly = expand_challenge(
            &round_challenge_ctx(&pubs, t, &salt_pub, 0, &t1d, u, ctx).expect("c"),
        );
        // `‖z‖²` over the integers (fits `u64`: `640·12972² < 2^37`).
        let q64: u64 = u64::from(Q);
        let mut znorm: u64 = 0;
        for poly in &z {
            for cf in poly {
                let v: i64 = centered(*cf);
                znorm += (v * v) as u64;
            }
        }
        let dmod: u64 = (znorm % q64 + q64 - u64::from(u)) % q64;
        let d: i64 = if dmod > q64 / 2 {
            dmod as i64 - q64 as i64
        } else {
            dmod as i64
        };
        // Ground truth from the real witness.
        let mut dot: i64 = 0;
        let mut cwn: i64 = 0;
        for (zp, wp) in z.iter().zip(w.iter()) {
            let cw: Poly = poly_mul_nwc(&c, wp);
            for (zc, cc) in zp.iter().zip(cw.iter()) {
                let zv: i64 = centered(*zc);
                let cv: i64 = centered(*cc);
                dot += zv * cv;
                cwn += cv * cv;
            }
        }
        assert_eq!(d, 2 * dot - cwn, "SR-2 equation on real proof bytes");
        // Adjoint row `ṽ[j] = Σ_k M[k][j]·z_k` (+1 intercept).
        let mut row: [f64; SR2_DIM + 1] = [0.0; SR2_DIM + 1];
        for j in 0..SR2_DIM {
            let (pj, ps): (usize, usize) = (j / NCOEFFS, j % NCOEFFS);
            let mut acc: i64 = 0;
            for k in 0..NCOEFFS {
                let s: i64 = if ps <= k {
                    centered(c[k - ps])
                } else {
                    -centered(c[NCOEFFS + k - ps])
                };
                acc += s * centered(z[pj][k]);
            }
            row[j] = acc as f64;
        }
        row[SR2_DIM] = 1.0;
        Some((row, d as f64 / 2.0))
    }

    /// Gauss–Jordan solve of `xtx·beta = xty` (partial pivot, `n × n`).
    fn solve_least_squares(xtx: &[f64], xty: &[f64], n: usize) -> Vec<f64> {
        let mut aug: Vec<f64> = vec![0.0; n * (n + 1)];
        for i in 0..n {
            for j in 0..n {
                aug[i * (n + 1) + j] = xtx[i * n + j];
            }
            aug[i * (n + 1) + n] = xty[i];
        }
        for col in 0..n {
            let mut piv: usize = col;
            let mut best: f64 = aug[col * (n + 1) + col].abs();
            for r in (col + 1)..n {
                let v: f64 = aug[r * (n + 1) + col].abs();
                if v > best {
                    best = v;
                    piv = r;
                }
            }
            assert!(best > 0.0, "singular normal equations?");
            if piv != col {
                for j in 0..=n {
                    aug.swap(col * (n + 1) + j, piv * (n + 1) + j);
                }
            }
            let inv: f64 = 1.0 / aug[col * (n + 1) + col];
            for j in col..=n {
                aug[col * (n + 1) + j] *= inv;
            }
            for r in 0..n {
                if r != col && aug[r * (n + 1) + col] != 0.0 {
                    let f: f64 = aug[r * (n + 1) + col];
                    for j in col..=n {
                        aug[r * (n + 1) + j] =
                            (-f).mul_add(aug[col * (n + 1) + j], aug[r * (n + 1) + j]);
                    }
                }
            }
        }
        let mut beta: Vec<f64> = vec![0.0; n];
        for (b, i) in beta.iter_mut().zip(0..n) {
            *b = aug[i * (n + 1) + n];
        }
        beta
    }

    /// SR-2 exhibit (WS1.5/WS6 — KEEP until `u` leaves the wire): the
    /// published packing scalar satisfies an exact integer equation per
    /// proof, `‖z‖² − u = 2⟨z,c⋆w⟩ − ‖c⋆w‖²`, on REAL proof bytes (the
    /// wire `u` is mod `Q`; the centered lift is exact because the true
    /// `|D| < Q/2`, pinned per proof below).
    ///
    /// With one reused witness, ordinary least squares on the stacked
    /// adjoint rows `c̃⋆z` (+ intercept, absorbing the `‖cw‖²/2` mean)
    /// recovers the witness — the joint `(z, u)` distribution is
    /// witness-dependent even though each marginal is not.
    #[test]
    fn sr2_packing_scalar_equation_and_ols() {
        use crate::commit::{derive_matrix, Commitment, MatrixA};
        use crate::params::M_COLS;

        const NPROOFS: u32 = 1000;
        const CTX: &[u8] = b"sr2-ctx";
        const ENTROPY: [u8; 32] = [0xE5; 32];
        let a: MatrixA = derive_matrix(&[11; 32]).expect("matrix");
        let (w, y, t): ([Poly; M_COLS], Commitment, u32) = sample_witness_for(&a, &[22; 32]);
        // Normal equations for `D/2 ≈ ⟨ṽ,w⟩ + b`.
        let n1: usize = SR2_DIM + 1;
        let mut xtx: Vec<f64> = vec![0.0; n1 * n1];
        let mut xty: Vec<f64> = vec![0.0; n1];
        let mut done: u32 = 0;
        let mut si: u32 = 0;
        while done < NPROOFS {
            assert!(si < 100_000, "prove failing too often?");
            let mut salt: [u8; 32] = [0x59; 32];
            salt[..4].copy_from_slice(&si.to_le_bytes());
            si += 1;
            // The equation pin runs inside every observation.
            let Some((row, target)) = sr2_observe(&a, &w, &y, t, &salt, CTX, &ENTROPY) else {
                continue;
            };
            for i in 0..n1 {
                xty[i] = row[i].mul_add(target, xty[i]);
                for j in 0..n1 {
                    xtx[i * n1 + j] = row[i].mul_add(row[j], xtx[i * n1 + j]);
                }
            }
            done += 1;
        }
        let beta: Vec<f64> = solve_least_squares(&xtx, &xty, n1);
        let mut got: u32 = 0;
        for j in 0..SR2_DIM {
            let est: i64 = beta[j].round() as i64;
            let truth: i64 = centered(w[j / NCOEFFS][j % NCOEFFS]);
            if est.clamp(-1, 1) == truth {
                got += 1;
            }
        }
        eprintln!("SR-2 OLS: {got}/{SR2_DIM} coordinates from {NPROOFS} real proofs");
        assert!(
            f64::from(got) / SR2_DIM as f64 >= 0.55,
            "SR-2: joint (z,u) must carry witness signal"
        );
    }
}

// ---------------------------------------------------------------------------
// Kani harnesses (Phase 2.2): exactness of centered representatives and the
// packing accumulator. See `ring.rs` for the harness rationale.
#[cfg(kani)]
mod kani_harness {
    use super::{centered, response_ok, Poly, Q, RESP_BOUND};
    use crate::params::M_COLS;

    /// `centered` maps every `u32` into `[-(Q−1)/2, (Q−1)/2]` congruent mod Q
    /// (branchless mask arithmetic — no panic, no secret branch).
    /// Precondition (matches all call sites): reduced input `c < Q`.
    #[kani::proof]
    fn h_centered_range() {
        let c: u32 = kani::any();
        kani::assume(c < Q);
        let v: i64 = centered(c);
        let half: i64 = (Q / 2) as i64;
        assert!(v >= -half && v <= half);
        assert_eq!(((v % Q as i64) + Q as i64) % Q as i64, c as i64 % Q as i64);
    }

    /// `inner_prod` is exact on centered-range inputs (`i128` accumulator;
    /// result reduced to `[0, Q)` so the narrowing cast is exact).
    /// NOTE: superseded by `h_inner_prod_acc_step` (compositional) — kept
    /// for big-memory runners; skipped by default via `cfg` below.
    #[kani::proof]
    #[kani::unwind(650)]
    #[cfg(any())]
    fn h_inner_prod_exact() {
        let a: [Poly; M_COLS] = kani::any();
        let b: [Poly; M_COLS] = kani::any();
        for poly in &a {
            for c in poly {
                kani::assume(*c < Q);
            }
        }
        for poly in &b {
            for c in poly {
                kani::assume(*c < Q);
            }
        }
        let r: u32 = inner_prod(&a, &b);
        assert!(r < Q);
    }

    /// `inner_prod`: accumulation-step exactness (compositional).
    ///
    /// The full 640-term loop exceeds CBMC memory on this PC (1280 symbolic
    /// `u32`s + 640 `i128` mults — OOM at 31 GB RAM; resource limit, not a
    /// property failure). This harness proves the STEP (`acc += t` with
    /// `|acc| ≤ 640·half²`, `|t| ≤ half²` stays in `i128`; `half = Q/2 =
    /// 536875008`, and `|centered| ≤ half` on reduced inputs is
    /// `h_centered_range`), and the composition `640·half² < 2^68 ≪ 2^127`
    /// is arithmetic. Both production call sites pass reduced mask polys
    /// (`sample_mask`, `< MASK_BOUND`), so the precondition holds. The
    /// final `% q` adjustment lands in `[0, q)` by `i128` remainder
    /// semantics, so the narrowing cast is exact. Full-function
    /// overflow-freedom additionally holds under dev overflow checks on
    /// adversarial inputs (max-shape differential + Miri + fuzz).
    #[kani::proof]
    fn h_inner_prod_acc_step() {
        let acc: i128 = kani::any();
        let t: i128 = kani::any();
        kani::assume(acc >= -(640i128 * 536875008i128 * 536875008i128));
        kani::assume(acc <= 640i128 * 536875008i128 * 536875008i128);
        kani::assume(t >= -(536875008i128 * 536875008i128));
        kani::assume(t <= 536875008i128 * 536875008i128);
        let s: i128 = acc + t;
        // Real bound is ±2^68; assert ±2^70 with margin (kani separately
        // checks the addition itself cannot overflow `i128`).
        assert!(s > -(1i128 << 70) && s < (1i128 << 70));
    }

    /// `response_ok` accepts exactly the in-bound responses (no divergence
    /// between the constant-scan flag accumulation and the bound).
    #[kani::proof]
    #[kani::unwind(650)]
    fn h_response_ok_exact() {
        let z: [Poly; M_COLS] = kani::any();
        for poly in &z {
            for c in poly {
                kani::assume(*c < Q);
            }
        }
        let bound: i64 = RESP_BOUND as i64;
        let mut expected: bool = true;
        for poly in &z {
            for c in poly {
                let v: i64 = centered(*c);
                expected = expected && v >= -bound && v <= bound;
            }
        }
        assert_eq!(response_ok(&z), expected);
    }
}
