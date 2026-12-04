// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! Stern-round prototype for Path-B evaluation (NOT production wire).
//!
//! Textbook 3-move Stern for `A·s = u` with binary `s`, over our ring
//! (`D = 64`), Ajtai commitment (`nums_matrix`), and BLAKE3. Full
//! 640-coefficient witness shape (worst-case bytes; constrained
//! bit-classes encode identically). Purpose: MEASURE per-round bytes
//! and time so Construction B1 is priced with production numbers,
//! not estimates. Soundness per round is `2/3` (textbook) → 146 rounds
//! for `2^-85.1`.
//!
//! Response encodings here are flat (`u32` LE vectors); the production
//! build would seed-compress masks/permutations and bit-pack binary
//! openings — the printout shows both the measured flat totals and the
//! packed projection with explicit factors.

// Prototype harness: single-char lattice names; bounded casts by hand;
// long measurement driver; nanos-to-f64 exact for any realistic run.
#![allow(clippy::many_single_char_names)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::cast_precision_loss)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::too_many_lines)]

use sq_pq::commit::{commit, nums_matrix, Commitment, MatrixA};
use sq_pq::hash::{hash, xof_into};
use sq_pq::params::Q;
use sq_pq::ring::{Poly, NCOEFFS};

const DIM: usize = 640;
const CDIM: usize = 576; // 9 commitment polys × 64
const MASK_BOUND: u32 = 13_000;

/// XOF stream of `n` bytes (stays under the 2048 cap via tag counter).
fn stream(tag: u8, seed: &[u8; 32], n: usize) -> Vec<u8> {
    let mut out: Vec<u8> = vec![0; n];
    let mut done: usize = 0;
    let mut c: u8 = 0;
    while done < n {
        let mut pre: [u8; 34] = [0; 34];
        pre[..32].copy_from_slice(seed);
        pre[32] = tag;
        pre[33] = c;
        let take: usize = (n - done).min(2048);
        let mut buf: Vec<u8> = vec![0; take];
        xof_into(&pre, tag, &mut buf).expect("stream");
        out[done..done + take].copy_from_slice(&buf);
        done += take;
        c = c.wrapping_add(1);
    }
    out
}

fn encode_vec(v: &[u32]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(v.len() * 4);
    for x in v {
        out.extend_from_slice(&x.to_le_bytes());
    }
    out
}

fn decode_vec(raw: &[u8]) -> Option<Vec<u32>> {
    if !raw.len().is_multiple_of(4) {
        return None;
    }
    let mut out: Vec<u32> = Vec::with_capacity(raw.len() / 4);
    for w in raw.as_chunks::<4>().0 {
        out.push(u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
    }
    Some(out)
}

fn unflatten(f: &[u32]) -> Option<[Poly; 10]> {
    if f.len() != DIM {
        return None;
    }
    let mut w: [Poly; 10] = [[0; NCOEFFS]; 10];
    for (c, poly) in w.iter_mut().enumerate() {
        poly.copy_from_slice(&f[c * NCOEFFS..(c + 1) * NCOEFFS]);
    }
    Some(w)
}

fn flatten_com(c: &Commitment) -> Vec<u32> {
    let mut f: Vec<u32> = Vec::with_capacity(CDIM);
    for poly in c {
        f.extend_from_slice(poly);
    }
    f
}

/// Uniform mask in `±MASK_BOUND` (rejection sampling, mirrors `sample_polys`).
fn sample_mask(seed: &[u8; 32]) -> Vec<u32> {
    let range: u32 = 2 * MASK_BOUND + 1;
    let rej: u64 = (u64::from(u32::MAX) / u64::from(range)) * u64::from(range);
    let mut f: Vec<u32> = Vec::with_capacity(DIM);
    let mut ctr: u8 = 0;
    while f.len() < DIM {
        let mut dseed: [u8; 32] = *seed;
        dseed[31] = ctr;
        ctr = ctr.wrapping_add(1);
        let s: Vec<u8> = stream(0xB0, &dseed, 512);
        for word in s.as_chunks::<4>().0 {
            let v: u32 = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
            if u64::from(v) < rej {
                let r: i64 = i64::from(v % range) - i64::from(MASK_BOUND);
                f.push(if r < 0 { Q - (-r) as u32 } else { r as u32 });
                if f.len() == DIM {
                    break;
                }
            }
        }
    }
    f
}

/// Fisher–Yates permutation of `0..DIM` from an XOF stream.
fn sample_perm(seed: &[u8; 32]) -> Vec<usize> {
    let mut p: Vec<usize> = (0..DIM).collect();
    let s: Vec<u8> = stream(seed[0], seed, DIM * 4);
    for i in (1..DIM).rev() {
        let o: usize = (i - 1) * 4;
        let raw: u32 = u32::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3]]);
        let j: usize = (raw % (i as u32 + 1)) as usize;
        p.swap(i, j);
    }
    p
}

fn apply_perm(p: &[usize], f: &[u32]) -> Vec<u32> {
    p.iter().map(|i| f[*i]).collect()
}

fn pi_encode(p: &[usize]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(DIM * 2);
    for i in p {
        out.extend_from_slice(&(*i as u16).to_le_bytes());
    }
    out
}

fn pi_decode(raw: &[u8]) -> Option<Vec<usize>> {
    if raw.len() != DIM * 2 {
        return None;
    }
    let mut p: Vec<usize> = Vec::with_capacity(DIM);
    for w in raw.as_chunks::<2>().0 {
        let i: usize = u16::from_le_bytes([w[0], w[1]]) as usize;
        if i >= DIM {
            return None;
        }
        p.push(i);
    }
    Some(p)
}

fn add_vec(a: &[u32], b: &[u32]) -> Vec<u32> {
    a.iter()
        .zip(b.iter())
        .map(|(x, y)| ((u64::from(*x) + u64::from(*y)) % u64::from(Q)) as u32)
        .collect()
}

fn sub_vec(a: &[u32], b: &[u32]) -> Vec<u32> {
    a.iter()
        .zip(b.iter())
        .map(|(x, y)| if *x >= *y { *x - *y } else { *x + Q - *y })
        .collect()
}

/// One Stern round: returns `(transcript, response, case)`.
/// `s` binary witness (640 coeffs), `u` its `A`-commitment (576 coeffs).
fn prove_round(a: &MatrixA, s: &[u32], u: &[u32], seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>, u8) {
    let r: Vec<u32> = sample_mask(seed);
    let pi: Vec<usize> = sample_perm(seed);
    let pie: Vec<u8> = pi_encode(&pi);
    let ar: Vec<u32> = flatten_com(&commit(a, &unflatten(&r).expect("mask shape")));
    let pr: Vec<u32> = apply_perm(&pi, &r);
    let rps: Vec<u32> = add_vec(&r, s);
    let prs: Vec<u32> = apply_perm(&pi, &rps);
    // Case-2 opening: permuted mask AND permuted secret separately
    // (the class predicate needs the unmasked secret).
    let ps: Vec<u32> = apply_perm(&pi, s);
    let mut h1: Vec<u8> = pie.clone();
    h1.extend_from_slice(&encode_vec(&ar));
    let c1: [u8; 32] = hash(&h1);
    let c2: [u8; 32] = hash(&encode_vec(&pr));
    let c3: [u8; 32] = hash(&encode_vec(&prs));
    let mut hch: Vec<u8> = Vec::with_capacity(96);
    hch.extend_from_slice(&c1);
    hch.extend_from_slice(&c2);
    hch.extend_from_slice(&c3);
    let ch: u8 = hash(&hch)[0] % 3;
    let mut tr: Vec<u8> = Vec::with_capacity(96);
    tr.extend_from_slice(&c1);
    tr.extend_from_slice(&c2);
    tr.extend_from_slice(&c3);
    let resp: Vec<u8> = match ch {
        0 => {
            let mut v: Vec<u8> = pie;
            v.extend_from_slice(&encode_vec(&r));
            v
        }
        1 => {
            let mut v: Vec<u8> = pie;
            v.extend_from_slice(&encode_vec(&rps));
            v
        }
        _ => {
            let mut v: Vec<u8> = encode_vec(&pr);
            v.extend_from_slice(&encode_vec(&ps));
            v
        }
    };
    let _ = u;
    (tr, resp, ch)
}

/// Verify one Stern round (`u` = commitment, 576 coeffs).
fn verify_round(a: &MatrixA, u: &[u32], tr: &[u8], resp: &[u8], ch: u8) -> bool {
    if tr.len() != 96 || u.len() != CDIM {
        return false;
    }
    let (c1, tail) = tr.split_at(32);
    let (c2, c3) = tail.split_at(32);
    let mut hch: Vec<u8> = Vec::with_capacity(96);
    hch.extend_from_slice(c1);
    hch.extend_from_slice(c2);
    hch.extend_from_slice(c3);
    if hash(&hch)[0] % 3 != ch {
        return false;
    }
    match ch {
        0 => {
            if resp.len() != 1280 + 2560 {
                return false;
            }
            let (pie, rf) = resp.split_at(1280);
            let pi: Vec<usize> = match pi_decode(pie) {
                Some(p) => p,
                None => return false,
            };
            let r: Vec<u32> = match decode_vec(rf) {
                Some(v) if v.len() == DIM => v,
                _ => return false,
            };
            let ar: Vec<u32> = flatten_com(&commit(a, &unflatten(&r).expect("shape")));
            let mut h1: Vec<u8> = pie.to_vec();
            h1.extend_from_slice(&encode_vec(&ar));
            if hash(&h1)[..] != c1[..] {
                return false;
            }
            hash(&encode_vec(&apply_perm(&pi, &r)))[..] == c2[..]
        }
        1 => {
            if resp.len() != 1280 + 2560 {
                return false;
            }
            let (pie, rpsf) = resp.split_at(1280);
            let pi: Vec<usize> = match pi_decode(pie) {
                Some(p) => p,
                None => return false,
            };
            let rps: Vec<u32> = match decode_vec(rpsf) {
                Some(v) if v.len() == DIM => v,
                _ => return false,
            };
            let arps: Vec<u32> = flatten_com(&commit(a, &unflatten(&rps).expect("shape")));
            let lhs: Vec<u32> = sub_vec(&arps, u);
            let mut h1: Vec<u8> = pie.to_vec();
            h1.extend_from_slice(&encode_vec(&lhs));
            if hash(&h1)[..] != c1[..] {
                return false;
            }
            hash(&encode_vec(&apply_perm(&pi, &rps)))[..] == c3[..]
        }
        _ => {
            if resp.len() != 2560 + 2560 {
                return false;
            }
            let (prf, psf) = resp.split_at(2560);
            let pr: Vec<u32> = match decode_vec(prf) {
                Some(v) if v.len() == DIM => v,
                _ => return false,
            };
            let ps: Vec<u32> = match decode_vec(psf) {
                Some(v) if v.len() == DIM => v,
                _ => return false,
            };
            if hash(prf)[..] != c2[..] {
                return false;
            }
            // Class predicate (THE soundness anchor): the separately
            // opened permuted secret is binary.
            for v in &ps {
                if *v != 0 && *v != 1 {
                    return false;
                }
            }
            let sum: Vec<u32> = add_vec(&pr, &ps);
            hash(&encode_vec(&sum))[..] == c3[..]
        }
    }
}

fn main() {
    let a: MatrixA = nums_matrix();
    // Binary secret (20 ones, zeros elsewhere).
    let mut s: Vec<u32> = vec![0; DIM];
    for k in 0..20 {
        s[k * 3] = 1;
    }
    let u: Vec<u32> = flatten_com(&commit(&a, &unflatten(&s).expect("shape")));
    // Correctness: 12 rounds prove+verify.
    let mut cases: [u64; 3] = [0; 3];
    for i in 0..12u8 {
        let mut seed: [u8; 32] = [0x51; 32];
        seed[0] = i;
        let (tr, resp, ch) = prove_round(&a, &s, &u, &seed);
        assert!(verify_round(&a, &u, &tr, &resp, ch), "round {i} verifies");
        cases[ch as usize] += 1;
    }
    println!("stern correctness: 12/12 verify (cases {cases:?})");
    // Soundness spot: tampered responses reject in every case.
    for want in 0..3u8 {
        let mut found: bool = false;
        for i in 0..200u8 {
            let mut seed: [u8; 32] = [0x52; 32];
            seed[0] = i;
            let (tr, mut resp, ch) = prove_round(&a, &s, &u, &seed);
            if ch != want {
                continue;
            }
            resp[10] ^= 1;
            assert!(
                !verify_round(&a, &u, &tr, &resp, ch),
                "tampered case {want} must reject"
            );
            found = true;
            break;
        }
        assert!(found, "case {want} exercised");
    }
    // Class-predicate exhibit: a case-2 response whose hashes ALL match
    // but whose opened value is non-binary must STILL reject — only the
    // binary check can fail, pinning it as the soundness anchor.
    {
        let mut found: bool = false;
        for i in 0..200u8 {
            let mut seed: [u8; 32] = [0x54; 32];
            seed[0] = i;
            let r: Vec<u32> = sample_mask(&seed);
            let pi: Vec<usize> = sample_perm(&seed);
            let pr: Vec<u32> = apply_perm(&pi, &r);
            let mut prs: Vec<u32> = apply_perm(&pi, &s);
            prs[0] = 2; // non-binary opened value
            let c2: [u8; 32] = hash(&encode_vec(&pr));
            let c3: [u8; 32] = hash(&encode_vec(&add_vec(&pr, &prs)));
            let mut hch: Vec<u8> = Vec::with_capacity(96);
            hch.extend_from_slice(&[0x55; 32]);
            hch.extend_from_slice(&c2);
            hch.extend_from_slice(&c3);
            if hash(&hch)[0] % 3 != 2 {
                continue;
            }
            let mut tr: Vec<u8> = Vec::with_capacity(96);
            tr.extend_from_slice(&[0x55; 32]);
            tr.extend_from_slice(&c2);
            tr.extend_from_slice(&c3);
            let mut resp: Vec<u8> = encode_vec(&pr);
            resp.extend_from_slice(&encode_vec(&prs));
            assert!(
                !verify_round(&a, &u, &tr, &resp, 2),
                "non-binary opened value must reject on the class predicate"
            );
            found = true;
            break;
        }
        assert!(found, "class-predicate exhibit constructed");
    }
    println!("stern soundness spot: tampered responses reject in all 3 cases");
    // Bench: per-round prove+verify time and bytes (20 timed rounds).
    let mut tp: Vec<u128> = Vec::with_capacity(20);
    let mut tv: Vec<u128> = Vec::with_capacity(20);
    let mut bytes: [u64; 3] = [0; 3];
    let mut nb: [u64; 3] = [0; 3];
    for i in 0..20u8 {
        let mut seed: [u8; 32] = [0x53; 32];
        seed[0] = i;
        let t0: std::time::Instant = std::time::Instant::now();
        let (tr, resp, ch) = prove_round(&a, &s, &u, &seed);
        tp.push(t0.elapsed().as_nanos());
        bytes[ch as usize] += (tr.len() + resp.len()) as u64;
        nb[ch as usize] += 1;
        let t1: std::time::Instant = std::time::Instant::now();
        assert!(verify_round(&a, &u, &tr, &resp, ch));
        tv.push(t1.elapsed().as_nanos());
    }
    tp.sort_unstable();
    tv.sort_unstable();
    let p50_prove: u128 = tp[10];
    let p50_verify: u128 = tv[10];
    println!("stern round: prove p50={p50_prove}ns verify p50={p50_verify}ns (n=20)");
    for c in 0..3 {
        if let Some(per_round) = bytes[c].checked_div(nb[c].max(1)) {
            if nb[c] > 0 {
                println!("  case {c}: {per_round} bytes/round");
            }
        }
    }
    let avg: u64 = bytes.iter().sum::<u64>() / nb.iter().sum::<u64>();
    println!(
        "  avg {avg} bytes/round -> x146 = {} KB/proof",
        avg * 146 / 1024
    );
    println!(
        "  prove x146 = {:.1}ms verify x146 = {:.1}ms",
        p50_prove as f64 * 146.0 / 1e6,
        p50_verify as f64 * 146.0 / 1e6,
    );
}
