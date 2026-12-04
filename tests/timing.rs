// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! Timing discipline harness (Q8): Welch t-tests + distribution report.
//!
//! Smoke-level (shared dev machine, not a lab): thresholds separate
//! null (|t| < 10) from real position-dependent effects (|t| in the
//! hundreds, as the pre-fix early-exit showed). See `docs/ct-audit.md`.
//!
//! Load quarantine: microarchitectural timing needs a QUIET machine
//! (dudect mandates isolated cores; shared CI VMs spike `t` spuriously
//! — observed 5×, always green on retry). Every test below returns
//! immediately unless `SQ_RUN_TIMING=1` is set; CI stays green and
//! honest (skips are printed, never silent), and the suites run on
//! quiet hardware or nightly runners.

#![allow(clippy::missing_panics_doc)]
#![allow(clippy::many_single_char_names)]
// Sample lengths are <= 300 << 2^52: `as f64` conversions are exact.
#![allow(clippy::cast_precision_loss)]
#![allow(clippy::cast_possible_truncation)]

use sq_pq::commit::derive_matrix;
use sq_pq::params::{M_COLS, Q, RESP_BOUND};
use sq_pq::prover::centered;
use sq_pq::prover::response_ok;
use sq_pq::prover::{prove_ctx_hedged, sample_witness_for};
use sq_pq::ring::{poly_mul_nwc, Poly};
use sq_pq::verifier::verify_ctx;
use std::time::Instant;

/// Deployment-path context + entropy (fixed: deterministic tests).
const CTX: &[u8] = b"timing-ctx-v1";
const ENTROPY: [u8; 32] = [0x71; 32];

/// Load gate: timing suites measure microarchitecture, so they only run
/// on explicit opt-in (quiet machine / nightly runner).
fn timing_enabled(test: &str) -> bool {
    if std::env::var("SQ_RUN_TIMING").is_err() {
        eprintln!("SKIP {test} (set SQ_RUN_TIMING=1 on a quiet machine)");
        return false;
    }
    true
}

fn welch(a: &[f64], b: &[f64]) -> f64 {
    let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
    let (ma, mb) = (mean(a), mean(b));
    let va = a.iter().map(|x| (x - ma).powi(2)).sum::<f64>() / (a.len() - 1) as f64;
    let vb = b.iter().map(|x| (x - mb).powi(2)).sum::<f64>() / (b.len() - 1) as f64;
    (ma - mb) / (va / a.len() as f64 + vb / b.len() as f64).sqrt()
}

fn time_it(f: impl Fn()) -> f64 {
    let t0 = Instant::now();
    f();
    t0.elapsed().as_nanos() as f64
}

/// Null control: field products must not depend on coefficient values
/// (fixed loop bounds, branchless reduction).
#[test]
fn nwc_timing_independent_of_values() {
    if !timing_enabled("nwc_timing_independent_of_values") {
        return;
    }
    let zero: Poly = [0; 64];
    let max: Poly = [Q - 1; 64];
    // Warmup.
    for _ in 0..50 {
        std::hint::black_box(poly_mul_nwc(&zero, &max));
    }
    let mut ta: Vec<f64> = Vec::with_capacity(300);
    let mut tb: Vec<f64> = Vec::with_capacity(300);
    for _ in 0..300 {
        ta.push(time_it(|| {
            std::hint::black_box(poly_mul_nwc(&zero, &zero));
        }));
        tb.push(time_it(|| {
            std::hint::black_box(poly_mul_nwc(&max, &max));
        }));
    }
    let t: f64 = welch(&ta, &tb).abs();
    eprintln!("nwc zero-vs-max Welch t = {t:.2}");
    assert!(t < 10.0, "timing depends on values?");
}

/// The Q8 fix: rejection position must not affect scan time (constant scan).
/// Pre-fix early exit gave |t| in the hundreds here by construction.
#[test]
fn response_scan_position_independent() {
    if !timing_enabled("response_scan_position_independent") {
        return;
    }
    let mut first_bad: [Poly; M_COLS] = [[0; 64]; M_COLS];
    first_bad[0][0] = RESP_BOUND + 1;
    let mut last_bad: [Poly; M_COLS] = [[0; 64]; M_COLS];
    last_bad[M_COLS - 1][63] = RESP_BOUND + 1;
    assert!(!response_ok(&first_bad) && !response_ok(&last_bad));
    for _ in 0..50 {
        std::hint::black_box(response_ok(&first_bad));
    }
    let mut ta: Vec<f64> = Vec::with_capacity(300);
    let mut tb: Vec<f64> = Vec::with_capacity(300);
    for _ in 0..300 {
        ta.push(time_it(|| {
            std::hint::black_box(response_ok(&first_bad));
        }));
        tb.push(time_it(|| {
            std::hint::black_box(response_ok(&last_bad));
        }));
    }
    let t: f64 = welch(&ta, &tb).abs();
    eprintln!("response first-vs-last-bad Welch t = {t:.2}");
    assert!(t < 10.0, "scan time depends on bad-coeff position?");
}

/// Informational: full-prove latency distribution (documents the residual
/// attempt-count channel magnitude for `docs/ct-audit.md`).
#[test]
fn prove_latency_distribution() {
    if !timing_enabled("prove_latency_distribution") {
        return;
    }
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w, y, t) = sample_witness_for(&a, &[22; 32]);
    let mut dt: Vec<f64> = Vec::with_capacity(40);
    let mut timed: u32 = 0;
    for i in 0..40u32 {
        let mut salt: [u8; 32] = [0x77; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        let t0 = Instant::now();
        // v3 acceptance ≈ 0.25: exhaustions are rate, not latency — time
        // successes only, and require enough of them to report.
        if prove_ctx_hedged(&a, &w, &y, t, &salt, CTX, &ENTROPY).is_ok() {
            dt.push(t0.elapsed().as_micros() as f64);
            timed += 1;
        }
    }
    assert!(timed >= 10, "only {timed}/40 successes, sampler suspect");
    dt.sort_by(|x, y| x.partial_cmp(y).expect("finite"));
    let n: usize = dt.len();
    eprintln!(
        "prove us: min={:.0} p50={:.0} max={:.0} (n={n} successes, dev profile)",
        dt[0],
        dt[n / 2],
        dt[n - 1]
    );
    assert!(dt[n - 1] < 5_000_000.0, "prove pathologically slow?");
}

// ---------------------------------------------------------------------------
// dudect-style timing tests (Phase 2.3): interleaved A/B/A/B measurement
// with online mean/variance and the standard |t| < 10 bar. Shared-machine
// noise is common-mode under alternation; a real secret-dependent effect
// (like the pre-fix early-exit, |t| in the hundreds) cannot hide.
// Explicitly NOT measured: full prove() latency (accepted residual R1 —
// the attempt-count channel — would trip any such test by design).

/// Online (Welford) mean/variance accumulator.
struct Stats {
    n: u64,
    mean: f64,
    m2: f64,
}

impl Stats {
    const fn new() -> Self {
        Self {
            n: 0,
            mean: 0.0,
            m2: 0.0,
        }
    }
    fn push(&mut self, x: f64) {
        self.n += 1;
        let d: f64 = x - self.mean;
        self.mean += d / self.n as f64;
        self.m2 = d.mul_add(x - self.mean, self.m2);
    }
    fn t_vs(&self, other: &Self) -> f64 {
        let v1: f64 = self.m2 / (self.n - 1) as f64;
        let v2: f64 = other.m2 / (other.n - 1) as f64;
        (self.mean - other.mean) / (v1 / self.n as f64 + v2 / other.n as f64).sqrt()
    }
}

fn time_ns<T>(f: impl Fn() -> T) -> f64 {
    let t0 = Instant::now();
    std::hint::black_box(f());
    t0.elapsed().as_nanos() as f64
}

/// dudect on `response_ok`: all-zeros vs all-at-bound responses must time
/// identically (the SIMD `pcmpgtd`+`por` accumulation has no data branch).
#[test]
fn dudect_response_ok() {
    if !timing_enabled("dudect_response_ok") {
        return;
    }
    // SAME buffer for both classes (refilled per iteration): kills the
    // address/alignment confound that inflates `t` on coarse timers.
    let mut buf: [Poly; M_COLS] = [[0; 64]; M_COLS];
    for _ in 0..200 {
        std::hint::black_box(response_ok(&buf));
    }
    let fill = |buf: &mut [Poly; M_COLS], v: u32| {
        for poly in buf.iter_mut() {
            for c in poly.iter_mut() {
                *c = v;
            }
        }
        std::hint::black_box(&*buf);
    };
    let (mut sa, mut sb): (Stats, Stats) = (Stats::new(), Stats::new());
    for _ in 0..10_000 {
        fill(&mut buf, 0);
        sa.push(time_ns(|| std::hint::black_box(response_ok(&buf))));
        fill(&mut buf, RESP_BOUND);
        sb.push(time_ns(|| std::hint::black_box(response_ok(&buf))));
    }
    let t: f64 = sa.t_vs(&sb).abs();
    eprintln!(
        "dudect response_ok zeros-vs-bound t = {t:.2} (n=10000) means {:.1}/{:.1}ns",
        sa.mean, sb.mean
    );
    assert!(t < 10.0, "response_ok timing depends on values?");
}

/// dudect on `centered`: 0/1 vs Q-1/Q/2 classes must time identically
/// (branchless `cmov` arithmetic).
#[test]
fn dudect_centered() {
    if !timing_enabled("dudect_centered") {
        return;
    }
    let mut sa: Stats = Stats::new();
    let mut sb: Stats = Stats::new();
    let mut x: u32 = 0x1234_5678;
    for _ in 0..20_000 {
        // Class A: small values; class B: large/edge values (xorshift*).
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let va: u32 = x % 3;
        let vb: u32 = [Q - 1, Q - 2, Q / 2, Q / 2 + 1][(x % 4) as usize];
        // Random A/B order per iteration: fixed order lets sub-clock
        // systematic bias (call overhead, I-cache warmth) masquerade as a
        // leak (observed t = 66 vs 0.8 on identical code under load).
        // Threshold unchanged — this removes false positives, not signal.
        if x & 0x8000_0000 == 0 {
            sa.push(time_ns(|| std::hint::black_box(centered(va))));
            sb.push(time_ns(|| std::hint::black_box(centered(vb))));
        } else {
            sb.push(time_ns(|| std::hint::black_box(centered(vb))));
            sa.push(time_ns(|| std::hint::black_box(centered(va))));
        }
    }
    let t: f64 = sa.t_vs(&sb).abs();
    eprintln!("dudect centered small-vs-edge t = {t:.2} (n=20000)");
    assert!(t < 10.0, "centered timing depends on values?");
}

/// dudect on `verify`: two classes of VALID proofs (different witnesses
/// and salts) must verify in identical time — verifier inputs are public
/// by construction, so any difference is a bug.
#[test]
fn dudect_verify_classes() {
    if !timing_enabled("dudect_verify_classes") {
        return;
    }
    let a = derive_matrix(&[11; 32]).expect("matrix");
    let (w1, y1, t1) = sample_witness_for(&a, &[22; 32]);
    let (w2, y2, t2) = sample_witness_for(&a, &[23; 32]);
    // Working salts, found deterministically (acceptance ≈ 0.25).
    let find = |w: &[Poly; M_COLS], y: &sq_pq::commit::Commitment, t: u32, tag: u8| {
        for i in 0..1000u32 {
            let mut s: [u8; 32] = [tag; 32];
            s[..4].copy_from_slice(&i.to_le_bytes());
            if let Ok(p) = prove_ctx_hedged(&a, w, y, t, &s, CTX, &ENTROPY) {
                return (p, *y, t);
            }
        }
        panic!("no working salt");
    };
    let (p1, y1c, t1c) = find(&w1, &y1, t1, 0xD1);
    let (p2, y2c, t2c) = find(&w2, &y2, t2, 0xD2);
    for _ in 0..20 {
        assert!(verify_ctx(&a, &y1c, t1c, &p1, CTX).is_ok());
        assert!(verify_ctx(&a, &y2c, t2c, &p2, CTX).is_ok());
    }
    let (mut sa, mut sb): (Stats, Stats) = (Stats::new(), Stats::new());
    for _ in 0..1000 {
        sa.push(time_ns(|| {
            assert!(verify_ctx(&a, &y1c, t1c, &p1, CTX).is_ok());
        }));
        sb.push(time_ns(|| {
            assert!(verify_ctx(&a, &y2c, t2c, &p2, CTX).is_ok());
        }));
    }
    let t: f64 = sa.t_vs(&sb).abs();
    eprintln!("dudect verify class1-vs-class2 t = {t:.2} (n=1000)");
    assert!(t < 10.0, "verify timing depends on proof contents?");
}
