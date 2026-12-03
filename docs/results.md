# `0l0` Results (publish-all)

## Pre-registration

- H1 completeness: honest ternary `w` verifies (lands P6; `check_relation`
  ground truth green since P1).
- H2 soundness: forgery / norm smuggling / grinding / bitflips rejected.
- H3 ZK: responses statistically hide `w` (conditional uniformity +
  variance review of all wire values; the SR-2 joint-`(z,u)` leak is
  closed by the v8 pack-block removal — the retired OLS recovered
  640/640 coordinates, recorded in `docs/redteam-log.md`).
- H4 perf/size: `1265 B` fixed (v8 pack-block removal; was `1273 B` at v7, `3545 B` at v4/v6, `7361 B` at v3); prover/verifier budgets from bench below.

## Current (Phase 2 hardened, 2026-10-10)

- `cargo test`: **144 root + 21 core = 165/165** green (dev+release; 23 binaries incl. the v9 engine + mixed + transfer suites); v4/v6 cutover 2026-10-10 — was
  111/111 at v3/v5; v7 digest cutover + leaf-ref codec 2026-10-11; v8
  pack-block removal 2026-10-12) incl. exhaustive packer sweep, 10,120-bitflip sweep,
  26,120-mixed-in + 21,768-mixed-out-constrained sweeps + O-RANGE tripwire —
  lib 68 (params incl. 4 KAT XOF vectors, `Z_q`/negacyclic, NTT order/roundtrip/linearity,
  NWC invertibility + 200-pair challenge-difference measurement,
  64-case NWC-vs-naive differential incl. max-coeff overflow catchers,
  matrix determinism/linearity/NUMS, fast-vs-naive commitment differential,
  gadget roundtrip incl. the 31-bit fix, challenge weight ×1000 +
  euclidean edge,
  relation ground truth, proof container + framing entry, v2-cutover rejection,
  packer edges + 32768-word exhaustive canonicality,
  mask bounds, acceptance band,
  shift bound, joint-TV arithmetic pin, χ² conditional-uniformity exhibit,
  v8 wire-absence pin, SR-1 mask-recovery exhibit,
  XOF seek-mode KATs),
  `brutal` 13 (exhaustive 10,120-bitflip sweep, 5k pairs, round-swap retired,
  cross-splice, 20k grinding game at 0 accepts, 200-salt census,
  sparsity classes, mask diversity, decode edges, framing, limits,
  seed edges, transcript framing, zero witness),
  `kat_hash` 4 (11/11 official BLAKE3 vectors, XOF separation, bitflip,
  b3sum reference cross-check on 17 sizes),
  `canonical` 9 (decoder lengths, version sweep, reserved kinds, salt
  binding, stride, all-slots pack check, framing exactness),
  `properties` 5 (seeded completeness ×2, mutation spot, framing,
  ground truth),
  `prove_fuzz` 1 (2000 structured prover cases),
  `timing` 6 (3 Welch + 3 dudect),
  `p1_ctx_hedge` 8 (ctx roundtrip/wrong-ctx, path separation, oversize,
  hedged-under-legacy, determinism/entropy, salt-reuse exhibit, NUMS e2e),
  `fuzz_in_tree` 3 (2000-case mutation sweep, random arrays, transcript),
  `model_diff` 1 (byte-identical Python differential),
  `tiny_extract` 2 (488/488 extraction, 0/2400 direct grinds; mixed
  488/488 consistency, 0/2000 grinds),
  `rmixed` 9 (roundtrips, refusals, domain separation, ctx binding, framing exactness, output sweep,
  NUMS e2e, 26,120-in + 21,768-out-constrained sweeps, O-RANGE tripwire),
  `mixed_diff` 1 (byte-identical Python differential + mutants),
  `forge_range` 3 (1.1M + q-100 + non-monomial-ab forgeries accepted by the real verifier),
  `rbin` 7 (+2048-boundary), `bin_diff` 1,
  `p7_audit` 2 (60-salt statistical gate, salt discipline),
  `p8_redteam` 5 (bound edges, norm-smuggle refusal, grinding floor `2^85`/round (v3 log said `2^170` two-round total),
  version/reserved, salt determinism),
  `prove_verify` 8 (roundtrips ×2 salts, prover refusal, wrong-`y`/`t`,
  tamper ×2, 65-position bitflip sweep),
  `timing` 3 (NWC value-independence, scan position-independence,
  prove-latency distribution).
- `cargo audit`: exit 0, 0 vulnerabilities (1 crate — zero dependencies).
- Miri full lib suite: 37/37 green on v3 code (3158 s), targeted streaming-hash unit green (431 s, no UB/overflow/OOB in new recursion), plus 35/35 on
  v0.3.0 final, 33/33 (1789 s) and 29/29 (1401 s) on earlier snapshots.
  `mixed_in_roundtrip` (real `R_mixed` prove→verify under Miri): PASS, 2540 s, 2026-10-11 (v6) and PASS, 2541 s (v7 re-run).
  No UB in the 100% safe codebase under Miri's checks (expected —
  `forbid(unsafe_code)` — exhibited, not assumed).
- Miri incident note (published as found): an earlier v0.3.0 attempt
  appeared hung on `z_pack_exhaustive_words` (68 min CPU, no new output).
  Diagnosis via per-thread stats: single worker at 100% CPU, flat RSS,
  prior tests green — progressing, not hung: the binary predated the
  `cfg(miri)` gate and was interpreting all 131072 full decodes (~1000×
  slower than the 0.12 s native run). Killed after positive diagnosis;
  policy recorded: exhaustive sweeps get Miri-sampled paths with
  exhaustive boundaries; full sweeps stay in normal CI.
- `cargo-fuzz` on v4/v6 code, 0 crashes: `verify_parse` 9.3 M, `mixed_parse` 91 M shallow + 86 k deep verifies, `tx_deserialize` 79 M + 236 M extended, `prove_roundtrip` 25.8 k (seeded corpus kept);
  v7 codec re-run, 0 crashes: `verify_parse` 12.4 M, `mixed_parse` 132 M (corpora kept at `fuzz/corpus/`);
  cumulative 49 M+ across runs incl. 14.9 M on v0.3.0, 1 harness-side bug
  found+fixed; corpus kept at `fuzz/corpus/verify_parse/`).
- `cargo clippy --all-targets`: exit 0 under `deny(warnings)` (audited
  allows in `src/lib.rs` + notation allows in `tests/prove_verify.rs`).
- `cargo fmt --check`: clean. `cargo build --no-default-features`: OK.
- Bench (release, x86_64 — full table, Q9, i5-14400F, rustc 1.99.0):
  `PROOF_BYTES = 7361`; `size_of`: Proof=7361 MatrixA=23040 Poly=256
  Transcript=32; mul/small naive p50=3436ns vs nwc p50=2245ns; hash/0
  p50=92ns … hash/32768 p50=41275ns; prove min=269us p50=456us p99=877us
  max=878us (n=200); verifier min=162us p50=183us p99=185us max=185us
  (n=200, v3 params). p99 spread on prove (≈1.9× p50) is the retry channel R1
  (`docs/ct-audit.md`); verifier tight (1.0×). `no_std` builds green on
  `thumbv7em-none-eabihf` + `wasm32-unknown-unknown`. MSRV: stable 1.97.
  v3 budgets (+10%): prover ≤ 502us, verifier ≤ 201us (retired 2026-10-11:
  +10%-over-dev-machine flaked on shared CI runners — 4 red runs incl. one
  pre-existing flake; loaded reference box reads 366/190us).
  v7 budgets (2× reference p50): prover ≤ 600us, verifier ≤ 250us
  (catches ≥2× code regressions, tolerates ≤2× machine variance).
- Bugs found by tests (published): XOF 2048-cap vs matrix expansion
  (fixed: per-poly streams), gadget `30→31` bits (`Q > 2^30`), norm
  accumulator overflow (two-pass gate), mask malleability heritage
  (all fields bound into challenges), model version hardcode (F22, caught
  by differential), `v`-variance leak (F21, wire value removed).

## Hypothesis verdicts (v0.1 prototype, Build A revision)

- H1: PASS (roundtrips across salts).
- H2: PASS for linear/binding (grind-bound `≈2^-85` at TAU=1, v4 cutover;
  was `≈2^-170`; sweeps green);
  packing closes via extraction (`docs/extraction.md`, `tiny_extract`
  488/488) with quantified opens O1/O2 — PARTIAL label retired.
- H3: STRONG conditional (accepted responses exactly uniform, χ²-pinned
  at shift ≤ 26; `v` wire value removed after variance finding F21);
  unconditional joint union bound vacuous by construction (0.64) — hiding
  rests on conditional-exact + abort locality + computational mask leg at
  unique-SVP gap `2^11.3` (no longer marginal).
- H4: PASS (`1265 B` v8 wire). **2026-10-12 optimization pass (prepared
  matrices + sparse-challenge products + matrix caches):** R* prepared
  prove p50 **115 µs**, verify p50 **28.5 µs** (3-run median, release,
  i5-14400F; unprepared API 196/114 µs; prior 287/122 µs). Chain
  `validate` 1-in-2-out **≈0.48 ms** (was ≈1.2 ms) after cached prepared
  mixed contexts; mixed-in prove ≈1.5 ms (was ~2.7 ms), sparse products
  replace 33 NTTs/round. Values byte-identical (differentials 6/6 · 1/1 ·
  2/2 + mutants); measured via temporary in-crate profiler, engine
  budgets pinned in CI (`prove ≤ 350 µs`, `verify ≤ 100 µs`).
- Batch API (`verify_ctx_batch[_prepared]`): one `A` preprocessing for a
  block's proofs, fail-fast verdicts. Measured 31.7 µs/proof for 4-proof
  batches — no super-linear gain (the prepared single-proof path already
  shares `A`); the API exists so validators need not manage the prepared
  context. BLAKE3 throughput measured ~0.83 GB/s (1 KiB: 1.17 µs); only
  one safe codegen hint (`compress_inner` force-inline, +4.6% at 4 KiB)
  was accepted — SIMD is blocked by `forbid(unsafe_code)` and a manual
  Barrett field pass was measured slower and rejected.
- Post-optimization fuzz (2026-10-12, `cargo +nightly fuzz run`, 61 s per
  target, new code): `verify_parse` 6.17M runs, `prove_roundtrip` 15.7k,
  `mixed_parse` 53.6M, `tx_deserialize` 52.1M — **0 crashes/panics** in
  all four; Miri full-lib re-run on the new code tracked below.

Protocol policy: **v9 is the only active protocol** (2026-12-03); v8 is
frozen historical reference. See [`docs/v9-only.md`](v9-only.md).

Full project benchmark report: [`docs/benchmarks-full.md`](benchmarks-full.md).

## v9 milestones (2026-12-03, staged; v8 remains the live wire)

- Engine (`src/v9/`): q=33,553,537, D=64, square 20×20, ternary `w` +
  noise U[-5,5], 25-bit packing, 8,065 B, hedged masks, NTT-slot
  invertibility. Release p50 prove ≈916 µs / verify ≈485 µs.
- Mixed (`src/v9/mixed.rs`): per-note input/output equations with noise
  blocks and prepared contexts; wire **28,361 B / 16,297 B**; release p50
  prove ≈672/392 µs, verify ≈336/193 µs. The amount response uses a
  full-field uniform mask (canonical 25-bit words < q) so it is
  independent of the 20-bit amount; v9 root has 10 in-crate tests
  (2 mixed + 8 transfer) plus 21 `sq-pq-core` tests (18 engine/proof +
  3 proptest), 4 mixed and 2 engine integration tests (full-body byte-stride mutation included),
  dev+release green.
- Transfer balance (`src/v9/transfer.rs`): per-note equations plus one
  aggregate balance equation under a single challenge; no
  caller-supplied `Δe`. Wire **69,923 B 1×1 / 98,819 B 1×2 / 139,779 B
  2×2 / 558,915 B 8×8**; release 1×2 prove/verify ≈2.83/1.47 ms, 2×2
  ≈3.96/2.02 ms, 8×8 ≈16.35/7.68 ms. 8 in-crate tests including an
  unchecked-prover
  imbalance rejection and mutation sampling.
- Chain note model (`sq-chain/src/v9.rs`): 20-wide ternary keys, noisy
  `pk = A_p·sk + e_pk`, chain-bound noisy serials, noisy value/note
  commitments, end-to-end note and `V9Transfer` prove/verify, and a
  `V9Tx` model (transfer proof including Path-A range + Merkle paths +
  serial/spent set; `validate_consensus` accepts the full model). 7
  tests; chain suite 64.
- Fuzz (local, cargo-fuzz, range-inclusive wire): `v9_parse` 4.97M
  seeded/exact-length runs; `v9_transfer_verify` 176k runs; 0 crashes.
  (Earlier pre-range runs: 61.8M parse + 9.7M seeded + 400k verify.)
- Open (not claimed): written Path-A extraction review, production
  tx/ledger/wallet wiring, Sage certification. v9 is not labelled
  audited/128-bit-certified and production `tx`/ledger is still v8.

## Per-phase gates (status, Build B)

- P2 ring/NTT: PASS (bitwise differential + order/roundtrip/linearity +
  NWC invertibility + 200-pair measurement).
- P3 hash: PASS (11/11 KATs + mutation suite, re-run in-model).
- P4 commit: PASS (determinism, linearity, gadget roundtrip).
- P5 core: PASS (completeness + refusal paths; rate measured P7).
- P6 verifier: PASS (roundtrips + wrong-`y`/`t` + tamper + bitflip sweep).
- P7 ZK audit: PASS (acceptance band, shift premise, joint-TV pin
  `8192/131073 < 2^-4`, salt discipline; `R∞ = ∞` recorded).
- P8 red-team: PASS (gap demo, edges, grinding floor, norm-smuggle,
  versions, salt determinism).
- Q1 extraction: PASS (`docs/extraction.md`, tiny model 488/488, O1–O3
  exact statements).
- Q2 whitepaper: PASS (`docs/whitepaper.md`, Theorems 1–3, open-lemma
  list with zero unlabeled items).
- Q3 Rényi: PASS (`tools/renyi.py` exact table + pinned test).
- Q4 estimator: PASS (`tools/svp_estimate.py` self-validating +
  `docs/lattice-margin.md`; verdict MARGINAL on hiding, recorded).
- Q5 second implementation: PASS (`tools/model.py`, 2/2 byte-identical
  via `tools/diff_vectors.py`, pinned by `tests/model_diff.rs`).
- Q6 tiny exhaustive: PASS (24 challenges enumerated, all 552 pairs
  through the extractor, boundary edges).
- Q7 fuzzing: PASS (`cargo-fuzz` 14.9 M runs/0 crashes on v0.3.0 (+34 M prior) + in-tree 2000-case
  sweep + transcript fuzz, all green).
- Q8 timing: PASS (constant-scan `response_ok`, branchless `centered`,
  Welch nulls 0.64/0.76, `docs/ct-audit.md` with 3 accepted residuals).
- Q9 benches: PASS (distributions + hash table + type sizes above).
- Q10 self-audit: PASS (spec↔code map + 20 findings, `docs/audit-log.md`).
- Q11 release: `0.3.0`, CHANGELOG, SBOM (`sbom.json`, 0 third-party),
  deterministic rlib rebuilds identical, `zero-sq` archived.
- Q12 docs: `missing_docs`/`missing_debug_implementations` deny clean,
  professional README, cross builds green.
- P9 release: bench table above; `docs/negative-results.md` current.

## Raw logs

Paste `cargo test` + bench output below each release. No editing of failures.
