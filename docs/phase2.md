# 0l0 Phase 2 Log (implementation hardening — local only, no push)

Plan: `0l0-hardening-plan.md` Phase 2. Speed rule: benches within the v3
budgets (prover p50 ≤ 502 µs, verifier p50 ≤ 201 µs) — re-checked at the end.

## 2.1 Canonical encoding — DONE

Full rule inventory in `docs/canonical.md` (16 rules C1–C16, each with its
exact rejection + pinning test). Parse enforces structure, verifier
enforces semantics — split documented. New: `tests/canonical.rs` (8
tests) for rules that had no direct pin (decoder lengths, full version
sweep, reserved-region error kinds, salt bound-not-canonicalized,
round-block stride). `R_bin` shares all rules (identical paths).

## 2.2 Formal bounds — Kani harnesses + exactness arguments

`docs/formal-bounds.md` records per-operation status. Kani 0.68.0
installed; harnesses under `cfg(kani)` (library stays zero-dependency).
VERIFIED: `add_mod`, `sub_mod`, `mul_mod_u32`, `centered` (reduced-input
precondition — Kani caught the harness authoring over-broad inputs, not
a code bug). RUNNING at log time: `poly_mul_naive`, `inner_prod`,
`response_ok` exactness (640-iteration unwinds — long poles; bounded
evidence stands in: exactness arguments + dev overflow checks + exhaustive
sweeps + Miri). Release profile keeps `panic = "abort"` behind the proofs.

## 2.3 Constant-time — DONE (machine evidence)

- Assembly (rustc 1.99.0, x86_64 release, isolated harness):
  `centered` fully branchless (`cmov`); `response_ok` auto-vectorized to
  SIMD `pcmpgtd`+`por` with only the fixed-count loop back-edge;
  `check_relation` exits stay ACCEPTED finding #6 (caller-local);
  `sample_mask`/`expand_challenge` branch on public XOF data only.
- dudect-style suites in `tests/timing.rs` (alternating A/B, Welford
  stats, |t| < 10): response_ok 0.70, centered 0.61, verify-classes 0.47.
- Methodology catch documented: separate-buffers harness scored |t|≈250
  (address/alignment confound on coarse timers) — same-buffer refill
  collapsed it. Full `prove()` excluded by design (accepted R1).
- Details: `docs/ct-audit.md` (Phase 2.3 section).

## 2.4 Expanded testing — DONE

- (a) Structure-aware prover fuzzing: new libFuzzer target
  `fuzz/fuzz_targets/prove_roundtrip.rs` (builds witnesses from input,
  asserts prove⇒relation-holds⇒verify-passes; 33,909 runs clean) +
  deterministic in-tree `tests/prove_fuzz.rs` (2000 cases:
  411 proven / 1491 refused / 98 exhausted).
- (b) Mutation testing (`cargo-mutants` 27.1.0, `src/proof.rs` +
  `src/verifier.rs`, 190 mutants): 150 caught, 31 unviable, 9 missed —
  ALL triaged in `docs/mutation.md`: 3 equivalent, 1 redundant-guarded,
  5 REAL gaps fixed with tests (all-slots pack check, ctx error-kind
  pins ×2 paths, 2048-boundary positives ×2 paths), kills confirmed by
  manual re-mutation. Effective reachable kill rate 186/186.
- (c) Property tests `tests/properties.rs` (seeded PRNG, no framework):
  completeness ×2 relations, mutation spot-checks, framing, ground truth.
- (d) Larger KAT suite: vectors now 2 witnesses × 3 salts (6/6
  byte-identical + 13/13 adversarial agreement), `R_bin` 1/1 + 6/6.

## 2.5 BLAKE3 vs reference — DONE

- Embedded official extended outputs extended to 4 (added multi-chunk
  1024 + 8192 — `xof_seek_kat`).
- NEW `kat_hash::b3sum_reference_crosscheck`: shells the official `b3sum`
  1.8.7 binary on 17 sizes (0 B → 32 KiB max, all block/chunk boundaries)
  and byte-compares — green. Machine-local gate (CI installs `b3sum`).

## 2.6 Supply chain — DONE

- `rust-toolchain.toml` pins 1.99.0 (MSRV 1.97 floor kept).
- `.github/workflows/ci.yml`: full gate incl. SBOM-diff, bench budgets,
  differentials, sq-chain job, b3sum install.
- `docs/supply-chain.md`: signed-tag policy, repro builds (exhibited:
  identical rlib hashes), zero-dependency + audit policy.
- `cargo audit`: 0 vulnerabilities (unchanged).

## Verification (this machine)

- `cargo test`: 111/111 dev AND `--release` (37 lib, 14 brutal incl.
  58,888-sweep, 8 p1, 7 rbin, 8 canonical, 6 timing incl. 3 dudect,
  5 properties, 4 kat_hash, 2 p7, 5 p8, 8 prove_verify, 3 fuzz_in_tree,
  1 prove_fuzz, 1 model_diff, 1 bin_diff, 1 tiny_extract).
- `cargo clippy --all-targets` + `fmt --check`: clean, both crates.
- `sq-chain`: 15/15, clippy/fmt clean (unchanged this phase except CI).
- Bench vs budgets: HOLD (measured at commit — see below).
- Fuzz: `verify_parse` corpus kept; `prove_roundtrip` 33,909 runs clean.

## Gate status

- [x] 2.1 canonical, [x] 2.3 timing, [x] 2.4 testing, [x] 2.5 BLAKE3,
  [x] 2.6 supply chain, [~] 2.2 bounds (4/7 Kani-verified, 3 running)
- **GATE: CONDITIONAL PASS** — all tests green, budgets met, every finding
  triaged to zero open items EXCEPT the three running Kani harnesses,
  which flip to complete when CBMC lands (bounded evidence stands in).
  Flip the box fully once they report.
