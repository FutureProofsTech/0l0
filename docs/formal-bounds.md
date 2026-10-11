# Formal Bounds (Phase 2.2 — Kani harnesses + exactness arguments)

Goal: release builds need no runtime overflow checks — every narrowing
cast and every accumulator is proven (Kani) or argued exactly with a
pinned test. Status table:

| Operation | Bound argument | Kani harness | Status |
|---|---|---|---|
| `add_mod` (`u32` sum) | `2·(Q−1) < 2^32` | `h_add_mod_bounded` ∀`a,b<Q` | VERIFIED |
| `sub_mod` | branch-exact, result `< Q` | `h_sub_mod_bounded` | VERIFIED |
| `mul_mod_u32` (`u64` middle) | `(Q−1)² < 2^60` | `h_mul_mod_u32_bounded` | VERIFIED |
| `centered` (mask arithmetic) | reduced-input precondition | `h_centered_range` | VERIFIED |
| `poly_mul_naive` (`i128` acc) | step exact + `±2^66 ≪ 2^127` composition | `h_poly_mul_acc_step` (full loop OOMs CBMC on 32 GB — resource limit, documented) | VERIFIED (compositional) |
| `inner_prod` (`i128` acc) | step exact + `640·half² < 2^68 ≪ 2^127` composition | `h_inner_prod_acc_step` (full loop OOMs CBMC at 31 GB — resource limit, documented; monolith kept under `cfg(any())` for big-memory runners) | VERIFIED (compositional) |
| `response_ok` (flag acc) | functional equivalence | `h_response_ok_exact` (re-confirmed in background run 2026-10-11: 0/326 failed) | VERIFIED |
| `check_amount_block` (amount elem) | exact accept-set | `h_amount_block_exact` | VERIFIED |
| `check_bits` (sum-of-squares binary) | exact accept-set | `h_bits_exact` | VERIFIED |
| amount-block `response_ok_n` | exact `M_RESP_A` bound | `h_amount_response_exact` | VERIFIED |
| `coeff_in_bound` (balance norm predicate) | exact accept-set | `h_coeff_bound_exact` (sq-chain) | VERIFIED |
| `encode_z_packed` shifts | shift ≤ 7 before drain, `pos` exact | — (bounded: 32768-word exhaustive sweep) | tested |
| `stream_coeff` cursor | length-checked indexing | — (bounded: matrix tests + fuzz) | tested |

Run: `cargo kani --harness <name>` (kani 0.68.0; `cfg(kani)` gates keep
the library zero-dependency — no `kani` crate in `[dependencies]`).

Notes:

- v7 digest cutover (2026-10-11) touches no harnessed arithmetic:
  `inner_prod`, `response_ok`, ring ops, and the balance predicate are
  byte-identical code; the new `sub_mod` recompute path is covered by the
  pre-existing `h_sub_mod_bounded` harness plus the 10,184-mutant
  exhaustive sweep and the V2b re-mutation kill (operand swap caught by
  roundtrip). Fast suite (9/9) re-run green post-v7.
- Kani caught one HARNESS bug during development (`h_centered_range`
  asserted the range over unreduced inputs; `centered` is only specified
  for `c < Q`, matching all call sites — precondition added, then green).
  The tool earns its keep.
- Heavy harnesses (640-iteration unwinds) are long poles; if any does not
  complete on this PC, its row stays "bounded-evidence" with the exactness
  argument above plus dev-profile overflow checks green on adversarial
  inputs (exhaustive sweeps, `SamplingExhausted` fuzz, Miri).
- `panic = "abort"` release profile: any residual overflow would abort,
  never wrap silently — belt and suspenders behind the proofs.
