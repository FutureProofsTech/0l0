# Constant-Time Audit (Q8 + Phase 2.3 — per-site inventory, measured)

Scope: secret material is `w`, `r`, `z`, `c⋆w`, masks, salts-as-entropy.
Public material is `A`, `y`, `t`, proofs under verification, XOF streams
from public seeds. Verdicts: SAFE (fixed bounds, no value branches),
FIXED (changed in this push with test), ACCEPTED (residual, quantified).

## Prover-side secrets

| # | Site | Verdict | Reason |
|---|---|---|---|
| 1 | `field`-style `Z_q` add/mul (`ring::add_mod/mul_mod_u32`) | SAFE | conditional-sub (cmov-class) + constant-division remainder (LLVM strength-reduces `% Q` to multiply-high; manual Barrett measured slower and was rejected) — no secret-dependent branches or memory accesses; empirically silent in situ (nwc zero-vs-max Welch `t < 10`, verify-classes dudect `t < 10`) |
| 2 | `pow_mod`/`inv_mod` square-and-multiply | SAFE | mask-selected accumulate, fixed 32 steps |
| 3 | `poly_add/mul_naive/mul_nwc`, NTT butterflies | SAFE | fixed bounds; measured Welch `t = 0.64` (null) |
| 4 | `centered()` | FIXED | was `if c <= half` branch → now wrapping-sub mask arithmetic, `const fn`; behavior identical (full test suite green) |
| 5 | `response_ok()` | FIXED | was early-return (leaked first-bad position) → constant-scan flag accumulation; measured first-vs-last-bad Welch `t = 0.76` (pre-fix shape would be in the hundreds) |
| 6 | `check_relation` early returns | ACCEPTED | failure position leaks to a timing observer of the *prover*, who already knows `w`. Guidance: never call it on secrets in timing-sensitive contexts; `prove()` gates first. No remote oracle (caller-local). |
| 7 | `prove_round` attempt loop (≤8) | ACCEPTED | attempt count depends on secret-derived `z`; v3 spread is wider (acceptance 0.25 vs 0.61 — see bench p99/p50 ≈ 1.9× release). Fixed-iteration (always 8) would 8× prover cost — deferred with these numbers. Salt rotation keeps trials independent. |
| 8 | `sample_mask` rejection `continue` | SAFE | over public XOF stream; acceptance independent of secrets |
| 9 | `expand_challenge` duplicate-skip | SAFE | over public XOF stream |
| 10 | `inner_prod` accumulation + reduction | SAFE | straight-line, `i128` exact; reduction is branchless Barrett within `±2^40` (20k-case differential pinned), `%` fallback only out-of-bound (no production secrets reach it) |
| 11 | Transcript/hash absorbs of `t1` (mask-derived) | SAFE | fixed lengths ⇒ data-independent timing (v8: no `u` absorbed anywhere) |
| 12 | Variable-time remainder latency (`mul_mod` multiplicative inverse uses `pow_mod`; `poly_mul_naive` i128 `%` on the key path) | ACCEPTED | latency can vary with operand magnitude on secret-adjacent data (spend keys in `keys::matvec`); no secret-dependent branches or memory accesses; dudect-silent in situ; bandwidth negligible local-only. A manual Barrett pass was benchmarked and REJECTED (slower than LLVM's constant-division strength reduction on this target). |
| 13 | Sparse challenge product (`ring::poly_mul_nwc_sparse`) | SAFE | branches only on the challenge `c` (public transcript output); response work is additive and value-independent |

## Verifier side

All verifier inputs (proof bytes, `y`, `t`, `A`) are public by construction;
early returns on malformed/invalid inputs leak nothing secret. No action.

## Residual channels (accepted, quantified)

- R1: prover attempt count → ≤ ~10× latency spread (measured above).
- R2: `check_relation` failure position (see #6).
- R3: LLVM codegen of mask arithmetic + microarch (cache/power/EM):
  out of scope at prototype bar (threat model), no lab on this PC.

## Harness

`tests/timing.rs`: Welch t-tests (`nwc zero-vs-max`, `response
first-vs-last-bad`, threshold `|t| < 10`) + prove-latency distribution
report + dudect-style suites (`dudect_response_ok`, `dudect_centered`,
`dudect_verify_classes`, alternating A/B, online Welford stats,
`|t| < 10`). Run: `cargo test --test timing -- --nocapture`.

## Phase 2.3 machine evidence (rustc 1.99.0, x86_64 release)

Assembly inspection (isolated harness crate, `cmov`/`setcc` shapes):

- `centered`: fully branchless — per-coefficient `addl` + `cmovsq`, zero
  conditional jumps in the data path. The wrapping-sub underflow bit
  selects via move, never a branch.
- `response_ok`: auto-vectorized to SIMD `pcmpgtd` (packed compare →
  mask) + `por` flag accumulation over the whole response; the ONLY jump
  is the fixed-count loop back-edge (`cmp $64` / `jne`), which carries no
  data. Confirms the Q8 audit claim at the machine level.
- `check_relation` early exits (`jne`/`jb` on commitment mismatch):
  unchanged ACCEPTED finding #6 (caller-local, prover knows `w`).
- `sample_mask` (`v >= bound → continue`) and `expand_challenge`
  (`used[pos]` skip) branch ONLY on public XOF-stream data — reviewed,
  no secret input reaches either condition.

dudect results (this PC, shared machine — common-mode noise cancels
under alternation):

| Suite | Classes | n | \|t\| |
|---|---|---|---|
| `dudect_response_ok` | zeros vs at-bound (same buffer) | 10,000 | 0.70 (release) |
| `dudect_centered` | small vs edge values | 20,000 | 0.61 |
| `dudect_verify_classes` | two valid proof classes | 1,000 | 0.47 |

Methodology note (caught live): the first `response_ok` harness used two
SEPARATE buffers and scored |t| ≈ 250 in release — an address/alignment
confound (coarse timer + near-zero variance), not a leak. Same-buffer
refill collapsed it to 0.70 with 1.4 ns mean gap. Rule: value-contrast
tests share one buffer; the `verify` suite (distinct proofs by nature)
stays at 0.47, far under bar.

All far below the |t| = 10 bar (pre-fix early-exit shapes scored in the
hundreds). Full `prove()` latency is EXCLUDED by design (accepted
residual R1 — the attempt-count channel trips any such test; see R1).

## Secret wiping (SR-8 decision, 2026-10-12)

`prove_round`/`prove_path` hold `w`, `r`, `cw` and seeds on the stack
with no explicit wiping. Decision: ACCEPTED RISK (no code change).
Rationale: `forbid(unsafe_code)` forbids the volatile-write primitives
reliable wiping needs (a safe-Rust overwrite optimizes to nothing under
the compiler's dead-store elimination — a wipe that may not happen is
worse than an honest non-wipe); the secret lifetime is one prove call
(stack reuse is the OS/allocator's, out of scope for the threat model,
which assumes no memory-disclosure oracle). Revisit if the crate ever
admits `unsafe` or targets hardware with cold-boot exposure.
