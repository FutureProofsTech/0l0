# Project code standard — compliance status

Date: 2026-12-03. This file records the requested standard and the
current, measured compliance. It is deliberately not a claim that the
standard is met.

## Requested standard

1. Formal verification: Kani, Creusot, AORAI.
2. `no_std`, no dynamic heap; `deny(unsafe_code)`; pedantic/panic/
   unwrap/expect/indexing clippy gates.
3. cargo-fuzz, proptest, tarpaulin 100% coverage, Loom.
4. dudect, cargo-show-asm, speculative-execution fences.
5. `opt-level=3`, `lto=true`, `codegen-units=1`, `panic=abort`,
   `strip=true`.
6. Ferrocene compiler.

## Current measured status

| Requirement | Status | Evidence / blocker |
|---|---|---|
| `unsafe_code` forbidden | **MET** | `#![forbid(unsafe_code)]` in both crates |
| `panic = "abort"`, `opt=3`, `lto`, `cg=1` | **MET** | `Cargo.toml` |
| `strip = true` | **MET (2026-12-03)** | release profile |
| `no_std` core | **MET (proof core)** | `sq-pq-core` is `no_std`; mixed/transfer facade and `sq-chain` remain std/alloc by design |
| no dynamic heap | **MET (proof core) / NOT MET (facade+chain)** | `sq-pq-core` has no `Vec`/`Box` in production; v9 transfer wire up to 558,915 B and chain ledger use `Vec`/`HashMap`/`Mutex`/`Arc` |
| `deny(unsafe_code)` | **MET** | both crates |
| pedantic/nursery/all | **MET** | CI `-D warnings`; `cargo` lint currently allowed |
| `deny(clippy::cargo)` | **NOT MET** | package metadata (repository URL) incomplete; not enabled |
| `deny(panic/todo/unimplemented/unreachable)` | **PARTIAL** | no `panic!`/todo/unimplemented in v9 production; `expect` remains |
| `deny(unwrap_used/expect_used)` | **NOT MET** | 43 v9 `expect` hits in strict run |
| `deny(indexing_slicing)` | **NOT MET** | 269 v9 hits (191 indexing + 78 slicing) |
| `deny(as_conversions/cast_*)` | **NOT MET** | 34 v9 `as` hits |
| `deny(missing_inline_in_public_items)` | **NOT MET** | 69 v9 public functions |
| `deny(exhaustive_structs)` | **NOT MET** | 12 v9 public structs; many are constructed by `sq-chain` |
| `deny(std_instead_of_core/alloc)` | **NOT MET** | v9 uses `std::` paths; chain is a std crate by design |
| `deny(float_arithmetic)` | **PASS for production v9** | floats only in benchmark/test statistics |
| Kani | **PARTIAL** | v8 harnesses; **v9 core 3/3** (`add_mod`, `sub_mod`, `mul_mod`) verified |
| Creusot | **NOT AVAILABLE** | `creusot` not installed |
| AORAI | **NOT AVAILABLE** | no tool/integration present |
| cargo-fuzz | **MET (v9)** | range-inclusive 4.97M parse + 176k verify, 0 crashes |
| proptest | **MET (v9 core)** | 3 ring-arithmetic property tests (`prop_add/sub/mul_mod`) |
| tarpaulin 100% | **NOT MET** | baseline: root lib **81.60%**, `sq-pq-core` **72.02%** |
| Loom | **NOT PRESENT** | no Loom model tests |
| dudect | **PARTIAL** | v8 timing suite exists; v9 not dudect-profiled |
| cargo-show-asm | **AVAILABLE** | installed as `cargo asm`; used on v9 core challenge expansion |
| speculative fences | **NOT POSSIBLE IN SAFE RUST** | requires asm/unsafe, violating `forbid(unsafe_code)` |
| Ferrocene | **NOT AVAILABLE** | commercial/toolchain not installed |

## Strict v9 clippy baseline (after the core split)

Command: `tools/strict_v9.sh` (root facade) and the same gates on
`sq-pq-core`.

| Crate | Errors | Main categories |
|---|---:|---|
| `sq-pq` facade (v8 + v9 mixed/transfer) | **640** | indexing 270, slicing 121, inline 112, `as` 77, expect 38, exhaustive 20 |
| `sq-pq-core` | **0** | strict gates are now default in the crate; only five fixed-array functions carry a documented `many_single_char_names` style allow; tests are exempt from harness panics/std |

`sq-pq-core` now enforces the strict gate set by default: no indexing/
slicing, no expect/unwrap/panic, no as/casts, no std/alloc, inline and
non-exhaustive rules, `clippy::all/pedantic/nursery/cargo`. The only
remaining exception is a function-level `many_single_char_names` style
allow on five fixed-array math kernels (lattice notation); test code is
exempt for harness/std needs. The facade/chain still have the wider gap.

## Core split (2026-12-03)

- **`sq-pq-core`**: `no_std`, no alloc, no unsafe. Contains the v9 ring,
  commitments, 8,065 B `R*` wire, prover/verifier, BLAKE3 and transcript.
  Verified by 21 in-crate tests (including 3 proptest properties), 3
  Kani harnesses, and `cargo check` without std.
- **`sq-pq`**: std/alloc facade. Re-exports the core; owns mixed-note
  and transfer aggregation (wire/response `Vec`s).
- **`sq-chain`**: std ledger/persistence/tx layer.

This is the requested split; the facade and chain intentionally remain
std/alloc.

## Blocking conflicts that need an owner decision

1. **No heap vs variable-size proofs.** The largest v9 transfer proof is
   558,915 B. A fixed stack buffer per proof is possible only with a
   hard maximum and a fixed-capacity API; 8-in/8-out plus chain state
   makes this a major redesign. The chain also needs `File`, `HashMap`,
   `Mutex`, `Arc` for the ledger and caches.
2. **`no_std` vs `sq-chain`.** A persistent file ledger and lock-based
   caches are std facilities. The realistic split is no-alloc/no_std
   proof core + std/alloc chain.
3. **`exhaustive_structs` vs current API.** v9 `StmtIn`, `MatsIn`, etc.
   are constructed by `sq-chain`; `#[non_exhaustive]` requires
   constructors/accessors and breaks external struct literals.
4. **`indexing_slicing` vs fixed-array crypto.** Replacing every
   coefficient loop with `.get()` adds branches and return plumbing in
   the hottest loops. It is feasible, but it is a rewrite of the
   proof/wire layers, not a lint cleanup.
5. **Speculative fences vs `forbid(unsafe_code)`.** LFENCE injection
   needs assembly or unsafe; the two requirements are mutually
   contradictory in this crate.
6. **Ferrocene/AORAI/Creusot availability.** Ferrocene is a commercial
   toolchain; Creusot/AORAI/show-asm are not installed here.

## Staged path (proposed)

- **Stage A (safe, immediate):** release `strip`, strict baseline script,
  Kani harnesses for v9 range/amount equations, tarpaulin baseline.
- **Stage B:** remove all v9 `expect`, `as`, `panic` branches; add
  `#[inline]` and `#[non_exhaustive]` constructors; keep fixed-array
  loops but verify bounds with compile-time invariants.
- **Stage C:** no-alloc proof/wire core with caller-provided fixed
  buffers; split `sq-chain` into std ledger + no_std core.
- **Stage D:** `.get()`-based indexing rewrite, proptest/Loom/dudect,
  full coverage gates.
- **Stage E:** Kani/Creusot proofs, Ferrocene/toolchain and independent
  review.

Until Stages B–E are complete, the project must **not** claim compliance
with this standard.
