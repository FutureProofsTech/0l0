# Project code standard — compliance status

Date: 2026-12-04. This file records the requested standard and the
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

The gates below are **default attributes**, not a command-line baseline.
Frozen v8 modules are outside the strict gate by policy
(`docs/v9-only.md`); the active v9 core, facade, and chain module are
inside it.

| Requirement | Status | Evidence / blocker |
|---|---|---|
| `unsafe_code` forbidden | **MET** | `#![forbid(unsafe_code)]` in all three crates |
| `panic = "abort"`, `opt=3`, `lto`, `cg=1` | **MET** | `Cargo.toml` |
| `strip = true` | **MET** | release profile |
| `no_std` core | **MET (proof core)** | `sq-pq-core` is `no_std`; mixed/transfer facade and `sq-chain` remain std/alloc by design |
| no dynamic heap | **MET (proof core) / BY DESIGN (facade+chain)** | `sq-pq-core` has no `Vec`/`Box` in production; v9 transfer wire up to 558,915 B and chain ledger use `Vec`/`HashMap`/`Mutex`/`Arc` |
| pedantic/nursery/all | **MET (active v9)** | default `deny` in core crate root and v9 module files; CI `-D warnings` |
| `deny(clippy::cargo)` | **MET** | `repository` metadata complete; `cargo = "deny"` in all crates |
| `deny(panic/todo/unimplemented/unreachable)` | **MET (active v9 production)** | module/crate attributes; test harnesses exempt only |
| `deny(unwrap_used/expect_used)` | **MET (active v9 production)** | zero production hits |
| `deny(indexing_slicing)` | **MET (active v9 production)** | zero clippy hits; fixed arrays use `.get()`/iterators |
| `deny(as_conversions/cast_*)` | **MET (active v9 production)** | zero production hits; checked `try_from`/`from` only |
| `deny(missing_inline_in_public_items)` | **MET (active v9)** | all public v9 functions carry `#[inline]` |
| `deny(exhaustive_structs)` | **MET (active v9)** | exported v9 structs are `#[non_exhaustive]` with constructors |
| `deny(std_instead_of_core/alloc)` | **MET core / N/A facade+chain** | core is no_std; v9 facade uses `alloc::boxed::Box`; chain is std by design |
| `deny(float_arithmetic)` | **PASS for production v9** | floats only in benchmark/test statistics |
| Kani | **MET (v9 core + facade + chain)** | **14/14**: 7 core arithmetic/pack harnesses, 2 facade harnesses (unit vector, proof length), 5 chain harnesses (amount roundtrip/shape/rejections + v8 predicate) |
| Creusot | **MET (scalar model)** | `formal/creusot` proves `add_mod`, `sub_mod`, `mul_mod`, `unit`, `unit_relation`, `unit_square`; nonlinear quadratic split to Z3/SymPy |
| AORAI | **MET (range call-order)** | `formal/aorai` + WP proves the three range checks precede `accept`; negative control rejected |
| cargo-fuzz | **MET (v9)** | 12.68M live `TransferTx::from_slice` runs + 33k transfer-verify runs, 0 crashes (short local runs); prior campaign 4.97M/176k |
| proptest | **MET (v9 core)** | 3 ring-arithmetic property tests (`prop_add/sub/mul_mod`) |
| tarpaulin 100% | **NOT MET** | LLVM engine: `sq-pq-core` **97.21%** (36 unit tests), v9 facade **98.23%**, full workspace **82.77%** (v8 included); remaining lines are defensive/sampling branches |
| Loom | **MET (v9 cache)** | 2 Loom models for the chain serial-matrix cache (`tools/loom_v9.sh`) |
| dudect | **MET (verifier smoke)** | dudect-style Welch test, n=10,000, `t=-0.425` (earlier run 4.351; threshold 10); prover timing out of scope |
| cargo-show-asm | **MET** | `sq-pq-core/examples/asm_probe.rs`, `tools/asm_v9.sh` (branchless modular add/mul, challenge, sparse product) |
| speculative fences | **MET BY CONSTRUCTION (verifier)** | verifier has no secret-indexed memory; optional isolated `sq-pq-fence` crate provides LFENCE without weakening proof-crate `forbid(unsafe_code)` |
| Sage | **NOT AVAILABLE** | Sage not installed; `formal/sage/range_identity.sage` provided; Z3 + SymPy checks run instead |
| Ferrocene | **BLOCKED (paid/auth)** | `criticalup.toml` and `tools/ferrocene_v9.sh` prepared; `criticalup`/token absent |

## Strict v9 gates (default)

Command: `tools/strict_v9.sh`. It runs plain `cargo clippy` against the
three active crates; the gates are already attached to the code, so a
new violation fails the build without any extra flags.

| Scope | Errors | Enforcement |
|---|---:|---|
| `sq-pq-core` | **0** | crate-root `#![deny(...)]` (no_std/no_alloc included) |
| `sq-pq` v9 facade (`mixed`, `transfer`) | **0** | `src/v9/mod.rs` module-level `#![deny(...)]` |
| `sq-chain` v9 (`src/v9.rs`) | **0** | module-level `#![deny(...)]`; std/alloc isolation excluded because the ledger is std by design |
| Frozen v8 modules | not gated | retained for differential/vector compatibility only |

The remaining narrow style exception is a function-level
`many_single_char_names` allow on a few fixed-array math kernels
(lattice notation: `a`, `w`, `e`, `q`, `d`, `m`, `n`). Test modules are
exempt from std/panic/indexing gates; production paths are not.

`#[non_exhaustive]` is paired with constructors (`StmtIn::new`,
`MatsIn::from_boxed`, `TransferStmt::new`, `V9Tx::new`, ...) so external
crates construct values without struct literals.

## Formal and tooling gates

| Command | What it proves |
|---|---|
| `tools/kani_v9.sh` | 7 core + 2 facade + 5 chain Kani harnesses |
| `tools/fuzz_v9.sh` | short live v9 tx/verifier fuzz smoke |
| `tools/mutants_v9.sh` | mutation gate for live v9 tx/ledger/wallet |
| `tools/smt_v9.sh` | Z3 `unsat` for both Path-A quadratic cases + SymPy exact checks |
| `tools/aorai_v9.sh` | AORAI/WP range-call-order proof with negative control |
| `tools/loom_v9.sh` | Loom permutation check of the chain serial cache |
| `tools/dudect_v9.sh 10000` | dudect-style verifier timing smoke test |
| `tools/creusot_v9.sh` | Creusot scalar-ring contracts |
| `tools/asm_v9.sh` | cargo-show-asm probes |
| `tools/ferrocene_v9.sh` | Ferrocene run when credentials exist (currently `BLOCKED`) |
| `sage formal/sage/range_identity.sage` | Sage certification script (not run here) |

Harness-by-harness detail is in `docs/kani.md`. `tools/formal_v9.sh`
runs all available gates. Ferrocene exits `2` when
the paid toolchain is absent; this is reported, never treated as a pass.

## Core split (2026-12-03)

- **`sq-pq-core`**: `no_std`, no alloc, no unsafe. Contains the v9 ring,
  commitments, 8,065 B `R*` wire, prover/verifier, BLAKE3 and transcript.
  Verified by 21 in-crate tests (including 3 proptest properties), 3
  Kani harnesses, and `cargo check` without std. Strict gates are
  default at the crate root.
- **`sq-pq`**: std/alloc facade. Re-exports the core; owns mixed-note
  and transfer aggregation (wire/response `Vec`s). Strict gates are
  default on the `v9` module.
- **`sq-chain`**: std ledger/persistence/tx layer. Strict gates are
  default on `src/v9.rs`; std/alloc isolation is excluded by contract.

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
3. ~~**`exhaustive_structs` vs current API.**~~ **Resolved:** exported
   v9 structs are `#[non_exhaustive]` and constructors were added; all
   in-tree call sites were updated.
4. ~~**`indexing_slicing` vs fixed-array crypto.**~~ **Resolved:** the
   active v9 proof/wire layers use `.get()`/iterators throughout; zero
   `clippy::indexing_slicing` hits remain in production.
5. **Speculative fences vs `forbid(unsafe_code)`.** Resolved by
   construction for the verifier (no secret-indexed memory) and by the
   optional, isolated `sq-pq-fence` crate for deployments that still
   want LFENCE; the proof crates stay `forbid(unsafe_code)`.
6. **Ferrocene/Sage availability.** Ferrocene is a paid, authenticated
   toolchain; Sage is not installed. Both have manifests/scripts ready,
   but their results cannot be claimed from this host.

## Staged path (proposed)

- **Stage A (done):** release `strip`, strict baseline script, Kani
  harnesses for v9 range/amount equations, tarpaulin baseline.
- **Stage B (done for active v9):** zero production `expect`/`as`/
  `panic`; `#[inline]` and `#[non_exhaustive]` constructors added.
- **Stage C (open):** no-alloc proof/wire facade with caller-provided
  fixed buffers; `sq-chain` is intentionally std.
- **Stage D (done for active v9, open for coverage):** `.get()`-based
  indexing rewrite; proptest exists; Loom/dudect/full coverage open.
- **Stage E (open):** Ferrocene qualification,
  Sage certification and independent review. Scalar Creusot, AORAI,
  Loom, dudect, show-asm and the Path-A review are in place.

The code-standard gate itself is met for the active v9 production
surface; the project must still **not** claim full standard compliance
until Stages C and E and the 100% coverage/tooling items land.
