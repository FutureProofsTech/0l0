# Changelog (`0l0`)

## 1.0.0 — 2026-12-04

First project release. This is a code/feature release, not a
production-security certification.
- Relicensed under GNU GPL v3.0 or later (GPL-3.0-or-later);
  copyright (C) 2026 nul0 (FutureProofsTech).

- v9 is the only active protocol; v8 remains frozen historical/differential
  code under `v8_*` and the v8 support modules.
- Live v9 `tx` / `ledger` / `wallet`: single transfer proof, ledger-looked-up
  statements, persistent note/spent storage, Merkle/serial validation.
- Strict clippy gates by default in core, v9 facade and v9 chain; zero errors.
- Formal/tooling baseline: Kani 14/14, Creusot 6, AORAI, Loom 2, dudect,
  cargo-fuzz, cargo-mutants 0 missed, Sage 10.10, Z3/SymPy, cargo-show-asm.
- Tests: 151 root + 36 core + 91 chain = 278.
- Rollup settlement skeleton (compact state diffs, DA commitment, archive
  blob store) and TPS/storage models.
- Known open items: external audit, DA/challenge/bridge, production
  consensus/network client, 100% reachable-line coverage.

## Unreleased — rollup archive + storage model

- New `sq-chain::archive::ArchiveStore`: content-addressed full-data blobs,
  append-only file, fsync-on-put, torn-record fail-closed, reopen index.
- `docs/storage.md`: per-class sizes and daily/yearly budgets; compact
  diffs 83 MB/day vs full data 144 GB/day at 10 TPS, 14.4 TB/day at 1k
  TPS, 144 TB/day at 10k TPS.
- Recommends L1 compact diffs + DA challenge-window tier + cold archive,
  not full data on every validator.

## Unreleased — rollup settlement skeleton

- New `sq-chain::rollup`: compact batch header + state diff (~96 B per
  1-in-2-out transfer), DA commitment, append-only note/spent Merkle
  roots, batch-chain validation, wire codec and adversarial length caps.
- `docs/rollup.md`: optimistic rollup design, 10 MB/10 s ≈ 10k TPS
  settlement ceiling, DA/challenge/bridge work remaining.
- `docs/tps.md` + `tools/tps_model.py` updated with rollup numbers.

## Unreleased — formal toolchain install

- Sage 10.10 installed via conda-forge (`/home/workstation/miniforge3/envs/sage`);
  `tools/sage_v9.sh` runs the Path-A certification script successfully.
- Kani 0.68.0/CBMC 6.11.0, cargo-mutants 27.1.0, cargo-fuzz 0.13.2,
  Frama-C 33.0, Creusot 0.15.0-dev, Z3 4.16.0, Why3 1.8.2 in place.

## Unreleased — live v9 hardening

- CI now compiles all fuzz targets per commit; a nightly `kani-fuzz`
  workflow runs the 14-harness Kani suite and short v9 fuzz smoke.
- Prepared transfer contexts are cached per chain id (bounded, clear on
  overflow) for transfer prove/verify and note prove/verify; repeated
  validation no longer rebuilds the NTT contexts.
- Adversarial live-v9 tests: output `cm`/recipient/fee/chain-id tamper,
  duplicate serials, malformed wire truncations, unknown/duplicate ledger
  notes, torn spent files, multi-note path replay, chain-bound serials,
  and receipt-noise tamper.
- `cargo-fuzz` live target re-aimed at `sq_chain::tx::TransferTx` with
  12.68M parse executions and 33k transfer-verify executions, 0 crashes.
- `cargo-mutants` live gate: tx 138 (71 caught / 67 unviable), ledger 65
  (35/30), wallet 14 (5/9), 0 missed; nightly CI job added.

## Unreleased — live v9 fuzz targets

- `tx_deserialize` now fuzzes the live `sq_chain::tx::TransferTx` codec
  (parse, re-serialize, re-parse) instead of the frozen v8 API.
- `v9_transfer_verify` updated to the non-exhaustive constructors.
- Short local runs: 12.68M tx parse executions and 33k transfer-verify
  executions, 0 crashes; all fuzz bins compile.
- `tools/fuzz_v9.sh` runs both smoke targets.

## Unreleased — wider v9 Kani

- Core Kani 3 → 7: centered range/congruence, 6-bit reversal
  involution, 64-coefficient modular addition, and one-polynomial
  response pack/unpack roundtrip.
- Facade Kani 0 → 2: Path-A unit-vector encoding and transfer wire
  length bound.
- Chain Kani 1 → 5: v9 amount decompose/recompose roundtrip, shape,
  over-range rejection and non-binary rejection (plus the frozen v8
  coefficient predicate).
- `tools/kani_v9.sh` runs all suites; normal builds keep
  `deny(warnings)` (relaxed only under `cfg(kani)` for the nightly
  toolchain’s injected feature warning).

## Unreleased — v9 live tx/ledger/wallet cutover

- `sq_chain::tx`, `sq_chain::ledger`, and `sq_chain::wallet` are now
  v9-native (`tx_v9.rs`, `ledger_v9.rs`, `wallet_v9.rs`).
- Live transfer validation uses one v9 transfer proof, ledger-looked-up
  `(cv, cm, pk)` statements, wire serials, Path-A range checks, Merkle
  paths and the spent set. Canonical wire body/proof serialization is
  included.
- `FileLedger` persists v9 note bodies and spent serial ids, replays the
  Merkle tree on open, and fails closed on torn files.
- `Wallet` rotates v9 keys, exposes chain-bound serials, and verifies
  receipts with the v9 commitment equations.
- Frozen v8 code remains as `v8_tx`, `v8_ledger`, `v8_wallet` plus the
  v8 support modules; v8 tests still pass as differential/historical
  references.
- New integration suite `tests/v9_live.rs` covers prove → serialize →
  parse → validate, ledger reopen, double-spend rejection, and wallet
  agreement.

## Unreleased — formal/tooling pass

- Path-A review (`docs/path-a-review.md`): extraction argument, unit
  quadratic/amount lemmas, adversarial cases, residual assumptions.
- Z3 proves both Path-A quadratic cases (`formal/smt/`); SymPy checks
  the exact expansion, unit square and amount relation
  (`formal/sympy/range_identity.py`).
- Creusot proves the scalar ring and unit rules (`formal/creusot`, 6
  functions); AORAI+WP proves the range-check call order with a negative
  control (`formal/aorai`).
- Loom models the chain serial-matrix cache (2 permutations).
- dudect-style v9 verifier test: n=10,000, t=-0.425 (earlier 4.351).
- cargo-show-asm probes for modular add/mul, challenge expansion and
  sparse products.
- Optional isolated `sq-pq-fence` crate (LFENCE on x86-64); proof crates
  keep `forbid(unsafe_code)`. Constant-time audit in
  `docs/constant-time.md`.
- Root tests 144 → 151; core tests 21 → 36.
- LLVM coverage at the time: core 97.21%, v9 facade 98.23%; the 1.0.0
  workspace measurement including rollup/archive is 75.46%.
- External audit and full coverage remained open at that point.

## Unreleased — strict gates default across active v9

- `sq-pq-core` denies the full strict clippy set at the crate root:
  all/pedantic/nursery/cargo, no_std/no_alloc, no indexing/slicing,
  no expect/unwrap/panic, no as/casts, inline/exhaustive.
- `src/v9/mod.rs` applies the same set to the `mixed`/`transfer`
  facade; `sq-chain/src/v9.rs` applies it to the active chain module
  (std/alloc isolation excluded because the ledger is std by design).
- Rewrote BLAKE3 compression, NTT, commitment/Gaussian elimination,
  mixed/transfer wire pack/unpack, samplers and chain statement code to
  `.get()`/iterators/checked conversions. Zero clippy
  indexing/slicing, `expect`, `as`/cast, panic, missing-inline or
  exhaustive-struct violations remain in active v9 production.
- Exported v9 structs are `#[non_exhaustive]` with constructors; all
  in-tree call sites updated.
- Strict errors: core 136 → **0**, v9 facade 243 → **0**, chain v9
  64 → **0**. `tools/strict_v9.sh` now checks the default attributes.
- Root 144, core 21, chain 64 tests green; Kani 3/3; proptest 3.
- Five fixed-array kernels retain a narrow function-level
  `many_single_char_names` style allow; test code exempt for std/panic.

## Unreleased — v9 core strict-lint pass

- `sq-pq-core`: removed all production `expect`, `as`/cast lints, missing
  `#[inline]` and exhaustive public structs; strict baseline drops
  317 → 176 (remaining 147 indexing + 28 slicing).
- Replaced compile-time PSI power loops with precomputed tables (no
  const `as`), added property tests, Kani 3/3.
- Facade strict baseline remains 640 (v8 + v9 mixed/transfer).

## Unreleased — v9 core split

- Added `sq-pq-core`: `no_std`, no-alloc, no-unsafe v9 ring/commitment/
  `R*` proof/verify + BLAKE3/transcript. `sq-pq` re-exports core; mixed/
  transfer and `sq-chain` remain std/alloc.
- Core: 21 tests (18 unit + 3 proptest), 3 Kani harnesses, no_std check.
- Root 144 + core 21 = 165 engine tests; chain 64.
- Strict clippy still fails (core 317, facade 640); no compliance claim.

## Unreleased — v9-only policy

- v9 is now the only active protocol; v8 source/tests remain frozen as
  historical/differential reference. No new v8 work.
- Policy and open-work gate: `docs/v9-only.md`.
- v9 Path-A range equations are verifier-enforced; extraction review,
  Sage certification, and production tx/ledger/wallet wiring remain.

## Unreleased — performance pass: prepared matrices, sparse challenge products, cached NUMS

- R* (engine): `prove_ctx_hedged_prepared` / `verify_ctx_prepared` (and bin
  counterparts) preprocess `A` once (`twisted_ntt_matrix` + digest ~86 µs);
  prove/verify APIs unchanged otherwise. Benchmark (release, i5-14400F,
  3-run median): prove p50 **287 → 115 µs**, verify **122 → 28.5 µs**.
  Unprepared APIs also improve (dedup A-NTT in the prover, sparse
  challenge products in the verifier): 196/114 µs.
- Sparse challenge products: `c` is weight-26 ternary, so `c⋆x` is a
  signed rotation sum — `poly_mul_nwc_sparse` replaces per-row NTTs in
  verifiers (and prover responses), pinned equal to the NTT product on
  200 challenge seeds + a dense fallback.
- Prover: one `A` transform per proof (relation gate reuses it), one `t1`
  digest per accepted round, no duplicate response hashing.
- Chain: NUMS matrices cached (`OnceLock`; derivation measured 224 µs
  each, 5 per call), prepared mixed contexts cached per chain id, and
  `matvec_small` replaced by NTT-precomputed 3×4 products in the prepared
  path (36 → ~6 µs each; input proving runs ~2 products per rejected
  attempt). `validate` 1-in-2-out **≈1.2 ms → ≈0.48 ms**; mixed-in prove
  ≈2.7 → ≈1.5 ms. All outputs byte-identical (differentials + suits).
- CI: bench budgets re-derived to prove ≤ 350 µs / verify ≤ 100 µs
  (3–3.5× the new reference p50; shared-runner tolerance).
- Batch verification API: `BatchItem` + `verify_ctx_batch[_prepared]`
  (one matrix preprocessing per block, fail-fast, same per-item
  verdicts). Measured 31.7 µs/proof on 4-proof batches — the prepared
  path already shares `A`, so no super-linear gain (documented honestly).
- BLAKE3: measured ~0.83 GB/s; one accepted hint (`compress_inner`
  force-inline, +4.6% at 4 KiB); forcing `g` inline measured WORSE
  (1.5×) and was reverted. SIMD remains blocked by `forbid(unsafe_code)`.
- Verification on the new code: 61 s/target fuzz re-run — 6.17M
  verify-parse, 15.7k prove-roundtrip (full proving), 53.6M mixed-parse,
  52.1M tx-deserialize, 0 crashes; Miri full-lib 46/46 passed (6,843 s)
  plus v9 parameter tests 2/2.
- v9 MLWE engine landed (module `src/v9/`, non-breaking): q=33,553,537,
  D=64, square 20×20, ternary w + noise U[-5,5], 25-bit packing, 8065 B
  proof, hedged masks, slot-invertibility enforced at matrix derivation.
  Measured release prove p50 ≈916 µs / verify ≈485 µs. Tests: 11 in-crate
  (+2 integration mutation/determinism) green dev+release; v8 suite
  untouched.
- v9 mixed landed (`src/v9/mixed.rs`): per-note input/output equations
  over the five 20×20 chain matrices, independent noise blocks, 25-bit
  responses, prepared contexts, statement-bound hedged masks. Wire
  **28,361 B input / 16,297 B output**; release p50 prove ≈672/392 µs,
  verify ≈336/193 µs. The amount response uses a full-field uniform
  mask (canonical 25-bit words `< q`), statistically hiding the 20-bit
  amount; small secret blocks keep the bounded masks. Tests: v9 total
  v9 root 10 in-crate (2 mixed + 8 transfer; full 28,361 B mutation
  stride) + 21 core tests (18 engine/proof + 3 proptest) + 4 mixed and
  2 engine integration, dev+release
  green. The bit block is omitted until a
  verifier-enforced range equation consumes it (O-RANGE unchanged).
- v9 transfer balance landed (`src/v9/transfer.rs`): all input/output
  note equations plus an aggregate balance equation under one challenge.
  The aggregate `t1` is recomputed from the same responses against
  `Σcv_in − Σcv_out − fee`; no caller-supplied `Δe`. Wire **69,923 B
  1×1 / 98,819 B 1×2 / 139,779 B 2×2 / 558,915 B 8×8**; release 1×2
  prove/verify ≈2.83/1.47 ms, 2×2 ≈3.96/2.02 ms, 8×8 ≈16.35/7.68 ms.
  8 in-crate tests
  including an unchecked-prover imbalance rejection; dev+release green.
- v9 chain note/transfer/tx model (`sq-chain/src/v9.rs`, model):
  20-wide ternary keys, noisy addresses/serials, noisy value/note
  commitments, amount codec, end-to-end note and `V9Transfer`
  prove/verify; `V9Tx::validate_linear`/`validate_consensus` check the
  full proof (including Path-A range), Merkle paths and serial/spent
  set. 8 tests; chain suite 64. Fuzz (range-inclusive wire): 4.97M
  parse + 176k transfer-verify runs, 0 crashes (earlier pre-range:
  61.8M + 9.7M parse, 400k verify). Production tx/ledger/wallet wiring
  and the written extraction review remain; v9 is not labelled audited
  or wired into v8 validation.
- 128-bit PQ program started (`docs/security-128.md`, `docs/v9-mlwe.md`):
  official `lattice-estimator` run (numeric Sage shim) shows v8's digest
  fixed point already gives 2^-128 quantum existential soundness, while
  zero-noise commitments are the weak hiding leg. v9 MLWE parameters
  frozen in `src/params_v9.rs` (q=33,553,537; D=64; 20×20 square; ternary
  w; noise U[-5,5]; 25-bit masks; 8065 B wire) with estimator-priced
  β=517 (≈137-bit quantum) for witness/keys, no admissible reduction for
  mask recovery or binding. Engine/mixed/chain cutover is staged; v8
  remains the live non-confidential wire until then.

## Unreleased — side-channel reduction + testnet-0 paper trail (WS4/WS2/WS1.1)

- `inner_prod` reduces via exact branchless Barrett (`|acc| < 2^40`,
  20k-case differential vs `%` pinned by `barrett_reduction_matches_remainder`);
  out-of-bound inputs stay total via `%` (documented non-constant-time —
  no production secrets reach it). `check_relation` drops its
  witness-side `%` (the sum is `< Q` by the preceding infinity gate;
  only the public-`t` remainder stands).
- Wiping decision recorded in `docs/ct-audit.md` (accepted risk under
  `forbid(unsafe_code)`); TAU-width checks obsolete with the v8 pack
  removal; `sample_polys` carries no `expect` (reviewer erratum,
  verified); SpendKey keeps `Debug`/`Clone`/`Copy` by triage (no logging
  paths, documented in `keys.rs`).
- Paper trail: Path-A range acceptance memo (`docs/range-acceptance.md`,
  owner sign-off pending), Sage lattice-estimator input brief
  (`docs/lattice-estimator-brief.md`, external run specified),
  plain-words verifier section in `docs/negative-results.md` (SR-5),
  retired SR-2/SR-1 exhibits recorded in `docs/redteam-log.md`.

## Unreleased — chain-bound nullifiers (SR-6/D17)

- Serial matrix derives from `H(seed ‖ chain_id)`: the same key yields
  different serials on different chains (cross-network collision class
  closed). The linear serial is still not a PRF — key relations stay
  visible through public serials, so one key owns at most one note
  (wallet API enforces fresh-key-per-note); `serial_id` is domain-tagged.
- `serial_matrix`/`nullifier` take `chain_id` (the real prover/verifier
  extract it from `ctx`, fail closed on short contexts); derivation
  failure returns an error instead of panicking; matrices memoized per
  chain (capped cache). Matrix derivation hoisted out of the
  salt-search loop (was re-expanded per nonce).

## Unreleased — v8 pack-block removal (SR-2/D16) + hedged deployment path (WS3/D18/D19)

- R* wire 1273 → 1265 B (`PROOF_VERSION` 8): the `u/v` packing block is
  gone and the challenge absorbs no packing scalars. `u = ⟨r,r⟩` leaked
  an exact witness equation per proof — verified live (equation exact on
  1000/1000 real proofs; OLS recovered 640/640 coordinates from 1000
  proofs), then removed; the retired exhibit is recorded in
  `docs/redteam-log.md` (v8 cutover note). Mixed wire unchanged
  (3385/2841 B, v7); mixed `u` scalars kept, filed as Stage-2 follow-up.
- All provers hedged, legacy API gated: mask base binds witness,
  statement digests, `t`, `ctx`, salt, and fresh caller entropy
  (all-zero entropy fails closed — `Error::EntropyRequired`); new
  `prove_bin_hedged`/`prove_bin_ctx_hedged` and
  `prove_mixed_in/out_hedged` (`ctx` required); the chain proves hedged
  with clock-mixed per-proof entropy. Salt-mask provers
  (`prove`/`prove_ctx`/`prove_hedged`/`prove_bin`/`prove_bin_ctx`/`prove_mixed_in/out`)
  and `verify`/`verify_bin` are behind the `legacy` feature
  (differential path only); default builds expose only `*_ctx_hedged`
  provers and `*_ctx` verifiers, enforced by `tools/api_gate.py` + a CI
  legacy job. SR-1 verified live first (full witness from one legacy
  proof in 0.01 s; the chain's mixed provers were affected too).
- Evidence: differentials byte-identical on v8 (6/6 R*, 1/1 bin, 2/2 +
  10/10 mixed; mutant agreement 11/11 + 8/8 + 10/10), exhaustive sweeps
  (10,120 + 26,120 + 21,768), O-RANGE tripwire re-pinned to ctx-domain
  proofs, new gates (`sr1` recovery exhibit, `v8_wire_has_no_pack_block`,
  ctx-diversifies-masks, zero-entropy-fails-closed, API gate).

## Unreleased — CI red fixed: partition files open on demand (fd budget)

- The partitioned stores held ~550 open file handles per ledger and
  EMFILEd under parallel tests on the 1024-fd CI runners (reproduced
  locally under `ulimit -n 1024`; masked here by a ~1M limit) — red
  since the indexes landed. Partition bases/indexes now open on demand
  per lookup/merge (~40 handles per ledger; levels/journals stay open);
  merge-rename handle refresh deleted with the stored handles (a whole
  staleness class gone). Pinned by `open_file_handles_bounded`.
- Bench budgets recalibrated to 2× reference p50 (600/250 µs): the v3
  +10%-over-dev-machine rule flaked on shared runners (4 red runs).

## Unreleased — confirmation pruning: spent bodies drop K blocks after spending (P2)

- `mark_spent(id, leaf)` records `(leaf, tip)` in `spend_heights.dat` (`meta.dat` tip via `set_height`, default 0); `finalize()` prunes bodies with `Hs + PRUNE_DEPTH ≤ tip` (100 blocks, `saturating_add`), rewrites heights compacted iff anything pruned, returns the count. Idempotent.
- Prune = tail tombstone + LRU invalidate + free-list push (uniform 5408 B slots: zero fragmentation, journal bounded by max-live not history); merges fold last-wins and drop tombstones; both merges stream bases in 4096-record chunks. Tail scans latest-first everywhere.
- Validate reordered freshness-before-lookup: pruned spends report `DoubleSpend`, `UnknownNote` means strictly never-indexed — pruning invisible to verdicts (pinned; swapped-back mutant flips the pin).
- Evidence: lifecycle + boundary, free-reuse length pin, re-insert latest-wins, indexed-prune regression, tip persist/torn-meta, mutation round 5 (3/3 live: order-swap, never-ripe bound, tombstone-drop).

## Unreleased — disk-backed spent/notes indexes: validator RAM ~15 MB constant (pruning P1b)

- Spent set + note index moved off-heap: 256 hash-partitioned sorted base files each, journaled per-partition tails (≤16384 entries), per-partition Bloom filters (~5 MB each store), 512-body LRU. `LedgerView` signatures unchanged (backend-only swap); I/O failure in `contains_serial` fails closed toward spent/reject (documented; trait-`Result` upgrade recorded as follow-up).
- Merge (per partition, at threshold): sort-merge with dedup → tmp → fsync → atomic rename → reopen → truncate tail → clear Bloom. Crash anywhere duplicates at most (never loses). Sustained rewrite ≈ S×R/B (~10 MB/s at a 200 GB set — LSM retrofit trigger documented, merge path isolated for it).
- Tail-first ordering for notes (tail `fsync`ed before body): orphans unreachable by construction, dangling tails dropped by bound check, reads leaf-verified. `notes.dat` torn tails now truncate deterministically (fixed records, same repair class as levels).
- Migrations: v1 `spent.dat` imports through tails then renames aside (idempotent; torn-legacy fails closed); v1 `notes.dat` bodies backfill iff index and tails are empty; `leaves.dat` ignored (operator may delete).
- Evidence: HashSet/HashMap differentials, real-threshold (16k) merge tests, Bloom FP pin, orphan/dangling/backfill invariant tests, legacy import/rename/torn tests.

## Unreleased — file-backed Merkle levels: validator tree RAM → zero (pruning P1a)

- `FileLedger` no longer replays the tree into RAM: per-level positional files (`levels/00–31.dat`) + append-only root journal (`roots.dat`, the commit point). Open cost O(levels), inserts O(32) small writes + ordered fsyncs, paths 32 positional reads, root cached. `leaves.dat` deleted (leaves recoverable from `notes.dat` via `cm`).
- Crash semantics upgraded: torn tails past the committed count self-repair by deterministic truncation on open (any length); root-journal tears, short files, and data-without-journal still fail closed. Pinned by repair/fail-closed tests + a 100-leaf mem-vs-file differential (roots, every path, reopen persistence).
- `TornFile.file` is now `String` (level names are dynamic); `leaf_count` is no longer `const`.

## Unreleased — v7 digest cutover: recompute-`t1`, don't send (wire 50.6 KB → 29.5 KB)

- Proofs send `H(t1)` (32 B per section) instead of full `t1` sections; the verifier recomputes `t1' = A·z − c⋆y` and checks the digest (replaces the equation check, tautological under recompute). Versions unify at 7 (`PROOF_VERSION`, `MIXED_VERSION`); sizes 1273 / 3385 / 2841 B (were 3545 / 9401 / 7385). Binding re-anchors from inclusion to a 256-bit digest fixed point (strictly stronger per-attempt grinding barrier); forking/extraction argument unchanged (`0l0_chain/v7-digests.md` carries the analysis).
- Full cutover cycle re-run: byte-identical differentials (6/6+13/13, 1/1+8/8, 2/2+10/10), exhaustive sweeps (10,184 + 26,120 + 21,768), 20k grinding game (0 accepts), 3 forge exhibits re-verified, Kani 9/9 fast re-run, 144M fuzz on the v7 codec (0 crashes), re-mutation round 4 (9/9: digest-removal, recompute-swap, shared-schedule mutants executed live).

## Unreleased — leaf-referenced inputs (wire 61.4 KB → 50.6 KB, no protocol change)

- `TxInput` carries `leaf ‖ nullifier ‖ amount ‖ path` (1832 B); `cv`/`cm`/`pk` load from ledger state by proven leaf (`UnknownNote` gate, fail-closed); nullifiers stay on the wire (spent-set keys); `is_left` path bits packed (28 B/input saved). `FileLedger` gains a `notes.dat` body index (5408 B records, fsync, torn-fail-closed, length-pinned).
- Tamper tests reworked to ledger-poisoning (same asserted errors, purer isolation: identical body bytes, poisoned lookup); exact codec pins (9858 B 1+1 body, 60332 B max-shape body).

## Unreleased — codec memory-DoS closed (exact proof lengths)

- `deserialize_proofs` capped proofs at 1 MB each: ~16 MB allocations per
  attacking tx before verification rejects. Lengths are now EXACT
  (`M_IN_BYTES`/`M_OUT_BYTES` — fail-closed on version skew, ~134 KB worst
  case); `serialize_proofs` asserts exact sizes (local bug catcher).
  Pinned by oversize-prefix and wrong-size rejection tests.

## Unreleased — balance soundness: norm-checked Δrcv closes inflation (no wire change)

- Production-critical fix: the balance equation with unbounded public
  `Δrcv` was vacuous (any amounts balance via linear algebra — exhibited:
  solved-Δ 70+60-from-100 validates pre-fix). `balance_check` now enforces
  `‖Δrcv‖∞ ≤ nin+nout` (honest ternary sums always pass); forging a
  non-conserving short `Δrcv` is SIS (estimator gap `2^21`, unique-regime).
  Every validating transaction now EXACTLY conserves true signed value —
  no overflow cap, no amount bounds, no count/fee changes: over-range,
  negative-input, and exact-`q` overflow inflation all dead up to SIS.
  O-RANGE reclassified: property still open (tripwires + forge gates
  intact), consensus consequence closed; residual is wallet mislabeling,
  met by new `wallet::verify_note_opening` (recompute-before-credit).
- Test randomness goes ternary chain-wide (norm-checked balance rejects
  wide openings by design); solved-Δ inflation exhibit
  (`solved_delta_inflation_rejects`: equation holds, norm check kills).
- Validation reordered cheap-first (balance before proofs: imbalanced
  spam dies in microseconds, not milliseconds — all rejection verdicts
  unchanged, pinned by a new cv-tamper → `Imbalance` test).
- Norm-bound edges pinned both sides (`delta_within_bound` unit tests).

## Unreleased — streaming BLAKE3 (consensus DoS fix, no wire change)

- Production bug, found by audit (not by tests): `hash()` panicked past
  32 KiB, and max-shape 8+8 transfer bodies are ~103 KB — every validator
  panicked on any transfer above ~2+2 notes instead of validating.
  BLAKE3 root is now streaming (recursive largest-power-of-two splits,
  bounded stack, no cap, no alloc); `hash()` is total, `try_hash` keeps
  its signature. Verified by official-`b3sum` cross-check extended to
  23 sizes incl. the 32769 boundary, 65536, 100000 (odd chunk counts
  3/6/11 covered) plus a max-shape 8+8 oracle transfer that validates.
- Panic-surface audit: all production `expect`s classified
  (fixed-seed XOF derivation and Kani-pinned arithmetic — unreachable,
  documented); prove path already propagates via `?`; parse paths
  covered by 9.3M fuzz runs + exhaustive sweeps.
- `cargo doc` fixed (3 broken intra-doc links — not covered by CI);
  large-input streaming unit test Miri-green (431 s).
- Timing suites quarantined behind `SQ_RUN_TIMING=1` (shared-VM flakes
  poison CI signal; suites still run on quiet machines/nightly).
  Root-caused one flake class: fixed A/B order let sub-clock systematic
  bias masquerade as leakage (t = 66 vs 0.8 identical code); `centered`
  dudect now randomizes order per iteration (t ≈ 0.3–3.6, threshold
  unchanged) — function is branchless-cmov constant-time; the old
  harness was unreliable, not the code.
- New fuzz targets `mixed_parse` (seeded with real proofs: 86 k deep
  verifies clean) and `tx_deserialize` (79 M runs clean) + seed corpus.

## Unreleased — TAU=1 + reserved trim (BREAKING wires: R* v4, mixed v6)

Owner decision 2026-10-10: halve all proof wires at `2^-85` ROM
soundness (was `2^-170` over two rounds). R* 7361→3545 B, mixed
input 19073→9401 B, output 15041→7385 B (one round each; 304–312 B of
reserved zeros removed per proof — unenforced zeros malleate per F24,
enforced zeros bloat; the wires are now exact). Reference 2-in-2-out
tx ≈ 68 KB → ≈ 34 KB. Measured release (i5-14400F): R* verify ~143 µs;
mixed-in prove ~2.8 ms / verify 532 µs; mixed-out prove ~0.57 ms /
verify 418 µs. Salt-search budgets improve (one salt is one round:
miss ≈ 2e-7 input / 1e-11 output at 64). Per-round acceptance, masks,
matrices, estimator legs unchanged; QROM verdict unchanged (already
vacuous under generic reduction — `docs/qrom.md`). Retired: B3
round-swap (no second round), reserved-region rules C5/C6 (inventory
updated); band/test counts re-baselined (`brutal` B6 census, `B1`
30,856, mixed constrained sweep 74,248 + O-RANGE tripwire intact).
Papers annotated as superseded snapshots.

### Real chain proofs + `yrc` recipient binding (v5, same window)

- Recipient binding hardened: output-note challenge now absorbs `yrc`
  (flat recipient) — recipient swaps break challenge derivation, not
  just the link equation (mirrors input-side `ypk`; found by the chain
  integration test pinning verifier-level recipient-swap rejection).
  Wire version 4→5 (version byte + params block cut over; v3 paths
  untouched). Python model moved in lockstep — `diff_mixed.py` still
  2/2 byte-identical + 7/7 mutant agreement.
- Real chain proofs: `sq-chain/src/real.rs` (`MixedProver`/`MixedVerifier`
  over the chain NUMS matrices, 64-salt transcript-bound search,
  fail-closed statement/relation pre-checks) + `TxInput.pk` (public
  claimed address, `relation.md` §5 `pk_in`, carried in body bytes and
  codecs) + ternary `sample_note_rand` (wide randomness fails closed).
  `tests/real_prover.rs`: genuine 100 → 70 + 25 + fee-5 transfer
  accepts; tampered amount/pk/recipient/cid/proof reject with the right
  errors (input-first fail-closed ordering pinned); serialization
  roundtrip preserves validation.
- Honest rates documented (`M_SAMPLING_RETRIES`, `rmixed.md`): the
  amount block accepts only ≈ 0.37/attempt, so per-salt proving is
  ≈ 0.33 output / ≈ 0.21 input (v1 draft omitted this factor).
- Kani +3 (7 total): `h_amount_block_exact`, `h_bits_exact`,
  `h_amount_response_exact` (extraction-critical amount bounds).
- Tiny-model `R_mixed` exhibit: `tools/tiny_mixed.py` (488/488 usable
  pairs extract incl. amount consistency + packing, 0/2000 grinds),
  gated by `tiny_extract.rs::tiny_mixed_consistency_total`.
- Stale literals fixed: wire sweep count (152,584 → 150,664
  constrained after excluding the unconstrained `z_b` regions), `three_way_separation` + wire comments (19073/15041),
  `rmixed.md` (sizes, rates, v5, ternary hide leg gap `2^25.0`,
  measured release prove ≈ 6.1/2.2 ms in/out, verify ≈ 748/523 µs),
  `relation.md` §7 implementation errata (R_q^3 addresses, ternary
  randomness, dedicated `A_pk`).
- RED-TEAM FINDING (O-RANGE, open soundness hole — documented, fenced,
  NOT yet fixed): `R_mixed` does not prove amount range at verify time.
  `z_b` is bound-checked only (no verifier equation consumes the bits;
  exhibited: `z_b` flips verify OK), the statement commits solely to
  the amount element, and bit↔element consistency is extractor-checked
  only. Proven property: linear equations + shortness (amount element
  `|a| < 2^27` centered, negatives included). Consequence: a custom prover can validate ~2^27-scale
  amounts under cosmetic labels (inflation once deployed); honest APIs
  cannot mint (pre-proof refusal, pinned). Same open class covers
  `R_bin` binarity (short-not-binary as implemented) and packing
  (admitted). Transcript/label binding without equation-use is vacuous
  as a fix; sound range needs Stern-grade machinery (out of v1 scope).
  Fence: `rmixed::mixed_zb_unconstrained_range_gap` tripwire (fails if
  range ever closes without updating it), `mixed_wire_exhaustive_
  bitflip_constrained` (150,664 non-`z_b` mutants all reject),
  `real_prover::oversize_amount_refused` + label-mismatch refusal,
  output-wire sweep 58,120/58,120, measured 1.1M forgery exhibit
  (`tools/forge_range.py` accepted by the real verifier,
  `tests/forge_range.rs` tripwires (over-range + negative + non-monomial ab), exact ceiling `|a| < 2^27` centered,
  `docs/extraction.md` §7,
  `rmixed.md` O-RANGE section, `relation.md` §7.

## 0.5.1 — Phase 2 implementation hardening (no wire/API change)

- Canonical encoding: full 16-rule inventory (`docs/canonical.md`) + 8
  `canonical` tests (decoder lengths, version sweep, reserved kinds,
  salt binding, stride); all-slots pack-scalar check (mutation-found).
- Formal bounds: Kani harnesses for the arithmetic core (4 verified:
  `add_mod`/`sub_mod`/`mul_mod_u32`/`centered`; 3 heavy exactness proofs
  running) — `docs/formal-bounds.md`; zero-dependency preserved.
- Constant-time: asm-verified branchless core (`cmov`/SIMD), 3 dudect
  suites green (response_ok 0.70, centered 0.61, verify 0.47);
  methodology catch documented (alignment confound).
- Testing: structure-aware prover fuzzing (libFuzzer target 33.9 k runs
  clean + 2000-case in-tree suite); mutation testing on `proof.rs` +
  `verifier.rs` (190 mutants: 150 caught, 31 unviable, 9 triaged — 5 real
  gaps fixed, kills confirmed); seeded property tests; vectors 6/6.
- BLAKE3: 2 more official XOF vectors (1024/8192) + `b3sum` reference
  cross-check on 17 sizes (0 B–32 KiB).
- Supply chain: toolchain pin, CI workflow, SBOM-diff gate, repro-build
  exhibit, signed-tag policy. Suite now 111/111.

## 0.5.0 — `R_bin` relation + `sq-chain` statement layer

- Engine: `R_bin` (`prove_bin`/`verify_bin` + ctx variants) — same v3
  response machinery and wire format under dedicated domains, proving a
  BINARY witness (`A·b = y`, ternary bound + integer `Σ(b²−b) = 0`
  equation; `−1` refusal tested). Range-gadget building block for
  `0l0_chain`. Independent Python model mirrored (1/1 byte-identical +
  6/6 mutant agreement). Full suite now 91/91 (6 `rbin` + 1 `bin_diff`).
- New crate `sq-chain` 0.1.0 (same repo): keys/addresses, value+note
  commitments, amount codec, nullifier serials, depth-32 Merkle tree,
  tx type with canonical body+proof codecs, full validator pipeline
  (shape→membership→freshness→proofs→balance with transparent fee),
  wallet rotation helpers, stable proof traits for `R_mixed`, and
  end-to-end pipeline tests with a tests-only oracle (15/15).
- Decisions: `MAX_AMOUNT 2^20`, transparent fees (`MAX_FEE 2^24`,
  implemented), ~64 KB/tx envelope accepted, fresh-keys-per-note.

## 0.4.0: Phase 1 hardening (v3 cutover, BREAKING)

- Params (Phase 1.2, `tools/param_search.py`): `N_ROWS 4→9`, `M_COLS 8→10`,
  `MASK/RESP 65536/65472→13000/12972` (15-bit packing), `CHAL_WEIGHT 16→26`,
  `PROOF_VERSION 2→3`, wire `4577→7361 B`. Both lattice legs now unique-SVP
  regime (gaps `2^10.3` bind / `2^11.3` hide; v2 mask leg `2^38–2^42`
  retired); grind `≈2^-130→≈2^-170` ROM. Cost: prover p50 `188→456 µs`,
  verifier p50 `82→183 µs` (re-baselined, not a regression).
- XOF (O5 CLOSED): cascade → official BLAKE3 seek mode, pinned by 2
  official extended-output vectors (`xof_seek_kat`); 11 hash KATs unchanged.
- Phase 1.5/1.6/1.7: NUMS matrix (`…/v3`), hedged provers
  (`XOF(witness‖salt‖entropy)`), ctx-bound provers/verifiers (dedicated
  domain, no cross-verification with legacy).
- Hiding restated honestly: joint union bound vacuous (0.64) →
  conditional-exact + abort-local + computational; rate `0.606→0.252`
  (`M ≈ 3.97`); test suite converted to deterministic salt-scan helpers
  (`tests/common`); statistical gates re-banded.
- Python model mirrored (2/2 byte-identical + 13/13 adversarial agreement).
- transcript absorb cap `2048→4096 B` (v3 `y`/`t1` absorbs are 2304 B).

## Unreleased — project branding

- Display name is now `0l0` (README, docs, papers, copyright headers).
  Crate identifiers stay `sq-pq`/`sq_pq`: Cargo forbids package names
  starting with a digit, so a literal rename is impossible. No code,
  wire-format, or behavior change (full suite re-verified green).

## 0.3.0 — speed and size (S1+S2)

- Speed: NTT-domain mat-vec with per-call hoisting (`twisted_ntt_matrix`
  + `commit_precomputed`), fast `check_relation`, transcript hoisting —
  prover p50 `467→188 µs` (2.5×), verifier p50 `172→75 µs` (2.3×), proof
  bytes unchanged through S1 (differential stayed byte-identical).
- Size: 17-bit packed responses (v2 cutover, `6497 → 4577 B`, −30%),
  single-check canonicality, exhaustive 131072-word decoder sweep,
  `PROOF_VERSION 1→2` (v1 no longer verifies — breaking change).
- Python codec mirrored, differential re-verified byte-identical.

## 0.2.1 — variance finding + timing discipline (2026-09-30)

- REMOVED the `v = ⟨r,c⋆w⟩` wire value: variance analysis showed it
  encodes `‖cw‖₂` (sole statistical leak); pack slots zeroed, differential
  re-verified byte-identical. Responses now exactly uniform conditional on
  acceptance (χ² exhibit).
- Timing: constant-scan `response_ok`, branchless `centered`, Welch harness
  (`tests/timing.rs`), `docs/ct-audit.md` with 20-finding self-audit log.
- O1 closed by analysis (extractor verifies directly; no tail bound
  needed); wire-proof pack docs corrected throughout.

- Packing exact equality closed via knowledge-soundness extraction
  (`docs/extraction.md`, tiny-model exhibit 488/488); PARTIAL retired.
- Second-commitment design evaluated and rejected in writing (kernel
  ambiguity needs extraction either way).
- Independent Python model, byte-identical proofs (`tools/model.py`,
  `tests/model_diff.rs`).
- Exact Rényi/hiding numbers (`tools/renyi.py`) and Core-SVP margin memo
  (`tools/svp_estimate.py`, `docs/lattice-margin.md`); hiding MARGINAL.
- Whitepaper with Theorems 1–3 (`docs/whitepaper.md`).
- Timing discipline: constant-scan `response_ok`, branchless `centered`,
  Welch harness (`tests/timing.rs`), `docs/ct-audit.md`.
- Full benches with distributions; self-audit log with 20 findings;
  `cargo-fuzz` target (18 M+ runs clean); full Miri lib run green.
- Proof wire unchanged: `6497 B`, version 1.

## 0.1.0 — Production prototype scaffold

- Frozen relation `R*`, ring NTT, BLAKE3 core, Ajtai commitment,
  Lyubashevsky prover/verifier, red-team suites, publish-all docs.
