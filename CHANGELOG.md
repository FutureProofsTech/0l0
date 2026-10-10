# Changelog (`0l0`)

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
