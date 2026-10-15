# `0l0` Negative Results & Open Problems (Build A revision; v8 notes 2026-10-12)

## Closed since the `zero-sq` toy

- Linear soundness mechanism: commit → challenge → respond → verify, with
  grinding-bound challenges (`≈2^-85.1` one round, ROM — stepped down
  from `≈2^-170` over two rounds by owner decision, 2026-10-10) instead
  of the toy's publicly re-derivable walk. Wrong-`y`/`t`, tamper, and
  exhaustive bitflip sweeps all reject.
- Packing exact equality: closed through knowledge-soundness extraction
  (`docs/extraction.md` + `tests/tiny_extract.rs` at 488/488), replacing
  the v0.1 PARTIAL label. The kernel-ambiguity argument (§1 there) records
  WHY no verifier equation could do it — the gap is closed by the
  extractor, not hidden.
- Transcript binds every proof field plus frozen params and version.
- Norm accumulator overflow (two-pass gate), gadget bit-length, XOF-cap
  matrix expansion, cyclic-vs-negacyclic invertibility test (wrong-ring
  failure at pair 3 caught and corrected — §6 of extraction doc).
- Fuzz harness bug (test-side slice panic) caught by `cargo-fuzz` in
  minutes; full Miri lib run logged (see results).

## What the verifier checks — and does not (plain words, SR-5/O-RANGE)

For each round of an `R*`/`R_bin` proof, the verifier recomputes the
challenge from the transcript, rebuilds `t1' = A·z − c⋆y`, and checks
exactly three things: (1) the digest `H(t1')` equals the proof's stored
digest, (2) every response coefficient fits in `±RESP_BOUND`, (3) every
byte decodes canonically. That is ALL. In particular the verifier does
NOT check: that the witness is ternary (short `±1000` entries pass as
well as `0/1`), that a binary witness is actually binary, or that the
packing equation `⟨w,w⟩ = t` holds. Consequences in plain words: a
range gadget proof does not by itself prove the amount is in range —
an out-of-range or negative amount with a short encoding verifies, and
three such forgeries are measured and kept as tripwires
(`tests/forge_range.rs`, `tests/rmixed.rs::mixed_zb_unconstrained_range_gap`).
Range safety for the chain comes from OUTSIDE the proof system: the
prover refuses out-of-range amounts before any bytes exist, and
norm-checked balance forces exact conservation (inflation via
over-range/negative/overflow vectors is dead up to SIS) — see the
Path-A acceptance memo (`docs/range-acceptance.md`) and O-RANGE in
`0l0_chain/rmixed.md`.

## Demonstrated gaps (with exhibiting tests, not just prose)

1. **Extraction, O1 closed / O2 scoped** (`docs/extraction.md` §5 +
   `docs/whitepaper.md` §4/§6): the inverse-norm tail dissolved on
   analysis — the extractor verifies directly on exactly-recovered
   material, so no tail bound is needed; invertibility itself is measured
   (0/200). Closed-form reduction constants explicitly out of scope.
2. **Hiding: statistical leg now PERFECT-conditional, computational leg
   under estimator review** — accepted responses are exactly uniform on
   `[-B,B]^640` (χ²-exhibited, `accepted_response_uniform_chi2`); the
   former `v` wire value was REMOVED after variance analysis showed it
   encoded `‖cw‖₂`, and v8 removed the remaining `u` scalar after
   least-squares recovered 640/640 witness coordinates from 1000 proofs
   (SR-2 — the joint `(z,u)` distribution was witness-dependent).
   Remaining: mask/ternary-secret legs sit in the unique-SVP regime
   (good for binding, easy direction for hiding — see SR-3 and
   `docs/lattice-estimator-brief.md`); Sage `lattice-estimator`
   confirmation pending before any confidentiality claim.
3. **Parameter strength**: Core-SVP reimplementation (closed-form δ(β)),
   not BKZ simulation; module-lattice (slot-wise) attack surface for the
   splitting-friendly `q` unreviewed. Follow-up specified in the memo.
4. **Side channels**: timing discipline documented-effort only (timing
   harness is Build C); microarch oracles accepted.

## Explicitly out of scope (not gaps — never claimed)

General circuits/VM, recursion, proof aggregation, sub-900 B proofs,
post-quantum reduction proofs, external audit, formal methods, `no_std`
hardware targets beyond build-checks, CVE process.
