# `0l0` Reduction Story (Phase 1.4 — O1/O2 status + new opens)

## Closed / scoped (unchanged from `docs/negative-results.md`)

- **O1 (inverse-norm tail): CLOSED by analysis.** The extractor verifies
  directly on exactly-recovered material; no tail bound is needed
  (`docs/extraction.md` §5). Invertibility measured (0/200 failures).
- **O2 (closed-form reduction constants): OUT OF SCOPE by decision.**
  No MSIS/LWE reduction with concrete constants is claimed; binding is
  argued via grind bound + heuristic SIS, hiding is measured marginal.
  A full reduction is auditor work against `R_chain`, not `R*`.

## New open items (Phase 1 analysis)

- **O3 (module-lattice surface): OPEN.** `q = 2^30+2^13+1` splits in a way
  friendly to slot-wise attacks; the Core-SVP script treats the full
  module lattice only. The `lattice-estimator` run (Sage, unavailable in
  this environment — re-estimation spec in `docs/phase1.md` §1.1) must
  evaluate subfield/slot-wise BKZ costs. No code change can close this;
  it may force a new `q` in Phase 1.2.
- **O4 (quantum rewinding for packing extraction): OPEN.** See
  `docs/qrom.md` §3.3: the tiny-model extractor rewinds classically.
  Either `R_chain` gets a verifier-checkable packing equation or the
  auditor accepts quantum rewinding loss. Design decision, pre-Phase-2.
- **O5 (XOF cascade vs BLAKE3 seek mode): DOCUMENTED DEVIATION, OPEN for
  review.** `hash(input‖tag‖LE64 ctr)` is assumed PRF; proof in the
  standard model would need indifferentiability-style argument. The
  auditor should either bless the cascade or require migrating XOF to the
  official seek-mode construction (wire-compatible change: only squeeze
  bytes differ — but it INVALIDATES all KATs/vectors, so decide early).

## What "complete" means for the Phase 1 gate

The gate requires "parameters and proofs reviewed in writing by at least
one independent cryptographer." This document plus `docs/qrom.md` is the
review INPUT: the honest position is heuristic PQ security with the above
opens, and the review must either accept that framing for testnet scope
or demand the parameter redesign (Phase 1.2) first.
