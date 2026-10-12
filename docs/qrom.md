# `0l0` QROM Soundness Note (Phase 1.3 — analysis, not a proof)

Status: prototype analysis for the auditor. The deployed claim "post-quantum
soundness" is NOT established here; this note quantifies exactly what is
missing and the concrete loss formula the audit must evaluate.

## 1. What holds in the ROM

Per-round challenge space: sparse ternary weight-26 over 64 slots,
`|C| = C(64,26)·2^26 ≈ 2^85.1`. One round (TAU=1, v4 cutover):
grinding bound `≈ 2^-85.1` (pinned by `grinding_space_floor`, exhibited by
the 20k-trial grinding game at 0 accepts and the 10,120-bitflip sweep).
v7 additionally binds `H(t1)` (recomputed): per-attempt forgery faces a
256-bit digest fixed point on top of the forking term (see
`0l0_chain/v7-digests.md`).
Fiat-Shamir is applied to a 2-round public-coin protocol with
commit-then-challenge structure and transcript-bound commitments.

## 2. QROM loss (DFMS19 / LZ19 style)

For Fiat-Shamir in the QROM, the standard reduction loses a factor
quadratic in the number of random-oracle queries `q_H` (Don–Fehr–Majenz–
Schaffner; Liu–Zhandry): informally,

    ε_QROM ≤ O(q_H^2 · ε_ROM^{1/2}}-ish)   [protocol-dependent constants]

Concretely for multi-round FS (e.g. DFMS19 Thm: soundness error
`≈ q_H^2 · γ / |C|`-type terms per round, with γ the protocol's
round-by-round soundness): with `|C| ≈ 2^85.1` per round and a
`q_H ≈ 2^60` quantum adversary, the per-round term is
`≈ 2^120 · 2^-85.1 = 2^34.9 ≫ 1` — i.e. **the current challenge space
does NOT survive the generic QROM reduction.** This is expected: the ROM
grind bound (`2^-85` at TAU=1) is a heuristic argument against quantum attackers
only if lifting losses are accounted for, and they are not.

## 3. Honest consequences

1. The `≈2^-85` figure is a ROM/classical-grinding number. Against a
   quantum adversary the proven bound is vacuous with current parameters.
2. Closing it requires either (a) larger challenge space per round
   (parameter change — Phase 1.2, blocked on `R_chain`), or (b) a
   tight QROM proof exploiting special structure (straight-line
   extractability does not hold for this protocol; not available), or
   (c) accepting heuristic PQ soundness with this analysis published
   (a deployment decision, not a cryptographer's sign-off).
3. The packing leg closes via rewinding extraction (`docs/extraction.md`),
   which is inherently non-quantum (rewinding a quantum adversary needs
   state-restoration techniques with further loss — another open item for
   the auditor, listed as O4 in `docs/reduction.md`).

## 4. What the auditor must do (Phase 1 gate input)

- Confirm or replace the loss formula for the exact 2-round protocol.
- Derive minimum `|C|` (weight, rounds) for `ε_Q ≤ 2^-128` at `q_H = 2^60`.
- Rule on whether rewinding-based packing extraction is PQ-admissible or
   must become a verifier equation in `R_chain`.
