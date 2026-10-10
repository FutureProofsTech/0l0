# Is the Post-Quantum Claim Real? (2026-10-10, honest verdict)

Short answer: **the foundation is real, the proof is incomplete.**
Label: **PQ-heuristic (believed-PQ, unproven)** — the same position
Dilithium held for years before standardization. Not NIST-grade, not fake.

## What is genuinely PQ today

1. **Zero quantum-vulnerable components.** No RSA, no ECC, no pairings
   anywhere — not in the proofs, not in the hash, not in the addresses,
   not in the transcripts. A quantum computer running Shor's algorithm
   breaks Zcash and Monero COMPLETELY (both rest on discrete logs) and
   does nothing to any component of this system. This single fact already
   separates us categorically from every deployed private chain.
2. **Right hardness family.** Binding/hiding rest on module-SIS/LWE-shaped
   problems — the same bet NIST made standardizing ML-DSA and ML-KEM. No
   known quantum algorithm solves these; 30 years of cryptanalysis (incl.
   sustained quantum cryptanalysis effort) hasn't produced one.
3. **Quantum cost models in the estimates.** Every leg was evaluated with
   quantum sieving costs (`2^0.265β`), not classical-only math. The gaps
   (`2^10.3` bind / `2^11.3` hide / `2^24.6` witness) are measured against
   the Gaussian heuristic under those models.
4. **256-bit hash.** BLAKE3-256 ⇒ ~128-bit PQ via Grover — standard,
   uncontroversial, vector-pinned (plus reference-binary cross-check).
5. **ROM grinding bound** (`2^-85` at TAU=1, v4 cutover — was `2^-170`):
   the QROM analysis (`docs/qrom.md`) was already vacuous under generic
   reduction at `2^-170`; the cutover does not change that verdict, only
   the classical-grinding figure (still infeasible at ~2^85 work).

## What is NOT yet real (the gaps, owned)

| # | Gap | Why it matters | Status |
|---|---|---|---|
| 1 | Fiat-Shamir in ROM only | Generic QROM lift is vacuous at our challenge size (`2^34.9 ≫ 1`, `docs/qrom.md`) — a quantum attacker querying in superposition is outside the proven bound | heuristic, like early Dilithium |
| 2 | Classical rewinding extraction | Quantum rewinding needs Watrous/Unruh techniques with loss (open O4) | open |
| 3 | No Sage `lattice-estimator` run | Our numbers are closed-form Core-SVP + teaching-grade BKZ sim — the real primal/dual BKZ-with-quantum-sieving confirmation is missing | interim authority only |
| 4 | Heuristic legs, no tight reductions | No theorem of the form "break ⇒ solve MSIS with loss X", classical or quantum | scoped, auditor work |
| 5 | Young analysis surface | Splitting-friendly `q`, LaBRADOR-family youth, no external review — a *classical* break moots PQ first | accepted risk |

## The honest comparison

- vs Zcash/Monero: **categorically ahead** — they are dead on quantum
  arrival (Shor breaks every credential); we have no such component.
- vs Dilithium/Falcon (NIST): **behind** — reductions + estimator +
  review + years. That package is what "real PQ" means at full strength,
  and we hold roughly one of its four parts (the right problems).
- vs MatRiCT/MatRiCT+ (academic PQ-private): **comparable claims, better
  evidence** — same heuristic tier, but our margins are measured deeper
  and published with the gaps attached.

## What makes it fully real (in order)

1. Sage estimator confirmation with quantum sieving at our exact dims
   (spec ready, `docs/phase1.md` §1.1) — converts gaps into confirmed β.
2. Auditor ruling on QROM adequacy (challenge space vs `q_H = 2^60`).
3. Quantum-rewinding treatment for packing extraction (O4).
4. Independent review + time without attacks.
5. `R_mixed` inherits all of the above (its instances need their own runs).

Until then, every PQ sentence in this repo must carry the heuristic
qualifier — as they currently do. The day we drop it without items 1–4
is the day we start lying.
