# Lattice Margin Memo (v3 — Phase 1.2 hardened set)

Measured 2026-10-10 via `tools/param_search.py` (interim authority:
primal δ-inversion + dual + slot-wise + size/rate/grind search) and
cross-checked by `tools/svp_estimate.py` (closed-form + BKZ-tour simulator,
ratio ≤1.03):

```
SIS lattice: dim=640 log2(det)=17280.0 GH=821609926
response-level kernel   B=656337   beta=640 (floor)  classical 2^186.9  quantum 2^169.6
mask recovery           B=328877   beta=640 (floor)  classical 2^186.9  quantum 2^169.6
ternary witness         B=25       beta=640 (floor)  classical 2^186.9  quantum 2^169.6
```

Gap table (GH over planted upper bound — the comparable figure):

| Leg | Gap | Regime |
|---|---|---|
| Binding (kernel, `B = 2·RESP·√n`) | `2^10.3` | unique (below full-dim BKZ reach) |
| Hiding (mask, `B = S·√n`) | `2^11.3` | unique |
| Witness (ternary) | `2^24.6` | unique, very deep |
| Slot-wise (per-slot BDD, typical projection) | silent | no δ-inversion success anywhere; exact SVP finds only random kernel vectors |

## Reading these numbers honestly

- **Both v2-weak legs are now in the unique-SVP regime.** The v2 margin
  (`2^38–2^42` mask) is closed by construction (`N/M = 9/10` ratio, not
  bigger secrets — bigger secrets would have made knapsack recovery
  EASIER, the v2 analysis trap documented in `docs/phase1.md`).
- **"Floor" figures (`2^186.9`) are resolution caps, not claims** (same
  labeling discipline as the v2 memo's ternary leg). The comparable
  strength statement is the gap column: both production legs sit at
  `2^10+` below GH at dims 576–640 — the shape lattice-estimator must
  confirm (spec in `docs/phase1.md` §1.1; Sage unavailable on this PC).
- **Hiding is now computational-first by design.** The joint union bound
  went vacuous (`0.64`) when masks shrank; statistical hiding rests on
  exact conditional uniformity of accepted responses (window containment,
  exhibited) + abort locality. The `(t1, u)` signal is answered by the
  mask leg above — no longer marginal. See `tools/renyi.py` (v3 verdict)
  and `docs/reduction.md` O3–O5.
- **Forgery is grind-plus-unique-SVP defense in depth:** `≈2^-85` ROM
  transcript grinding at TAU=1 (v4 cutover; was `2^-170`) × per-attempt
  kernel BDD at gap `2^10.3`.

## What would change the verdict

- Sage `lattice-estimator` run (primal/dual BKZ-simulated, module-embedding
  included) confirming `β ≥ 380` on both legs — the Phase 1 gate input.
- Any parameter change re-runs `tools/param_search.py` (it aborts nothing
  by design — it SEARCHES; `svp_estimate.py` keeps the drift guard).
