# Lattice-Estimator Brief (WS1.1 — input spec for the external Sage run)

Status: PREP (Stage 2 gate input per `0l0-security-and-testnet-plan-v2.md`).
Date: 2026-10-12.

No Sage available on this machine — this file specifies EXACTLY what the
auditor runs, so the report (`docs/lattice-estimator-report.md`) is
reproducible. Our in-house reference (`tools/lattice.py`, closed-form
Core-SVP + teaching-grade BKZ sim — interim authority ONLY, see
`docs/pq-status.md` gap #3) currently reports:

```
bind     B=656337 unique-floor gap=2^10.3
hide     B=328877 unique-floor gap=2^11.3
witness  B=25     unique-floor gap=2^25.0
```

(`beta=None` = below full-dimensional BKZ reach = unique-regime floor;
good for binding, easy direction for hiding — see SR-3.)

## Legs to estimate (all with hybrid + combinatorial ternary-secret attacks and sub-dimension optimization)

| # | Leg | Shape | Secret | Norm |
|---|---|---|---|---|
| 1 | witness `A·w = y` | n=576, m=640 (`N_ROWS=9`, `M_COLS=10`, `D=64`) | ternary | `‖w‖₂ ≈ 20.7` |
| 2 | mask `A·r = t1` | n=576, m=640 | uniform `±13000` | `‖r‖₂ ≈ 1.9·10^5` |
| 3 | nullifier `A_n·sk = N` | n=192, m=256 (3×4) | ternary | `‖sk‖₂ ≈ 13.1` |
| 4 | address `A_p·sk = pk` | n=192, m=256 (3×4) | ternary | `‖sk‖₂ ≈ 13.1` |
| 5 | mixed-in mask/kernel | n=1600, m=1536 (see `0l0_chain/rmixed.md` §Security legs) | per-block bounds | (see doc) |
| 6 | mixed-out mask/kernel | n=1344, m=1152 | per-block bounds | (see doc) |

Ring: `R_q = Z_q[X]/(X^64+1)`, `q = 1073750017` (prime, `q ≡ 1 mod 128` —
flag the module-lattice/splitting surface for the splitting-friendly `q`,
WS1.6). Matrices are NUMS XOF-derived (seed strings in `src/commit.rs`,
`sq-chain/src/keys.rs`, `sq-chain/src/nullifier.rs`, `sq-chain/src/commitments.rs`).

## Required outputs per leg

- Classical + quantum (sieving `2^0.265β`) BKZ block sizes, primal and
  dual; best hybrid/combinatorial attack cost on the ternary secrets;
  optimal sub-dimension.
- Explicit verdict vs the target table below (PASS/FAIL per property).

## Target table (WS1.2 — owner to sign)

| Property | Classical target | Quantum target |
|---|---|---|
| binding (equivocation resistance) | TBD (owner) | TBD |
| hiding (amount/key confidentiality) | TBD (owner) | TBD |
| key recovery (spend keys from `pk`/`N`) | TBD (owner) | TBD |
| soundness (forgery) | `2^-85.1` ROM measured (owner-accepted 2026-10-10; quantum erosion open — see `docs/qrom.md`) | TBD |

Parameter freeze (WS1.7, next wire version) happens ONLY after this
report passes against signed targets. If hiding misses its target, the
architecture decision (D15) is: keep the small binding commitment and
add a separate noise-based (MLWE-style) hiding component, or regrow
dimensions per the estimator's cost model.

Owner: ________________  Date: __________
