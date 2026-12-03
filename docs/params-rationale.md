# `0l0` Params Rationale (v3 — Phase 1.2 hardened set)

## Ring `(D=64, Q=1073750017)` — unchanged

- `D = 64`: kept (no NTT rewrite needed; `Q ≡ 1 (mod 8192)` would support up
  to `D = 4096`, but the search showed `D = 64` already reaches the targets
  within the 10 KB envelope).
- `Q = 1073750017 = 2^30 + 2^13 + 1`: unchanged (prime, `u32`, NTT-friendly).

## Matrix shape `(N_ROWS=9, M_COLS=10)` — the security lever

- Old `4×8` (`m/n = 0.5`) left mask recovery at `2^38–2^42` (prototype
  marginal). The gap identity `gap = q^(N/M)/(2·S·√17)` (GH over planted
  norm, `n` cancels) shows the ONLY structural lever is the `N/M` ratio:
  new `9×10` (`m/n = 0.9`) puts both lattice legs below full-dim BKZ reach
  (unique-SVP regime, gaps `2^10.3` bind / `2^11.3` hide).
- Square matrices (`N = M`) are FORBIDDEN even though they maximize the
  ratio: a square random `A` is invertible w.h.p., and then mask recovery
  is Gaussian elimination, not lattices — hiding would be exactly zero.
  `N < M` is a hard constraint (`tools/param_search.py` enforces it).
- Dual attacks are vacuous (`m < n` ⇒ trivial left kernel); slot-wise
  analysis (O3): per-slot δ-inversion fails everywhere (alarm would print
  `SLOT ALARM`), per-slot exact SVP finds only random kernel vectors
  (useless for planted recovery or forgery — see `docs/reduction.md`).

## Bounds `(S=13000, RESP=12972, slack=28)` and weight `(26)`

- `S = 13000` balances the gap/rate frontier: bind gap `2^10.3` with
  acceptance `≈ 0.252` (`M ≈ 3.97`). Smaller `S` widens gaps but drops the
  rate below usability; larger `S` closes gaps toward the v2 marginal zone.
- Slack `28` covers `‖c⋆w‖_∞ ≤ 26` (theorem) with margin 2; it is the
  window-containment premise for exact conditional uniformity.
- 15-bit packing: `2·12972+1 = 25945 < 2^15`; `640·15 = 9600` bits exact.
- Weight `26`: `C(64,26)·2^26 ≈ 2^85.1`/round → `≈2^-85` ROM at TAU=1
  (v4 cutover; the old `2^-170` two-round figure is gone — 85-bit ROM
  soundness is the owner-accepted level, below the former `2^-128`
  target; QROM stays heuristic — `docs/qrom.md`).

### D6' soundness target (decision input — decided in Stage 2, not here)

Challenge-space ceiling for `D = 64` (recomputed `log2(C(64,w)·2^w)`):

| weight | bits/round | TAU=1 | TAU=2 |
|---|---|---|---|
| 26 (current) | 85.1 | `2^-85` | `2^-170` |
| 40 | 97.8 | `2^-98` | `2^-196` |
| 44 | 98.1 (max) | `2^-98` | `2^-196` |
| 48 | 96.8 | `2^-97` | `2^-194` |

Costs of moving (measure each in the bench harness before deciding):
slack `MASK − RESP` must grow to `≥` weight (44 needs `≥ 44` vs 28
today — acceptance rate falls, retries rise); `TAU = 2` doubles proof
bytes (`≈ 2497 B` R*) and verify time; both change the lattice margins
and the capacity table. Plan recommendation (owner to sign with the
estimator report): weight `≈ 44` with `TAU = 2` for mainnet; at minimum
the weight increase for Testnet-1. Do NOT decide before SR-3 — new
dimensions change all costs.

## Budget (`1265 B`, was `1273 B` at v7, `3545 B` at v4/v6, `7361 B` at v3)

- One round `H(t1)` digest (32 B) `‖ z (1200 B)` + challenge block 32
  (salt) + 1 version byte = `1265 B` (compile-time asserted; v8 deleted
  the 8 B `u/v` packing block — SR-2 joint-distribution leak, D16; v7
  deleted the 2304 B `t1` sections — verifier recomputes, see
  `0l0_chain/v7-digests.md`; the wire is exact).
- Cost of the trade: none on rate (per-round acceptance unchanged);
  soundness `2^-170 → 2^-85` ROM (owner decision, recorded in
  `docs/extraction.md` section 4). v3 timings kept below for history:
  prover p50 `≈ 412 µs`, verifier p50 `≈ 162 µs`.

## What changed from v2 (cutover list)

`N_ROWS 4→9`, `M_COLS 8→10`, `MASK 65536→13000`, `RESP 65472→12972`,
`CHAL_WEIGHT 16→26`, `PROOF_VERSION 2→3`, wire `4577→7361 B`, transcript
domains `v0.1/v0.2→v0.3`, NUMS seed `…/v1→…/v3`, XOF cascade → official
seek mode, transcript absorb cap `2048→4096 B`, acceptance `0.606→0.252`.
Nothing else moved (same ring, same relation, same protocol shape).
