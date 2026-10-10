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
- Weight `26`: `C(64,26)·2^26 ≈ 2^85.1`/round → `≈2^-170` ROM over two
  rounds (35+ bits of margin over the `2^-128` target; QROM stays heuristic
  — `docs/qrom.md`).

## Budget (`7361 B` of `2048..10240`)

- Per round `t1 (2304 B) ‖ z (1200 B)` ×2 + packing block 288 + challenge
  block 64 + 1 version byte = `7361 B` (compile-time asserted). 2.9 KB of
  headroom remains under the 10 KB envelope for `R_chain` growth.
- Cost of the trade (re-baselined, not a regression): prover p50
  `≈ 412 µs` (was 188), verifier p50 `≈ 162 µs` (was 82) — the verifier
  margin the plan told us to spend.

## What changed from v2 (cutover list)

`N_ROWS 4→9`, `M_COLS 8→10`, `MASK 65536→13000`, `RESP 65472→12972`,
`CHAL_WEIGHT 16→26`, `PROOF_VERSION 2→3`, wire `4577→7361 B`, transcript
domains `v0.1/v0.2→v0.3`, NUMS seed `…/v1→…/v3`, XOF cascade → official
seek mode, transcript absorb cap `2048→4096 B`, acceptance `0.606→0.252`.
Nothing else moved (same ring, same relation, same protocol shape).
