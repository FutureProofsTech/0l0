# 0l0 Phase 1 Log (IN PROGRESS — local only, no push per owner)

## 1.1 Re-estimation — estimator unavailable, methodology recorded

`sage` and the `lattice-estimator` Python module are absent from this
machine, so no BKZ-simulation run was possible. Re-ran the in-tree
closed-form Core-SVP script (`tools/svp_estimate.py`, self-validating,
BKZ-tour cross-check ratio ≤1.03):

- response-kernel: classical `2^30.4` / quantum `2^27.6`
- mask recovery: classical `2^42.3` / quantum `2^38.4`
- ternary witness: below estimator floor (not a strength claim)

Verdict vs targets (128c/100q): binding NOT met as lattice claim,
hiding NOT met (~60 bits short). Confirms `docs/phase0.md` §0.3.

**Auditor re-estimation spec** (run under Sage + `lattice-estimator`):
MSIS instance — rank `d=256` (4 rows × 64), `q≈2^30`, norm bound from
`RESP_BOUND=65472` responses; MLWE instance — `n=512` ternary-secret
samples, uniform noise `[-65536,65636]`; plus slot-wise (modular-factor)
BKZ costs for the splitting-friendly `q` (open O3, `docs/reduction.md`).
Until `R_chain` is drafted, re-estimation applies to `R*` only.

## 1.2 New parameters — BLOCKED on `R_chain` (owner-confirmed path)

No parameter change made: estimating for the wrong relation is wasted
effort per Phase 0 gate. Placeholder envelope for `R_chain` design:
proof ≤10 KB, verifier p50 ≤89.7 µs (spend the margin on security).

## 1.3 QROM — analysis written (`docs/qrom.md`)

Generic DFMS/LZ reduction is vacuous at `|C|≈2^64.8`/round for
`q_H≈2^60`: the `≈2^-130` figure stays ROM-only. Auditor must derive
minimum challenge space for `ε_Q ≤ 2^-128` (likely forces Phase 1.2
rounds/weight growth) and rule on quantum rewinding (O4).

## 1.4 Reduction story — written (`docs/reduction.md`)

O1 closed, O2 scoped-out by decision; new opens O3 (slot-wise surface),
O4 (quantum rewinding), O5 (XOF cascade vs seek mode — decide early,
wire-affecting).

## 1.5 NUMS matrix — IMPLEMENTED

`commit::NUMS_SEED_STRING = b"0l0/R*/matrix/v1/nothing-up-my-sleeve"`,
`commit::nums_matrix()` = `derive_matrix(hash(string))`; test
`nums_matrix_recomputes_from_public_string` (recompute + reduced +
differs-from-test-seeds). Deployments MUST use it (threat-model item 7).

## 1.6 Hedged salts — IMPLEMENTED

`prove_hedged` / `prove_ctx_hedged`: masks from
`XOF(witness ‖ salt ‖ entropy)` (`hedge_digest`, 2112 B stack input).
Prover-local: wire unchanged, verifies under legacy `verify`.
`entropy` SHOULD be fresh OS bytes per proof (caller duty until Phase 3
client spec); zeros degrade to witness+salt hedge. Tests pin: reuse
hazard exhibited (legacy same-salt ⇒ byte-identical), hedge
diversifies across witnesses, entropy rotation changes masks, both verify.

## 1.7 Context binding — IMPLEMENTED

`prove_ctx` / `verify_ctx` (+ combined `prove_ctx_hedged`) under domain
`sq-pq/v0.2/R*-ctx` with `absorb("ctx", ctx)`; `ctx` = caller-assembled
`chain_id ‖ protocol_version ‖ tx_hash` (≤2048 B, longer fails closed).
Total domain separation: ctx⇄legacy never cross-verify (tested all three
directions). Cross-chain replay now fails closed on the ctx path.
Deployments MUST use ctx entry points, never `prove`/`verify`.

## Verification (this machine, commit pending)

- `cargo test`: 83/83 dev AND 83/83 `--release` (36 lib incl. NUMS test,
  14 brutal, 7 new `p1_ctx_hedge`, rest unchanged).
- `cargo clippy --all-targets`: clean under `deny(warnings)`.
- `cargo fmt --check`: clean.
- `model_diff` green: legacy `prove`/`verify` bytes unchanged by refactor
  (`RoundInputs`/`VerifyRound` bundling is behavior-preserving).
- Bench (`n=200`): prove p50 `186131 ns` (budget ≤207148 ✓),
  verifier p50 `82457 ns` (budget ≤89718 ✓), `proof_bytes = 4577`.
  Speed rule HOLDS.

## Gate status

- [x] 1.3 QROM analysis, [x] 1.4 reduction input, [x] 1.5 NUMS,
  [x] 1.6 hedge, [x] 1.7 context binding (code + tests + budgets met)
- [ ] 1.1 estimator run (needs Sage; spec ready for auditor)
- [ ] 1.2 new parameters (blocked on `R_chain` draft — Phase 0 exit work)
- [ ] **GATE: OPEN — needs `R_chain` + independent cryptographer review.**
