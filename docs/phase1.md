# 0l0 Phase 1 Log (COMPLETE in-tree — gate needs external review)

Local only (owner order: no pushes). Commit: v3 cutover + all items below.

## 1.1 Re-estimation — interim authority built, Sage run specified

`sage`/`lattice-estimator` absent on this PC: built `tools/param_search.py`
as interim authority (primal δ-inversion + dual-knapsack + slot-wise
δ-inversion with alarm + size/rate/grind model) and kept
`tools/svp_estimate.py` as the closed-form cross-check (drift guard fired
correctly on v2 params, updated to v3). v3 legs confirmed at estimator
floor by both (`GH ≈ 8.2e8`, all targets below it; BKZ-tour sim ratio
≤1.03). Auditor spec (Sage run): MSIS `(d=640, q≈2^30)` kernel norm
`656337`; knapsack mask `(n=640, S=13000)`; slot-wise `(M=10, N=9)` per
slot; dual (expected vacuous); confirm `β ≥ 380` both legs.

## 1.2 New parameters — IMPLEMENTED (v3 cutover, BREAKING)

Search result (only qualifying family with `N<M` strict, gaps `≥2^10`,
rate `≥0.25`, grind `≥2^-160`, `≤10240 B`):
`D=64, N=9, M=10, S=13000, RESP=12972, w=26, TAU=2` → `7361 B`,
grind `≈2^-170` ROM, gaps `2^10.3` bind / `2^11.3` hide / `2^24.6` witness,
slot-wise silent, rate `0.252 (M≈3.97)`.
Key analysis findings: gap identity `q^(N/M)/(2·S·√17)` (`n` cancels —
ratio is the only lever); square matrices FORBIDDEN (invertible `A`
reduces hiding to linear algebra); bigger secrets EASE knapsack recovery
(the v2 trap: `S` went DOWN `65536→13000` while security went UP).
Cost (re-baselined 2026-10-10, i5-14400F, rustc 1.99.0): prover p50
`456 µs`, verifier p50 `183 µs`, budgets +10% (`502/201 µs`).

## 1.3 QROM — analysis written (`docs/qrom.md`)

ROM grind margin `1.6→42` bits (`2^-130→2^-170`); generic QROM reduction
still heuristic (documented, Dilithium-shaped position). O4 recorded.

## 1.4 Reduction story — written (`docs/reduction.md`)

O1 closed, O2 scoped; O3 analyzed-interim (slot alarm silent);
O4 open (needs `R_chain` decision); O5 CLOSED (seek-mode XOF, vector-pinned).

## 1.5 NUMS matrix — IMPLEMENTED (v3 seed)

`commit::NUMS_SEED_STRING = b"0l0/R*/matrix/v3/nothing-up-my-sleeve"`,
recompute test green; deployments MUST use `nums_matrix()`.

## 1.6 Hedged salts — IMPLEMENTED (unchanged semantics, larger flat)

`prove_hedged*`: `XOF(witness‖salt‖entropy)` over the 2624 B v3 flat;
wire unchanged (legacy verify accepts); reuse-hazard exhibit kept.

## 1.7 Context binding — IMPLEMENTED (v0.3 domains)

`prove_ctx*`/`verify_ctx` under `sq-pq/v0.3/R*-ctx`; legacy↔ctx never
cross-verify (tested); oversize ctx fails closed (2048 policy kept,
transcript cap raised to 4096 for the 2304 B `y`/`t1` absorbs).

## Verification (this machine)

- `cargo test`: **84/84 dev AND `--release`** (37 lib incl. XOF KATs +
  NUMS, 14 brutal incl. 58,888-sweep, 7 p1_ctx_hedge, rest green).
- `cargo clippy --all-targets`: clean (`deny(warnings)`; 3 audited
  `large_stack_arrays` allows for the 23 KB `no_std` frames).
- `cargo fmt --check`: clean. `no_std` + thumbv7em + wasm32 builds green.
- `model_diff`: **2/2 byte-identical** (new XOF + new params both sides) +
  13/13 adversarial agreement (v3 layout positions).
- `cargo-fuzz verify_parse`: 9.0 M runs, 0 crashes (v3).
- Miri full lib: 37 tests running at log time (v0.3.0 was 35/35 green).
- `tools/renyi.py`: v3 verdict (union vacuous → conditional+abort+computational).
- Papers rebuilt with v3 numbers + fresh test vectors (`pdflatex`).

## Gate status

- [x] 1.1 interim + spec, [x] 1.2 params, [x] 1.3 QROM, [x] 1.4 reduction,
  [x] 1.5 NUMS, [x] 1.6 hedge, [x] 1.7 context binding
- [ ] **GATE: OPEN — needs `R_chain` draft + Sage confirmation +
  independent cryptographer review (cannot be closed in-tree).**
