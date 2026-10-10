# 0l0 Phase 0: Define the Target (DRAFT — gate NOT passed)

Plan: `0l0-hardening-plan.md`. Speed rule: no change may regress verifier
p50 / prover p50 by more than 10% vs the §4 baseline (CI check required
before any Phase 1 code lands).

## 0.1 Target statement vs `R*` coverage — VERDICT: DOES NOT COVER, STOP

### Proposed chain statement `S_chain` (confidential-transfer template)

Public: commitments `C_in[i]`, `C_out[j]`, nullifiers `N[i]`, Merkle root
`Rt`, chain id `cid`, tx body `tx`.
Witness: amounts `a_in[i]`, `a_out[j]`, keys `sk[i]`, membership paths.
Prove ALL of:

1. **Balance:** `Σ a_in = Σ a_out` (no inflation), amounts in `[0, 2^64)`.
2. **Ownership:** `N[i] = PRF(sk[i], …)` well-formed; `sk` authorizes spend.
3. **Membership:** each spent coin is in the set rooted at `Rt` (inclusion
   path verifies); spent `N` never reused (double-spend tag).
4. **Binding:** proof bound to `(cid, tx, params)` — cross-chain replay
   impossible, tx malleation invalidates.

### What `R*` proves (frozen, `docs/spec.md`)

Knowledge of ternary `w ∈ R_q^8` with `A·w = y`, `‖w‖∞ ≤ 1`,
`‖w‖₂ ≤ 64`, `⟨w,w⟩ = t`. One linear opening + one norm claim. Nothing else.

### Coverage matrix

| `S_chain` requirement | In `R*`? | Evidence |
|---|---|---|
| Hidden-amount range (`[0,2^64)`) | NO | ternary `{-1,0,1}` ≠ amount range; no bit-decomposition gadget |
| Balance conservation (Σin = Σout) | NO | single `A·w = y`, no multi-commitment equation |
| Ownership / spend authorization | NO | no key relation, no signature, no PRF |
| Nullifier / double-spend tag | NO | deterministic serial absent; salts are caller-rotated, not derived |
| Set membership (Merkle path) | NO | no hash-path gadget in relation |
| Context binding (`cid`, `tx`) | NO | transcript binds `(A,y,t,params,version)` only (`threat-model.md` §What v0.1 enforces) |
| Non-malleable tx id | NO | malleability audit is Phase 3.4, not done |

**Per the plan ("if not, stop and redesign the relation first"):
Phase 1 MUST NOT start on `R*` for chain use.** At best `R*` is a
short-preimage gadget inside a future larger relation. Decision required
from owner: (a) confirm/correct `S_chain` above, (b) authorize relation
redesign before any Phase 1 parameter work (re-estimating params for the
wrong relation is wasted effort).

## 0.2 Blockchain threat model (DRAFT)

Prototype model (`docs/threat-model.md`) covers proof-level forgery only.
Chain-level additions required by the plan:

1. **Forged proof → inflation/theft.** Attack: valid-looking proof for
   unbalanced amounts, or `y/t` substitution. Current: linear forgery
   grind-bound `≈2^-130` (ROM only, `docs/spec.md` §4); MSIS leg heuristic
   (splitting-friendly `q` slot-wise surface unreviewed,
   `docs/negative-results.md` §3); QROM loss undocumented. AND relation
   mismatch (§0.1) means even perfect `R*` soundness would not stop
   inflation — the balance equation is simply absent.
2. **Privacy break.** Attack: link spends, recover amounts. Current:
   statistical leg exact-conditional (χ²-pinned) BUT computational leg
   Core-SVP `2^38–2^42` = MARGINAL (`docs/lattice-margin.md`); salt reuse
   breaks hiding and salts are caller-managed (hedged `XOF(w‖salt‖OS)`
   is Phase 1.6, not done); no network/metadata analysis. Target NOT met.
3. **DoS.** Attack: cheap-to-make, expensive-to-reject proofs; mempool
   flooding. Current: fixed `4577 B` wire helps; verifier fast (§4); but
   invalid-vs-valid cost ratio unmeasured (Phase 3.3 test absent), no size/
   rate policy defined. Open.
4. **Consensus split.** Attack: two honest nodes disagree on accept/reject.
   Current: single consensus-grade implementation (Python `tools/model.py`
   is a test oracle, not a second node impl); determinism measured on
   x86_64 only (wasm/thumbv7em build-checked, never differentially tested);
   no big-endian, no cross-arch corpus. Split risk HIGH.
5. **Replay across chains.** Attack: proof valid on chain B replays on
   chain A. Current: **replayable by construction** — `cid` is not in the
   transcript (Phase 1.7 absent). This alone blocks any multi-chain use.

## 0.3 Security targets vs measured (gap table)

Targets (plan): ≥128-bit classical AND ≈100-bit quantum (Core-SVP) for
binding (MSIS) and hiding (MLWE); soundness error ≤ `2^-128`.

| Target leg | Measured | Verdict |
|---|---|---|
| Soundness error ≤ `2^-128` | grind `≈2^-130` over 2 rounds, **ROM only** | NUMERICALLY MET / PQ-UNPROVEN (QROM loss open, Phase 1.3) |
| Binding (MSIS) ≥128c / ≈100q | ternary-witness below estimator floor; response-kernel `2^27–2^30`; forgery argued via grind, not MSIS reduction; module-lattice surface unreviewed | NOT MET as lattice claim |
| Hiding (MLWE) ≥128c / ≈100q | mask Core-SVP `2^38–2^42`, joint TV `< 2^-4` MARGINAL | NOT MET (short ≈60 bits) |
| Hash/PRF | BLAKE3 11/11 KATs; XOF cascade non-standard (documented deviation) | PARTIAL (functionally exact, non-standard XOF) |

## 0.4 Frozen performance baseline (reference for the 10% rule)

- Hardware: Intel Core i5-14400F, 16 CPUs, 31 GB RAM,
  `Linux 7.2.9-200.fc44.x86_64` (CPU scaling governor observed at 32%
  during run — rerun pinned for CI reference).
- Toolchain: `rustc 1.99.0 (b940084d7 2026-09-28)`,
  `cargo 1.99.0`, profile release (`opt-level=3, lto, codegen-units=1`,
  `panic=abort`), commit `acb9156`.
- Command: `cargo run --release --example bench` (n=200 prove/verify).
- Frozen numbers (ns):
  - `prove: min=143760 p50=188316 p99=354140 max=465314`
  - `verifier: min=80955 p50=81562 p99=110215 max=119912`
  - `proof_bytes = 4577` (`commit=1024 response=2048 quad=288 chal=64`)
  - `mul/small: naive p50=6907 / nwc p50=4394`;
    `mul/max: naive p50=8500 / nwc p50=5413`
  - `hash/0 p50=228 … hash/32768 p50=57039`
  - `size_of: Proof=4577 MatrixA=8192 Poly=256 Transcript=32`
- Budgets (+10%): verifier p50 ≤ **89718 ns (~89.7 µs)**;
  prover p50 ≤ **207148 ns (~207 µs)**. Prior README values
  (184/80 µs) are superseded by this run; variance is machine-load
  (governor), which is why CI must pin hardware/governor.

## Gate status

- [x] Baseline frozen (§0.4, this machine — CI pinning still to do)
- [x] Targets written, gaps measured (§0.3)
- [x] Threat model drafted (§0.2 — prototype doc NOT yet extended)
- [x] **Statement signed off — owner 2026-10-10: confidential transfer
  (`S_chain` as written above).**
- [x] **Path decided — owner 2026-10-10: redesign relation.** `R*`
  retained as a short-preimage gadget; Phase 1 parameter estimation
  stays blocked until the larger relation is drafted.
- [ ] **GATE: still OPEN — exit work now:**
  1. Draft `R_chain` (range + balance + nullifier/PRF + membership +
     `cid`/`tx` binding gadgets) with a proving strategy per gadget.
  2. Extend `docs/threat-model.md` with §0.2 chain-level content.
  3. Pin CI baseline (hardware/governor, `+10%` budgets §0.4).
