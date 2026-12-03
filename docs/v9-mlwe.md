# v9 — 128-bit PQ MLWE Rebuild (frozen parameters, staged implementation)

Status: ENGINE + MIXED + TRANSFER + PATH-A RANGE + CHAIN/TX MODEL
IMPLEMENTED (2026-12-03). v8 remains the live wire; v9 production
tx/ledger/wallet wiring, the written extraction review and Sage
certification remain. Source of truth in code: `src/params_v9.rs`
(parameters), `src/v9/` (engine + mixed + transfer),
`sq-chain/src/v9.rs` (chain note/transfer/tx model).

## 1. Why v9

v8's 85-bit figure is a rewinding/knowledge-extraction bound; the
verifier's existential barrier is the 256-bit digest fixed point
(`H(Az + z_e − c y) = d`, `c` derived from `d`): **2^-256 classical,
2^-128 quantum via Grover**. That part is already 128-bit PQ.

The leg that is *not* 128-bit is **confidentiality/key recovery**:
zero-noise commitments `y = A·w` with `m_unknowns > n_equations` are
planted uSVP instances in the easy direction (large gap over GH). The
official `lattice-estimator` cannot price the `m<n` ISIS case, but it
prices square MLWE shapes directly. v9 therefore moves to square MLWE
commitments with explicit noise.

## 2. Frozen parameter set (`src/params_v9.rs`)

| Parameter | Value | Rationale |
|---|---|---|
| `q` | `33,553,537` (prime, `≡1 mod 128`) | 25-bit modulus; `17·2^20 < q` amount headroom; NTT-64 roots |
| `D` | 64 | ring unchanged |
| `N×M` | **20×20** (square) | estimator prices `m=n=1280`; commitment invertibility enforced at derivation |
| witness `w` | ternary | norm/relation as before |
| noise `e` | uniform `[-5,5]` (σ≈3.16) | LWE noise; measurable, cheap to sample |
| masks `r_w,r_e` | uniform `[-2^24,2^24]` | strong response hiding; ≈0.96 per-salt acceptance |
| response bound | `2^24 − 512` | slack covers `‖c⋆w‖∞≤26`, `‖c⋆e‖∞≤130` |
| packing | 25-bit offset-binary | `20·64·25 = 32000` bits = 4000 B per block |
| wire | version(1) + digest(32) + `z_w`(4000) + `z_e`(4000) + salt(32) = **8065 B** | `TAU = 1` (digest soundness) |
| fees | `MAX_FEE = 2^20` | sum `(8+8)·2^20 + 2^20 < q` |

Relation: `A·w + e = y`, `w` ternary/`‖w‖₂≤64`, `⟨w,w⟩=t`, `e ∈ [-5,5]^m`.

## 3. Official-estimator evidence (run locally, their code)

Shim note: `lattice-estimator` master requires Sage; a numeric-only shim
(`oo/floor/log/RR/...`, scipy `RealDistribution`) was used. All attack
formulas are the estimator's; the shim supplies only arithmetic. Rerun
with real Sage for the certification record.

| Leg | Shape | Result |
|---|---|---|
| witness/key hiding (`w` ternary, `e∈[-5,5]`) | n=m=1280 | `β=517` → **2^137 quantum**, 2^151 classical (Core-SVP) |
| mask hiding (`t1=A r_w+r_e`, both `U[-2^24,2^24]`) | n=m=1280 | primal and dual report no admissible reduction (`rop=∞`) |
| binding (`[A\|I]`, `‖Δw‖∞≤2`, `‖Δe‖∞≤10`) | n=1280, m=2560 | no admissible reduction (`β=d`) |

## 3b. Engine milestone — DONE and measured

`src/v9/` now contains a working, tested v9 engine:
ring arithmetic on the new modulus (NTT roots pinned), square-matrix
derivation with **invertibility enforced per NTT slot**, noisy
commitments, 25-bit wire packing, hedged-mask prover (all-zero entropy
refused), and verifier with digest + response bounds.

- Tests: 11 in-crate (roots/NTT/products, derivation invertibility +
  naive differential, noise range, packing edges, roundtrip, wrong
  y/t/ctx, version downgrade, tamper regions, zero-entropy/bad-witness
  refusal) + 2 integration (`tests/v9_engine.rs`: wire 8065 B,
  determinism, full byte-region mutation sweep) — all green dev+release.
- Measured (`examples/bench_v9`, release): **prove p50 ≈916 µs**,
  **verify p50 ≈485 µs**, proof 8065 B. (v8: 115/28.5 µs at 1265 B.)
- Matrix derivation is the dominant one-time cost (400 polys + slot
  invertibility); prepared contexts are the obvious next optimization.

Cross-version note: v9 proofs are a separate type/module; v8's suite
stays green in the same tree.

## 3c. Mixed milestone — DONE and measured

`src/v9/mixed.rs` implements the per-note mixed relation on the chain
NUMS matrices:

- input: `cv = A_v·rv + a·1 + e_v`,
  `cm = A_m·rm + a·1 + A_pk·pk + e_m`,
  `pk = A_p·sk + e_pk`, `n = A_n(cid)·sk + e_n`;
- output: the first two equations with public `recipient`;
- all five matrices are 20×20; every equation carries an independent
  noise block `[-5,5]`; small secret responses use the same 25-bit
  `±2^24` blocks as R*; the amount block is full-field (below);
  prepared contexts hoist the NTTs and matrix digests.

The amount response uses a **full-field uniform mask** (canonical 25-bit
words `< q`, no rejection), so the response distribution is independent
of the 20-bit amount; small secret blocks keep the bounded `±2^24`
masks/bounds. Wire: **28,361 B input / 16,297 B output** (not the
earlier ~30 KB estimate; the per-note proofs are separate). Measured release
(`examples/bench_v9_mixed`, prepared): **prove ≈672 µs input / ≈392 µs
output; verify ≈336 µs / ≈193 µs**. Tests: 2 in-crate mixed + 8 transfer in `sq-pq`,
plus 21 `sq-pq-core` tests (18 engine/proof + 3 proptest), and 4 integration
(`tests/v9_mixed.rs`: wire pins, determinism, entropy, statement/matrix
binding, witness-class refusal; the unit sweep covers a byte-stride
mutation over the full 28,361 B body) — green dev+release.

The per-note mixed wire still omits `b`; the transfer-level Path-A
range proof (3e) carries the unit-encoded amount bits and enforces the
quadratic/amount equations. v8's O-RANGE is unchanged.

`sq-chain/src/v9.rs` adds the chain note model: 20-wide ternary keys,
noisy `pk = A_p·sk + e_pk`, chain-bound noisy serials, noisy value/note
commitments, amount codec, end-to-end note proof/verify, and (3d) a
`V9Transfer` model using the transfer proof. It is **not wired into the
v8 validator**.

## 3d. Transfer-level balance milestone — DONE (linear layer)

`src/v9/transfer.rs` proves all input/output note equations **and** an
aggregate value-balance equation under one challenge:

- per note: the mixed equations above;
- aggregate:
  `Σcv_in − Σcv_out − fee·1 = A_v·Δrv + Δa + Δe`,
  with `Δa = Σa_in − Σa_out`, `Δe = Σe_in − Σe_out`;
- the prover's aggregate `t1` is `A_v·Δrv_mask + Δe_mask`; the verifier
  recomputes it from the **same responses** and the public statement
  sum, then checks its digest. A caller-supplied `Δe` is not used.
  Together with the per-note equations this forces `Δa = fee·1` at the
  witnessed relation level (mod `q`).

- Tests: 1×1, 1×2, 2×2 roundtrips; an **unchecked-prover imbalance test**
  (amounts 1000/993 claimed with fee 0) is rejected by the verifier;
  mutation sampling over the wire; wrong fee/ctx/statement/matrix;
  truncation/count mismatch. 8 in-crate, green dev+release.
- Wire (version 9, counts encoded, **range-inclusive**):
  **69,923 B 1×1 / 98,819 B 1×2 / 139,779 B 2×2 / 558,915 B max 8×8**.
- Measured release (prepared, 1×2, 2×2 and 8×8):
  **prove ≈2.83 / 3.96 / 16.35 ms; verify ≈1.47 / 2.02 / 7.68 ms**.

`sq-chain/src/v9.rs` models a full transfer (`V9Transfer`,
`V9OutputNote`) and a tx (`V9Tx`: transfer proof + Merkle paths +
chain-bound serial ids + spent-set check). `validate_linear` and
`validate_consensus` check the full v9 transfer proof; production
`tx`/ledger/wallet wiring is still v8.

## 3e. Path-A range milestone — DONE (verifier-enforced, review pending)

The range proof rides the same single transfer challenge (no separate
range proof, so no linkage gap). Per note:

- unit encoding `s_k = 2·b_k − 1 ∈ {−1,1}` for the 20 amount bits;
  `s_k` is committed as `C_b = A_b·s + e_b`;
- full-field ring challenge `c` (64 field coefficients, checked
  invertible);
- masks `r_k`, response `z_k = r_k + c·s_k`, and committed
  `t0 = Σ r_k²`, `t1 = Σ r_k·s_k`;
- verifier checks the coefficient-wise quadratic identity
  `Σ z_k² = t0 + 2c·t1 + c²·(20+1)` (the `+1` is a public dummy unit
  that masks `t1`) and the b-commitment equation;
- amount relation `2·z_a = Σ 2^k·z_k + c·(2^20−1)`, so an invertible
  challenge forces `a = (Σ2^k s_k + 2^20−1)/2 ∈ [0,2^20)`;
- all check under the **same** challenge and responses as the transfer
  equations.

Per-note range data is 12,632 B (`C_b` + `t0/t1` + `z_k` + dummy +
noise response + digest). Tests cover 1×1/1×2/2×2/8×8 wire limits,
full-body mutation (including range regions), wrong fee/ctx/statement/
matrix, and the unchecked-prover imbalance. This is **Path A v1**:
verifier-enforced, but the quadratic/unit extraction argument still
needs the written review and Sage certification.

## 4. Protocol changes (remaining / consensus)

1. **Engine relation**: `commit(a,w,e) = A·w + e`; prover masks
   `r_w,r_e`, `t1 = A·r_w + r_e`; responses `z_w,z_e`; verifier
   recomputes `t1' = A·z_w + z_e − c·y`, checks the digest and both
   response bounds. Wire v9 (8065 B), version 9.
2. **Keys/serials/address**: widen to 20 ternary polys; `pk = A_p·sk + e_pk`
   (keygen noise stored with the wallet); `N = A_n(cid)·sk + e_n` with
   `e_n = H(domain‖cid‖sk) ∈ [-5,5]^m` (deterministic, small). Matrix
   invertibility enforced at derivation.
3. **Mixed relation** (done, per note): all five 20×20 matrices, noise
   blocks per equation, responses for `a,sk,rv,rm,e_*`; wire
   28,361/16,297 B. Per-note `b` is omitted; the transfer carries the
   unit-encoded range proof.
4. **Consensus** (implemented model): `MAX_FEE 2^20`; amount sums `< q`
   asserted at compile time. Linear balance + range are verifier-
   enforced in `src/v9/transfer.rs`; production tx/ledger/wallet wiring
   and independent review remain.
5. **Cutover**: new vectors, Python model, differentials, sweeps,
   prepared contexts, capacity table; v8 stays green throughout.

## 4b. Remaining stages (not done)

1. **Review/certification of Path A v1**: the unit-quadratic and amount
   equations are verifier-enforced and tested, but the extraction/
   soundness write-up and Sage run are still required.
2. Production consensus wiring: the v9 `V9Tx` model already checks the
   transfer proof (including range), Merkle paths, serial ids and spent
   set, but the real `tx`/ledger pipeline and wallet/serial persistence
   are still v8.
3. Keys/serials/address v9 wallet integration (the model exists;
   `e_n = H(sk)` needs its separation argument reviewed).
4. v9 vectors + Python model + capacity table; v8→v9 cutover.
5. Sage-based official-estimator certification of the final tree and a
   dedicated review of the extraction/noise arguments.

## 5. Honest residual risks

- The estimator certifies *hiding*; the **transfer balance and Path-A
  range equations** are implemented/tested but still need the written
  extraction argument and independent review.
- `e_n = H(sk)` ties noise to the key; MLWE-with-PRF-noise needs a
  proper separation argument.
- Mask recovery is reported infeasible by both primal and dual, but
  the wide-secret case deserves a dedicated estimator run with Sage
  (dual module was exercised; primal infeasible).
- Proof soundness is the digest fixed point (2^-256/2^-128) plus the
  usual extraction caveats. v9's range equations are verifier-enforced;
  v8's O-RANGE is unchanged.
- The per-note mixed wire omits `b`; the transfer-level range proof
  carries the unit bits. The amount response is full-field (perfect
  response hiding) and has no norm bound; the range/amount relation is
  checked by the Path-A equations.
- Transfer balance and range **are** implemented; they are exact under
  the Path-A equations, but the extraction/review and production wiring
  remain. Do not call v9 audited/128-bit-certified until that review
  and Sage certification land.
