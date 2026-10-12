# `0l0` v0.3 Spec Freeze (Phase 1.2) — Fixed Relation `R*`, LaBRADOR-Style

Status: prototype. Not production. See `threat-model.md`, `results.md`.

## 1. Relation `R*`

Public: Ajtai matrix `A ∈ R_q^{9×10}`, commitment `y = A·w`, scalar `t`.
Witness: `w ∈ R_q^10` with coefficients in `{-1, 0, 1}` (`‖w‖_∞ ≤ 1`).

- Linear: `A·w = y` over `R_q = Z_q[X]/(X^64+1)`, `q = 1_073_750_017`.
- Shortness: `‖w‖_∞ ≤ 1`, `‖w‖_2 ≤ 64`.
- Packing: `⟨w,w⟩ = t (mod q)` over centered representatives.

Ground truth: `prover::check_relation` (naive, auditable). The P5 prover and
P6 verifier must agree with it bitwise.

## 2. Ring

`q = 1073750017` is prime with `q ≡ 1 (mod 128)`: 64-th roots of unity exist,
so the P2 NTT (size 64, from scratch) is well-defined. Products use `u64`
(`Z_q`) / `i128` (negacyclic accumulation: `±2^66 << 2^127`, exact).

## 3. Hash + transcript

BLAKE3-32 re-implemented from scratch in P3 (11 official KATs re-run from
the `zero-sq` design). Hedged Fiat-Shamir binds domain, ring params, `A`,
`y`, `t`, commitment, and every opening. XOF is the documented
`hash(input‖tag‖LE64 ctr)` cascade, not official `compress_xof` seek mode.

## 4. Proof core (P5, Lyubashevsky, one round at v4)

Per round: short uniform mask `r ∈ [-13000, 13000]^640`, commitment
`t1 = A·r`, packing scalar `u = ⟨r,r⟩`, transcript challenge `c` (sparse
ternary, weight 26, `≈2^-85` grind-resistance — one round at v4), response
`z = r + c⋆w` with rejection on `‖z‖_∞ ≤ 12972`. Accepted responses are
exactly uniform on `[-B,B]^640` (χ²-exhibited); the former `v = ⟨r,c⋆w⟩`
slots are zero — analysis showed its variance encodes `‖cw‖₂`, so it was
removed rather than shipped leaky. Verifier checks `A·z = t1 + c⋆y` +
response bounds + canonicality + transcript binding. Exact packing `⟨w,w⟩ = t` closes
through knowledge-soundness extraction (`docs/extraction.md`: rewind to
two transcripts, recover `w*`, check all three claims — exhibited on the
tiny model at 488/488), NOT through a verifier equation (impossible by
the kernel-ambiguity argument, §1 there). `u` is an extractor input
plus malleability binding. Forgery without a satisfying witness must
grind the transcript (`≈2^-85` one round, ROM — v4 cutover halved the
rounds; owner decision, 2026-10-10) or break SIS.
Hiding-distance numbers are quantified (O3, closed marginal); the only
analytic remainder is closed-form reduction constants (O2, out of scope).

## 5. Wire (v8, `1265 B`)

`version:u8 (=8)` + one round `H(t1)` digest (32 B) `‖ z (1200 B, 15-bit
packed)` + challenge block (master salt, 32 B) = `1265 B` total
(`PROOF_BYTES`, compile-time asserted; v8 deleted the 8 B `u/v` packing
block — `u` leaked an exact witness equation per proof, SR-2; v7 deleted
the 2304 B `t1` sections — the verifier recomputes `t1' = A·z − c⋆y`
and checks the digest, see `0l0_chain/v7-digests.md`; the wire is exact).

## 6. Pre-registered hypotheses (v0.3 verdicts)

- H1 completeness: honest ternary `w` always verifies. ✅ (roundtrips green)
- H2 soundness: linear forgery must grind `≈2^-85` (wrong-`y`/`t`,
  tamper, bitflip sweeps all reject); packing closes via extraction
  (`tests/tiny_extract.rs` 488/488 three-claim, `docs/extraction.md`). ✅
  (O1 closed by analysis; O2 closed-form constants out of scope).
- H3 ZK: accepted responses exactly uniform (χ² exhibit); `v` removed
  after variance analysis; computational hiding unique-SVP (gaps `2^10.3/2^11.3`);
  deterministic per salt (caller rotates).
- H4 perf/size: `7361 B` fixed; prover p50 `412 µs` (p99 `857 µs`),
  verifier p50 `162 µs` (p99 `187 µs`).
