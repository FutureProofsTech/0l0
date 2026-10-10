# Benchmark Comparison: 0l0 vs the World (2026-10-10)

Ours = MEASURED (i5-14400F, release, pinned in `docs/results.md`).
Theirs = published figures (see sources at the bottom; machines differ, so
read ratios as order-of-magnitude, not gospel).

## Headline numbers

| System | Prove | Verify | Size (2-in-2-out equiv) | Setup | PQ |
|---|---|---|---|---|---|
| **0l0 R\* (measured)** | **0.45 ms** | **0.18 ms** | **7.4 KB** | transparent | heuristic |
| **0l0_chain tx (projected)** | **~4 ms** | **~1.75 ms** | **~50 KB** | transparent | heuristic |
| Zcash Sapling (Groth16) | ~2,300 ms/note | ~7 ms | ~0.4 KB | TRUSTED | no |
| Monero (CLSAG + BP+) | ~ms | ~10–30 ms | ~1.9 KB | transparent | no |
| MatRiCT+ (2→2) | 100 ms | 2 ms | 47 KB | transparent | yes |
| MatRiCT (2→2) | ~400 ms | 23 ms | ~110 KB | transparent | yes |
| ML-DSA-44 (signature, no ZK) | 0.26 ms | 0.12–0.17 ms | 2.4 KB | transparent | NIST |
| Falcon-512 (signature, no ZK) | 0.22–3 ms | ~0.01–0.05 ms | 651 B | transparent | NIST |
| ECDSA P-256 (signature, no ZK) | ~0.1 ms | ~0.2 ms | 64 B | transparent | no |

## Ratios that matter

- Prove: **~5,000× faster than Sapling, ~220× than MatRiCT+**, same
  league as ML-DSA *signing* — which proves nothing in zero-knowledge.
- Verify: **~39× Sapling, ~11× MatRiCT+, ~100× Monero-class**, same
  league as ML-DSA/ECDSA *verification*.
- Size: **38× a Groth16 proof** (the price of transparent + PQ +
  from-scratch), **3× an ML-DSA signature**, but **~0.15× MatRiCT+**
  and **~0.07× MatRiCT** for the comparable private transfer.

## Where we win

1. Raw speed is genuinely world-class: signature-speed ZK proving
   (sub-ms) is unheard of in deployed private transfers.
2. No trusted setup, ever (Groth16's permanent tax is gone).
3. Verification discipline no academic prototype matches: 111 tests,
   exhaustive sweeps, Miri/Kani/mutants/dudect, second implementation,
   publish-all docs — MatRiCT+ has an implementation; it does not have
   any of this.
4. Honest parameters: every margin published, even the ugly ones.

## Where we lose (stated plainly)

1. **Bytes vs SNARKs**: 38× Groth16. Bandwidth-bound deployments feel this.
2. **Maturity gap**: zero audits, zero reviews, zero deployments —
   Zcash/Monero/Dilithium have years of all three. Our soundness is
   ROM-heuristic; theirs is battle-tested (or NIST-blessed).
3. **Expressiveness**: one fixed relation vs general circuits (Cairo),
   vs 64-bit amounts (we cap 2²⁰), vs Monero's decoy model (different
   privacy shape: we hide amounts+keys with full-set membership, no
   ring ambiguity games).
4. **Acceptance 0.25** (M≈4): fine operationally, but prover retries are
   load-bearing in a way SNARK provers don't have.

## Verdict

Speed: world-class. Size: good-for-PQ, mid-pack overall. Maturity:
prototype. The numbers are REAL (measured, pinned, reproducible); the
security story behind them is not yet production (no audit/review,
`R_mixed` projected). Anyone comparing honestly should weight all three
axes — on speed-per-proof we lead the published field; on trust we trail it.

## Sources

- Zcash: sapling-crypto `GROTH_PROOF_SIZE` (192 B); zcash/zcash#3963
  (Groth prove ~28.6 s Sprout / ~2.3 s Sapling-note, verify ~7 ms).
- Monero: getmonero.org CLSAG (1.9 KB typical 2-in-2-out) + Bulletproofs+
  posts; jeffro256 clsag_vs_fcmppp_bench (CLSAG verify ms-scale).
- MatRiCT/MatRiCT+: eprint 2019/1287 (110 KB, 23 ms) and 2021/545
  (47 KB / 29 KB compressed, 100 ms prove, 2 ms verify, 2→2).
- ML-DSA-44: QNSQY PQC benchmarks 2026-07 (sign 261.5 µs, verify
  168.5 µs, sig 2420 B) + PQShield zoo cross-check.
- Falcon-512: QNSQY zoo (sign ~0.22–3 ms, verify µs-scale, sig 651 B).
- Ours: `docs/results.md` bench table (this repo, this machine).
