# 0l0_chain TPS Estimate (measured v6, 2026-10-10)

Base = MEASURED v6 release numbers (i5-14400F, single-salt proofs):
R* verify 143 µs (3545 B); `R_mixed` input prove ~2.8 ms / verify
532 µs (9401 B), output prove ~0.57 ms / verify 418 µs (7385 B).
Validator-side numbers are what matter (every validator re-verifies
every tx; provers scale horizontally). Wallet proving runs salt search
(~3–5 salts typical), so expect ~3× the single-salt prove figures.

## Per-note verify cost (measured)

| Proof | Equations | Measured verify |
|---|---|---|
| Input note (cv + cm + pk-link + nullifier) | 2 big + 2 small | 532 µs |
| Output note (cv + cm) | 2 big | 418 µs |

## Per-transaction verify (2-in-2-out, the reference tx)

2×532 + 2×418 (proofs) + ~50 µs (balance commit) + ~10 µs (2 Merkle
paths + codec) ≈ **1.96 ms single-thread ⇒ ~510 TPS per core.**

16-core validator box: embarrassingly parallel across txs ⇒ ideal ~8.2 k
TPS, ~5% serial fraction (state commit, root update) ⇒ **~7.8 k TPS CPU
ceiling per box.**

## Bandwidth ceiling (BINDING constraint)

Reference tx ≈ 2×9.4 + 2×7.4 (proofs) + ~2 (paths) + ~2.5 (`Δrcv`) ≈ **38 KB**.

| Pipe per validator | Max TPS |
|---|---|
| 10 MB/s (modest) | ~260 |
| 25 MB/s | ~660 |
| 100 MB/s (datacenter) | ~2,600 |
| 1 Gb/s | ~3,200 |

## Latency (not TPS, but adjacent)

Wallet prove 2-in-2-out ≈ 15–20 ms single-thread expected (salt search;
~3 ms with per-note threads); validation ≈ 2 ms. Confirmation latency
is then dominated by the consensus block time (unset parameter), not by
crypto (~20 ms total crypto contribution).

## Verdict

**Possible: ~500 TPS per validator core; ~260–3,200 TPS network-wide
depending on pipe (bandwidth-bound, not CPU-bound); ~7.8 k TPS CPU ceiling
per 16-core box.** State growth at 500 TPS ≈ 19 MB/s ingress (≈1.6 TB/day)
— pruning/retention policy required regardless (separate design item).

## Comparisons (same metric, published figures)

| System | Verify/proof | Proof size | L1 TPS regime |
|---|---|---|---|
| Zcash Sapling | ~7 ms | ~2 KB | single digits–dozens |
| Monero RingCT | ms-scale | ~2.5 KB | ~100s (protocol-capped lower) |
| Solana (Ed25519, no privacy) | ~µs | ~300 B | 10,000s |
| 0l0_chain (projected) | ~0.4 ms/note | ~50 KB/tx | 100s–low 1000s |

We project ~15× faster verification than Sapling at ~25× the bytes:
bandwidth, not CPU, is the frontier — same tradeoff curve, different point.

## Levers to raise it (payoff order)

1. Hint-compression à la Dilithium (recompute `t1`, don't send): −40%
   bytes ⇒ bandwidth ceiling ×1.7, no security change.
2. Batch verification (random linear combos per block): ~2–3× verify
   throughput, same security argument shape.
3. Multi-note aggregation in `R_mixed`: amortize transcript+challenge.
4. Fatter pipes / more cores / shorter block times (deployment params).
5. L2/off-chain: out of scope.

## Uncertainty register

- Per-note multiples ±2× until `R_mixed` is built and measured.
- State-DB + gossip overhead unmeasured (assumed 5% serial — revisit).
- Single-machine numbers; adversarial/Byzantine conditions excluded.
- Revisit this file when `R_mixed` lands (replace projections with bench).
