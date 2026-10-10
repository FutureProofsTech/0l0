# 0l0_chain TPS Estimate (projection, 2026-10-10)

Late rough estimate. Base = MEASURED v3 release numbers (i5-14400F,
`cargo run --release --example bench`): R* prove p50 451 µs, verify p50
181 µs, proof 7361 B. Chain multiples are engineering projections
(`0l0_chain/gadgets.md` shapes) — `R_mixed` is unbuilt, so take ±2× on
every projected figure. Validator-side numbers are what matter (every
validator re-verifies every tx; provers scale horizontally).

## Per-note verify cost (projected)

R* verify (181 µs) = 2 rounds × (one 9×10 commit + challenge + response).

| Proof | Equations | Projected verify |
|---|---|---|
| Input note (cv + cm + pk-link + nullifier) | 2 big + 2 small | ~450 µs (2.5× R*) |
| Output note (cv + cm) | 2 big | ~380 µs (2.1× R*) |

## Per-transaction verify (2-in-2-out, the reference tx)

2×450 + 2×380 (proofs) + ~50 µs (balance commit) + ~10 µs (2 Merkle
paths + codec) ≈ **1.75 ms single-thread ⇒ ~570 TPS per core.**

16-core validator box: embarrassingly parallel across txs ⇒ ideal ~9.1 k
TPS, ~5% serial fraction (state commit, root update) ⇒ **~8 k TPS CPU
ceiling per box.**

## Bandwidth ceiling (BINDING constraint)

Reference tx ≈ 2×15 + 2×9 (proofs) + ~2 (paths) + ~2.5 (`Δrcv`) ≈ **50 KB**.

| Pipe per validator | Max TPS |
|---|---|
| 10 MB/s (modest) | ~200 |
| 25 MB/s | ~500 |
| 100 MB/s (datacenter) | ~2,000 |
| 1 Gb/s | ~2,400 |

## Latency (not TPS, but adjacent)

Wallet prove 2-in-2-out ≈ 4 ms single-thread (~1.5 ms with per-note
threads); validation ≈ 2 ms. Confirmation latency is then dominated by
the consensus block time (unset parameter), not by crypto (~5 ms total
crypto contribution).

## Verdict

**Possible: ~500 TPS per validator core; ~200–2,400 TPS network-wide
depending on pipe (bandwidth-bound, not CPU-bound); ~8 k TPS CPU ceiling
per 16-core box.** State growth at 500 TPS ≈ 25 MB/s ingress (≈2 TB/day)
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
