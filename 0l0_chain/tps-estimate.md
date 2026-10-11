# 0l0_chain TPS Estimate (measured v6, 2026-10-11)

Base = MEASURED v6 release numbers (i5-14400F, single-salt proofs):
R* verify 143 µs (3545 B); `R_mixed` input prove ~2.8 ms / verify
532 µs (9401 B), output prove ~0.57 ms / verify 418 µs (7385 B).
Reference 2-in-2-out tx wire = **61,386 B, codec-computed**: proofs
2×9401 + 2×7385 = 33,572 B; body 27,814 B (header 86 B + 2×7,204 B
inputs with cv/cm/pk/nullifier/amount/33-B×32 path + 2×5,380 B outputs
+ 2,560 B Δrv). Planning figure 62 KB (rounds up, covers framing).
Per-tx verify = 2×532 + 2×418 + ~50 (balance) + ~10 (paths/codec)
= **1,964 µs** single-thread.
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

## Reference tx wire (codec-computed, not estimated)

| Component | Bytes |
|---|---|
| Proofs 2×9401 + 2×7385 | 33,572 |
| Input statements 2×7,204 (cv/cm/pk/nullifier/amount/path) | 14,408 |
| Output statements 2×5,380 (cv/cm/recipient/amount) | 10,760 |
| Header (magic/cid/root/fee/counts) + Δrv | 2,646 |
| **Total 2-in-2-out** | **61,386** |

80 KB envelope cap therefore admits at most 5 notes per tx (3-in-2-out,
2-in-3-out, 1-in-4-out — per-input 16,605 B, per-output 12,765 B);
8+8 needs a cap raise
or statement compression (e.g. commitment hashes + validator fetch).
Earlier revisions of this file quoted ~38 KB — that counted proofs +
paths + Δrv only and missed ~25 KB of statements; corrected 2026-10-11.

## Deployment table (one table — 10 s blocks, reference 2-in-2-out txs)

Block time 10 s is the recommendation: at ≤250 TPS on 1 Gb/s links,
verify + propagation consume <25% of the slot on the spec'd box, leaving
headroom for gossip, votes, and RPC. Above that, buy the NIC in the
table — not shorter blocks. Scaling rule for other block times `T`:
block txs = TPS×`T`; verify cores ≥ TPS×0.0059, i.e. TPS/170 at any
block time (burst block-verify inside one third of the slot);
sustained link = TPS×98 kbps, doubled for headroom.

Assumptions, all stated: every validator re-verifies every tx;
bandwidth ×2 redundancy (mempool gossip + block relay + votes margin);
verify ≤50% of one core's duty per core, burst block-verify ≤1/3 slot;
mempool holds 2 blocks; disk figures are exact products
(TPS×61,386×86,400 full history; pruned = live notes ≈10.9 KB/tx +
nullifier ids, spent notes dropped after finality). No BFT layer ships
yet — HotStuff-class votes are ~KB/s against MB/s of data plane and are
inside the ×2 margin, not modeled separately.

| Sustained TPS | Txs / block | Block size | Verify / block (spec'd box) | Propagate @1 Gb/s | Link needed (sustained, ×2) | NIC (1 s burst + margin) | CPU / box | RAM / box | Disk / day (full history) | Disk / day (pruned live-set) | Server (per validator) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 50 | 500 | 30.7 MB | 0.12 s (8c) | 0.25 s | 50 Mbps | 1 Gb/s | 8 cores | 16 GB | 0.27 TB | 47 GB | 8c / 16 GB / 1 Gb/s, SSD |
| 100 | 1,000 | 61.4 MB | 0.25 s (8c) | 0.49 s | 100 Mbps | 1 Gb/s | 8 cores | 16 GB | 0.53 TB | 95 GB | 8c / 16 GB / 1 Gb/s, SSD |
| 250 | 2,500 | 153.5 MB | 0.61 s (8c) | 1.23 s | 250 Mbps | 2.5 Gb/s | 8 cores | 16 GB | 1.33 TB | 236 GB | 8c / 16 GB / 2.5 Gb/s, SSD |
| 500 | 5,000 | 306.9 MB | 0.61 s (16c) | 2.46 s | 500 Mbps | 5 Gb/s | 16 cores | 32 GB | 2.65 TB | 472 GB | 16c / 32 GB / 5 Gb/s, NVMe |
| 1,000 | 10,000 | 613.9 MB | 0.61 s (32c) | 4.91 s | 1,000 Mbps | 10 Gb/s | 32 cores | 64 GB | 5.30 TB | 945 GB | 32c / 64 GB / 10 Gb/s, NVMe RAID |

Read it as: **100 TPS runs on one 8-core box with 16 GB RAM and a
1 Gb/s port, writing 0.53 TB/day of full history (95 GB/day pruned)** —
and every doubling of TPS past ~250 is bought with NIC bandwidth, not
CPUs (verify scales embarrassingly parallel; the wire does not).

## Bandwidth ceiling (BINDING constraint)

Reference tx = 61,386 B wire (see table above), not 38 KB.

| Pipe per validator | Max TPS (÷2 redundancy) |
|---|---|
| 10 MB/s (modest) | ~80 |
| 25 MB/s | ~200 |
| 100 MB/s (datacenter) | ~800 |
| 1 Gb/s | ~1,000 |
| 10 Gb/s | ~10,000 (CPU ceiling ~7.8 k/box binds first) |

## Latency (not TPS, but adjacent)

Wallet prove 2-in-2-out ≈ 15–20 ms single-thread expected (salt search;
~3 ms with per-note threads); validation ≈ 2 ms. Confirmation latency
is then dominated by the recommended 10 s block time, not by crypto
(~20 ms total crypto contribution).

## Verdict

**Possible: ~500 TPS per validator core; ~80–1,000 TPS network-wide
on commodity pipes (bandwidth-bound, not CPU-bound); ~7.8 k TPS CPU ceiling
per 16-core box (needs 10 Gb/s to feed it).** State growth at 500 TPS ≈ 30.7 MB/s ingress (≈2.65 TB/day
full history, ≈472 GB/day pruned) — pruning/retention policy required
regardless (live-set only, see deployment table).

## Comparisons (same metric, published figures)

| System | Verify/proof | Proof size | L1 TPS regime |
|---|---|---|---|
| Zcash Sapling | ~7 ms | ~2 KB | single digits–dozens |
| Monero RingCT | ms-scale | ~2.5 KB | ~100s (protocol-capped lower) |
| Solana (Ed25519, no privacy) | ~µs | ~300 B | 10,000s |
| 0l0_chain (measured) | ~0.5 ms/note | ~61 KB/tx | 100s–~1000 (bandwidth-bound) |

We measure ~15× faster verification than Sapling at ~30× the bytes:
bandwidth, not CPU, is the frontier — same tradeoff curve, different point.

## Levers to raise it (payoff order)

1. Hint-compression à la Dilithium (recompute `t1`, don't send): −63%
   proof bytes (≈ −35% wire) ⇒ bandwidth ceiling ×~1.5, no security change
   (verifier pays recompute cost).
2. Batch verification (random linear combos per block): ~2–3× verify
   throughput, same security argument shape.
3. Multi-note aggregation in `R_mixed`: amortize transcript+challenge.
4. Fatter pipes / more cores / shorter block times (deployment params).
5. L2/off-chain: out of scope.

## Uncertainty register

- `R_mixed` is built and measured (this revision) — per-note figures are
  bench, not projection. Remaining ±20%: machine variance (numbers are
  i5-14400F; server Xeons/EPYCs differ), release-profile drift.
- State-DB + gossip overhead unmeasured at scale (assumed inside the ×2
  bandwidth margin and ~5% serial fraction — revisit on testnet).
- Single-machine numbers; adversarial/Byzantine conditions excluded; no
  BFT vote layer measured (control plane assumed negligible — revisit
  when the consensus layer lands).
- Block time 10 s is a recommendation, not a consensus rule (no BFT
  layer ships yet); finality/liveness numbers await that design.
