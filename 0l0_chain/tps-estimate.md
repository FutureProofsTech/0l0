# 0l0_chain TPS Estimate (measured v6, 2026-10-11)

> 2026-10-12 optimization-pass deltas (release, i5-14400F): R* prepared
> prove 115 µs / verify 28.5 µs (was 287/122); chain `validate`
> 1-in-2-out ≈0.48 ms (was ≈1.2 ms) after cached NUMS matrices + prepared
> mixed contexts + NTT 3×4 matvec (36 → ~6 µs); mixed-in prove
> ≈1.5 ms. Wire sizes unchanged (1265 / 3385 / 2841 B), so the
> storage/bandwidth tables below stand; per-core verify throughput is
> higher (2-in-2-out ≈0.6 ms ⇒ ≈1,600 tx/s/core proof CPU).

Base = MEASURED v7/v8 release numbers (i5-14400F, frozen-vector single-salt
draws): R* prove p50 282 µs / verify 121 µs (1265 B v8);
`R_mixed` input prove ~2.7 ms / verify 512 µs (3385 B), output prove
~1.2 ms / verify 365 µs (2841 B).
Reference 2-in-2-out tx wire = **29,522 B, codec-computed** (v7 digest
cutover + leaf-ref codec): proofs 2×3385 + 2×2841 = 12,452 B; body
17,070 B (magic 10 + header 76 + 2×1,832 B inputs with
leaf/nullifier/amount/bit-packed path + 2×5,380 B outputs + 2,560 B
Δrv). Planning figure 30 KB.
Per-tx verify = 2×512 + 2×365 + ~50 (balance) + ~10 (paths/codec)
+ ~15 (disk-backed lookups: freshness + bodies, measured — LRU 0.1 µs,
tail 5–13 µs, merged-index ~12 µs per lookup)
= **1,829 µs ≈ 1.83 ms** single-thread (v7 crypto re-measured below —
digest recompute is cheaper than 2.3 KB `t1` decoding per section).
Validator-side numbers are what matter (every validator re-verifies
every tx; provers scale horizontally). Wallet proving runs salt search
(~3–5 salts typical), so expect ~3× the single-salt prove figures.

## Per-note verify cost (measured)

| Proof | Equations | Measured verify |
|---|---|---|
| Input note (cv + cm + pk-link + nullifier) | 2 big + 2 small | 512 µs |
| Output note (cv + cm) | 2 big | 365 µs |

## Per-transaction verify (2-in-2-out, the reference tx)

2×512 + 2×365 (proofs) + ~50 µs (balance commit) + ~10 µs (2 Merkle
paths + codec) + ~15 µs (disk-backed lookups, measured) ≈ **1.83 ms
single-thread ⇒ ~550 TPS per core (546.8 exact).**

16-core validator box: embarrassingly parallel across txs ⇒ ideal ~8.7 k
TPS, ~5% serial fraction (state commit, root update) ⇒ **~8.3 k TPS CPU
ceiling per box.**

## Reference tx wire (codec-computed, not estimated)

| Component | Bytes |
|---|---|
| Proofs 2×3385 + 2×2841 (v7 digests) | 12,452 |
| Input leaf-refs 2×1,832 (leaf/nullifier/amount/path) | 3,664 |
| Output statements 2×5,380 (cv/cm/recipient/amount) | 10,760 |
| Magic + header (cid/root/fee/counts) + Δrv | 2,646 |
| **Total 2-in-2-out** | **29,522** |

80 KB envelope cap therefore admits up to 12 notes per tx (8+4, 5+6,
6+5, 7+4 — per-input 5,217 B, per-output 8,221 B); full 8+8 needs a cap
raise or output-statement compression.
Earlier revisions quoted ~50.6 KB (v6 full `t1` sections) and ~61 KB
(full-note inputs); corrected 2026-10-11.

## Deployment table (one table — 10 s blocks, reference 2-in-2-out txs)

Block time 10 s is the recommendation: at ≤250 TPS on 1 Gb/s links,
verify + propagation consume <25% of the slot on the spec'd box, leaving
headroom for gossip, votes, and RPC. Above that, buy the NIC in the
table — not shorter blocks. Scaling rule for other block times `T`:
block txs = TPS×`T`; verify cores ≥ TPS×0.0055, i.e. TPS/182 at any
block time (burst block-verify inside one third of the slot, 1.83 ms
per tx measured with disk-backed lookups);
sustained link = TPS×47 kbps, doubled for headroom.

Assumptions, all stated: every validator re-verifies every tx
(1.83 ms, incl. measured DB lookups: LRU 0.1 µs, tail 5–13 µs,
merged-index ~12 µs per lookup — under 2% of per-tx verify);
bandwidth ×2 redundancy (mempool gossip + block relay + votes margin);
verify ≤50% of one core's duty per core, burst block-verify ≤1/3 slot;
mempool holds 2 blocks; RAM is mempool + ~15 MB indexes/caches
(state is disk-resident since pruning P1 — the RAM column is honest
now; pre-pruning designs OOMed in hours and the old table hid it);
disk figures are exact products (TPS×29,522×86,400 full history;
pruned ≈272 B/tx steady growth = nullifiers 64 B + tree nodes 128 B +
roots 80 B per 2-in-2-out, bodies net-zero via free-list reuse).
No BFT layer ships
yet — HotStuff-class votes are ~KB/s against MB/s of data plane and are
inside the ×2 margin, not modeled separately.

| Sustained TPS | Txs / block | Block size | Verify / block (spec'd box) | Propagate @1 Gb/s | Link needed (sustained, ×2) | NIC (1 s burst + margin) | CPU / box | RAM / box | Disk / day (full history) | Disk / day (pruned, P2 policy) | Server (per validator) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 50 | 500 | 14.8 MB | 0.11 s (8c) | 0.12 s | 24 Mbps | 1 Gb/s | 8 cores | 16 GB | 0.13 TB | 1.2 GB | 8c / 16 GB / 1 Gb/s, SSD |
| 100 | 1,000 | 29.5 MB | 0.23 s (8c) | 0.24 s | 47 Mbps | 1 Gb/s | 8 cores | 16 GB | 0.26 TB | 2.4 GB | 8c / 16 GB / 1 Gb/s, SSD |
| 250 | 2,500 | 73.8 MB | 0.57 s (8c) | 0.59 s | 118 Mbps | 1 Gb/s | 8 cores | 16 GB | 0.64 TB | 5.9 GB | 8c / 16 GB / 1 Gb/s, SSD |
| 500 | 5,000 | 147.6 MB | 0.57 s (16c) | 1.18 s | 236 Mbps | 2.5 Gb/s | 16 cores | 32 GB | 1.28 TB | 11.8 GB | 16c / 32 GB / 2.5 Gb/s, NVMe |
| 1,000 | 10,000 | 295.2 MB | 0.57 s (32c) | 2.36 s | 472 Mbps | 2.5 Gb/s | 32 cores | 32 GB | 2.55 TB | 23.5 GB | 32c / 32 GB / 2.5 Gb/s, NVMe RAID |

Read it as: **100 TPS runs on one 8-core box with 16 GB RAM and a
1 Gb/s port, writing 0.26 TB/day of full history (2.4 GB/day pruned)** —
and every doubling of TPS past ~500 is bought with NIC bandwidth, not
CPUs (verify scales embarrassingly parallel; the wire does not).

## Network dimension (validator count vs gossip slot-fit)

Single-hop numbers above flatter reality: a block must cross the gossip
network, not one link. Model: push gossip, fanout 8, per-hop time =
block/link, hops = `ceil(log8(N))` (2 hops at 25 validators, 3 at
100–300), slot budget 7 s of the 10 s block (rest: verify + margin).
Verify share on the spec'd box included (`+0.23 s` at 100 TPS/8c,
`+0.57 s` at 1000 TPS/32c).

| Tier | Validators | Hops | Propagate, 1 Gb/s ports | Propagate, spec'd NIC | Slot fit |
|---|---|---|---|---|---|
| 100 TPS (29.5 MB blocks) | 25 | 2 | 0.47 + 0.23 = 0.70 s | same (1 Gb/s spec'd) | ✓ |
| 100 TPS | 100 | 3 | 0.71 + 0.23 = 0.94 s | same | ✓ |
| 100 TPS | 300 | 3 | 0.71 + 0.23 = 0.94 s | same | ✓ |
| 1,000 TPS (295 MB blocks) | 25 | 2 | 4.72 + 0.57 = 5.29 s | 1.89 + 0.57 = 2.46 s (2.5 Gb/s) | ✓ (spec'd NIC; tight on 1 Gb/s) |
| 1,000 TPS | 100 | 3 | 7.09 + 0.57 = 7.66 s | 2.83 + 0.57 = 3.40 s (2.5 Gb/s) | ✗ on 1 Gb/s, ✓ spec'd |
| 1,000 TPS | 300 | 3 | 7.09 + 0.57 = 7.66 s | 2.83 + 0.57 = 3.40 s (2.5 Gb/s) | ✗ on 1 Gb/s, ✓ spec'd |

Consequences: at ≤250 TPS the 1 Gb/s spec holds to 300 validators;
1000 TPS *requires* the 2.5 Gb/s spec at 100+ validators — not for
burst headroom but for gossip to converge inside the slot. Aggregate
network traffic (all validators, ×2 redundancy): ~0.6 GB/s at
100 TPS/100 validators, ~5.9 GB/s at 1000 TPS/100 validators.
Confirmation latency ≈ one 10 s block (≈10–20 s wall clock); finality
numbers await the BFT layer (no consensus ships yet).

## Bandwidth ceiling (BINDING constraint)

Reference tx = 29,522 B wire (see table above).

| Pipe per validator | Max TPS (÷2 redundancy) |
|---|---|
| 10 MB/s (modest) | ~170 |
| 25 MB/s | ~420 |
| 100 MB/s (datacenter) | ~1,700 |
| 1 Gb/s | ~2,100 |
| 2.5 Gb/s | ~5,000 |
| 10 Gb/s | ~10,000 (CPU ceiling ~8.3 k/box binds first) |

## Latency (not TPS, but adjacent)

Wallet prove 2-in-2-out ≈ 15–20 ms single-thread expected (salt search;
~3 ms with per-note threads); validation ≈ 2 ms. Confirmation latency
is then dominated by the recommended 10 s block time, not by crypto
(~20 ms total crypto contribution).

## Verdict

**Possible: ~550 TPS per validator core; ~170–2,100 TPS network-wide
on commodity pipes (bandwidth-bound, not CPU-bound); ~8.3 k TPS CPU ceiling
per 16-core box (needs 2.5 Gb/s to feed it).** State growth at 500 TPS ≈ 14.8 MB/s ingress (≈1.28 TB/day
full history, ≈11.8 GB/day pruned under the implemented P2 policy) —
pruning/retention is implemented (see deployment table), not planned.

## Comparisons (same metric, published figures)

| System | Verify/proof | Proof size | L1 TPS regime |
|---|---|---|---|
| Zcash Sapling | ~7 ms | ~2 KB | single digits–dozens |
| Monero RingCT | ms-scale | ~2.5 KB | ~100s (protocol-capped lower) |
| Solana (Ed25519, no privacy) | ~µs | ~300 B | 10,000s |
| 0l0_chain (measured) | ~0.45 ms/note | ~30 KB/tx | 100s–low 1000s (bandwidth-bound) |

We measure ~16× faster verification than Sapling at ~15× the bytes:
bandwidth, not CPU, is the frontier — same tradeoff curve, different point.

## Levers to raise it (payoff order)

1. Output-statement compression (commitment hashes + validator fetch,
   or note-set authenticated dictionary): outputs carry 10.8 KB of
   statements per 2-in-2-out (37% of the wire) — the largest remaining
   chunk after v7 deleted the `t1` sections.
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

## v9 MLWE transfer model (measured 2026-12-03, local release)

Prepared transfer proof (`src/v9/transfer.rs`), single challenge over all
notes + aggregate value balance. Wire includes version/counts, per-note
t1 digests, 25-bit response blocks, salt; no range proof yet.

| Shape | Wire | Prove p50 | Verify p50 | Wire-limited @1 Gb/s | Verify/core |
|---|---:|---:|---:|---:|---:|
| 1-in-2-out | 60,923 B | ≈1.49 ms | ≈0.79 ms | ≈2,050 tx/s | ≈1,266 tx/s |
| 2-in-2-out | 89,251 B | ≈2.15 ms | ≈1.14 ms | ≈1,400 tx/s | ≈877 tx/s |
| max 8-in-8-out | 356,803 B | ≈8.69 ms | ≈4.16 ms | ≈350 tx/s | ≈240 tx/s |

The 8×8 figure is the encoded wire-size bound (`MAX_PROOF_BYTES`), not a
bench. v9 is **not wired into consensus**; `V9Tx::validate_consensus`
returns `RangeUnsupported` until O-RANGE lands. v8 remains the live
testnet wire.
