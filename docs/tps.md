# v9 TPS model (8-core server)

Date: 2026-12-04. This is a **capacity model**, not a network benchmark.
It uses measured release-mode p50 verification times on the reference
i5-14400F and standard capacity formulas. Run `tools/tps_model.py` to
change the assumptions.

## Inputs

| Shape | Proof wire | Live tx wire | Verify p50 | Notes/tx |
|---|---:|---:|---:|---:|
| v9 1-in-2-out | 98,819 | 135,824 | 1.48 ms | 2 |
| v9 2-in-2-out | 139,779 | 182,964 | 2.04 ms | 2 |
| v9 8-in-8-out | 558,915 | 731,364 | 7.56 ms | 8 |
| v8 1-in-2-out (frozen) | 24,325 | 24,325 | 0.433 ms | 2 |

Assumptions:

- 8 dedicated cores, **70% effective** after block hashing, state,
  mempool, scheduling and I/O overhead.
- 10-second blocks.
- Wire and block-size limits are independent; the minimum wins.
- Verification is parallelizable per transaction. The current chain
  validator is single-threaded, so it gets the one-core column only.
- The reference core is a recent Intel P-core. Cloud/older 8-vCPU
  servers can be 0.6–0.8× per core, so treat the CPU column as an upper
  bound until measured on the target hardware.

## Formula

```text
TPS_cpu   = cores × efficiency / verify_seconds
TPS_net   = network_bytes_per_second / wire_bytes
TPS_block = block_bytes / wire_bytes / block_seconds
TPS       = min(TPS_cpu, TPS_net, TPS_block)
```

## Verification capacity

| Shape | 1 core | 8 cores raw | 8 cores @70% |
|---|---:|---:|---:|
| v9 1×2 | 676 | 5,405 | **3,784** |
| v9 2×2 | 490 | 3,922 | **2,745** |
| v9 8×8 | 132 | 1,058 | **741** |
| v8 1×2 (frozen) | 2,309 | 18,472 | **12,933** |

## Network and block limits

| Shape | 1 Gb/s | 2.5 Gb/s | 10 Gb/s | 100 MB / 10 s | 1 GB / 10 s |
|---|---:|---:|---:|---:|---:|
| v9 1×2 | 920 | 2,299 | CPU-bound | 74 | 736 |
| v9 2×2 | 683 | 1,708 | CPU-bound | 55 | 547 |
| v9 8×8 | 171 | 427 | 741 (CPU) | 14 | 137 |

The 100 MB block column is the practical shock: at ~136 KB per live 1×2
transaction, a 100 MB block holds only ~736 transactions, i.e. ~74 TPS
at a 10-second block time. Throughput only approaches the CPU limit
with multi-GB blocks and multi-Gb/s links.

## Storage pressure

`NoteRecord` is `32 + 3 × 20 × 64 × 4 = 15,392 B` per v9 note. A
1-in-2-out transaction writes ~30.8 KB of note bodies plus its wire
bytes.

| TPS | Wire | Note writes | Full storage/day |
|---:|---:|---:|---:|
| 1,000 | 135.8 MB/s | 30.8 MB/s | 14.4 TB |
| 3,784 | 514 MB/s | 116.5 MB/s | 54.5 TB |

The live `FileLedger` currently fsyncs each note/serial append. At
thousands of TPS that becomes an fsync bottleneck; group commit or a
batched block write is required. The in-memory note map also grows with
the unspent set, so pruning/aggregation is a hard requirement for a
long-running chain.

## Rollup alternative

The on-chain rollup in `docs/rollup.md` stores ~96 B of state diff per
1-in-2-out transfer (one spent serial + two created note ids) plus an
amortized batch header. At 10 MB / 10 s:

```text
10 MB / ~100 B ≈ 100,000 tx per block
100,000 / 10 s ≈ 10,000 TPS
```

That is the settlement-layer ceiling; full note bodies, witnesses and
v9 proofs move to the DA layer. It requires the optimistic challenge/DA
machinery, not just the batch format.

## Practical answer

- **Current full-proof L1**: ~676 TPS for 1×2, ~490 for 2×2, ~132 for
  8×8, before network/block limits.
- **Rollup settlement L1**: ~10,000 TPS at 10 MB / 10 s, because only
  ~96 B of state diff hits L1 per transfer; full data still needs
  ~1.7 GB/s DA at that rate.
- **8-core patched parallel verifier**: ~3.8k / 2.7k / 0.74k TPS for
  1×2 / 2×2 / 8×8, if the link and block size allow it.
- **1 Gb/s network**: ~1.27k / 894 / 224 TPS respectively.
- **100 MB / 10 s block**: ~101 / 72 / 18 TPS respectively.
- To reach ~3.8k TPS for 1×2 you need roughly **4 Gb/s sustained**, a
  **~3.7 GB block every 10 s**, and ~**117 MB/s** of note writes, plus
  a parallel verifier and batched ledger writes.

The binding constraint for realistic block sizes is usually block
capacity, not the 8 CPU cores.
