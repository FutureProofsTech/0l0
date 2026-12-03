# Full-project benchmark report

Date: 2026-12-03. Single-process, single-threaded, release (`lto = true`,
`codegen-units = 1`). Raw command output is in `benchmarks/raw/`.

> **v9-only policy:** v9 is the only active protocol from 2026-12-03.
> v8 rows in this report are retained as frozen historical/differential
> measurements, not active-target numbers. See `docs/v9-only.md`.

## Environment

| | |
|---|---|
| CPU | Intel Core i5-14400F (16 logical CPUs) |
| RAM | 31 GiB |
| OS | Linux (x86_64) |
| Rust | 1.99.0 |
| Profile | `--release`, LTO, 1 codegen unit |
| Dependencies | zero production dependencies |
| Timer | `std::time::Instant`, `black_box` around results |

CPU scaling was active (`lscpu` reported 31% of max at start); absolute
numbers are therefore conservative and runner-dependent. All p50s are
per-operation, not amortized unless stated. Prove numbers include
prover-local rejection-sampling retries (p99 tails are visibly higher).
v8 mixed prove scans caller salts; its minimum is much lower than p50.

## 1. Wire sizes

| Object | Bytes |
|---|---:|
| v8 `R*` proof | **1,265** |
| v8 mixed input / output | **3,385 / 2,841** |
| v8 1-in-2-out tx (body + proofs) | **24,325** (15,238 + 9,087) |
| v9 `R*` engine proof | **8,065** |
| v9 mixed input / output | **28,361 / 16,297** |
| v9 transfer 1×1 (Path A range) | **69,923** |
| v9 transfer 1×2 | **98,819** |
| v9 transfer 2×2 | **139,779** |
| v9 transfer max 8×8 | **558,915** |

`MAX_PROOF_BYTES` for v9 transfer is the measured 8×8 size, 558,915 B.

## 2. Type and heap sizes

| Type | `size_of` |
|---|---:|
| `Poly` (64 × u32) | 256 B |
| v8 `MatrixA` (9×10) | 23,040 B |
| v8 `Proof` | 1,265 B |
| v8 `MixedProofIn` / `MixedProofOut` | 3,385 / 2,841 B |
| v9 `MatrixA` (20×20) | 102,400 B |
| v9 `MixedProofIn` / `MixedProofOut` | 28,361 / 16,297 B |
| v9 `WitnessIn` / `WitnessOut` | 36,352 / 20,992 B |
| v9 `StmtIn` / `StmtOut` | 20,480 / 15,360 B |
| v9 `TransferProof` (Vec header) | 24 B |
| v9 `V9Note` | 56,324 B |
| v9 `V9TxInput` | 57,380 B |
| v8 `PreparedMixedIn` / `PreparedMixedOut` | 81,568 / 69,216 B |

v9 prepared contexts store five/three `Box<MatrixNtt>` (~0.5 MB heap
per input context, ~0.3 MB per output context); the structs themselves
are small.

## 3. Parser throughput

Exact-length zero/canonical buffers, 1,000 iterations:

| Parser | Length | p50 |
|---|---:|---:|
| v8 `Proof::from_bytes` | 1,265 | **32–43 ns** |
| v8 `MixedProofIn::from_slice` | 3,385 | **41–57 ns** |
| v9 `MixedProofIn::from_slice` | 28,361 | **≈0.5 µs** |
| v9 `TransferProof::from_slice` | 69,923 | **≈1.3–1.6 µs** |

Parsing is not a bottleneck; verification dominates.

## 4. Hash / XOF throughput

| Input | p50 | Throughput |
|---|---:|---:|
| 32 B | 74–102 ns | 0.31–0.43 GB/s |
| 1 KiB | 1.26–1.61 µs | 0.62–0.81 GB/s |
| 4 KiB | 5.52–6.97 µs | 0.59–0.74 GB/s |
| 64 KiB | 80–81 µs | 0.81–0.82 GB/s |
| 1 MiB | 1.24 ms | **0.84 GB/s** |
| XOF 2048 B | 2.05 µs | **1.00 GB/s** |

BLAKE3 is the dominant one-time cost for matrix digests and statement
hashing at the multi-KB v9 wire sizes.

## 5. Ring microbenchmarks

v8 ring (`D = 64`), 200 iterations:

| Product | min | p50 | p99 |
|---|---:|---:|---:|
| naive / small | 6.16 µs | 6.84 µs | 9.82 µs |
| NTT / small | 5.84 µs | 6.37 µs | 7.76 µs |
| naive / max coeffs | 4.59 µs | 7.66 µs | 12.3 µs |
| NTT / max coeffs | 2.95 µs | 6.97 µs | 7.72 µs |

At `D=64` the NTT is only modestly faster than schoolbook; it pays off
in matrix products (400/900 products) rather than a single poly mul.

## 6. v8 `R*`

Prepared matrix, 200 iterations:

| Path | min | p50 | p99 | max |
|---|---:|---:|---:|---:|
| prove (prepared) | 56.5 µs | **107.2 µs** | 349.3 µs | 352.8 µs |
| verify (prepared) | 29.2 µs | **29.5 µs** | 31.9 µs | 33.4 µs |
| batch verify (4) | — | **29.8 µs/proof** | — | — |

Unprepared path, 20/200 iterations:

| Path | p50 | p99 |
|---|---:|---:|
| prove (unprepared) | **241 µs** | 372 µs |
| verify (unprepared) | **128 µs** | 150 µs |

The prover p50 includes rejection sampling; the prepared path is the
deployment path used by the chain.

## 7. v8 mixed

Prepared contexts (`chain-A` input, output), p50 over accepted proofs:

| Path | min | p50 | p99 |
|---|---:|---:|---:|
| input prove | 177.6 µs | **1.04 ms** | 1.81 ms |
| output prove | 143.1 µs | **828 µs** | 1.46 ms |
| input verify | 97.1 µs | **97.5 µs** | 111.1 µs |
| output verify | 78.7 µs | **79.1 µs** | 92.9 µs |
| input prove unprepared | 1.38 ms | **2.27 ms** | 3.41 ms |
| input verify unprepared | 415 µs | **419 µs** | 442 µs |

Prove p50 is dominated by salt/rejection search; accepted-attempt minima
are ~178/143 µs. Verify is stable.

## 8. v8 chain transaction

Scenario: 1 input (100), 2 outputs (70 + 25), fee 5, real mixed proofs.

| Operation | p50 |
|---|---:|
| full `validate` (membership + spent + balance + proofs) | **433 µs** |
| serialize body+proofs | **2.59 µs** |
| deserialize body+proofs | **2.39 µs** |
| tx wire | **24,325 B** |

This matches the selected validation order: cheap shape/root/membership/
spent/balance gates before proof verification.

## 9. v9 engine (`R*` MLWE)

200 iterations:

| Path | min | p50 | p99 | max |
|---|---:|---:|---:|---:|
| prove | 889 µs | **897 µs** | 933 µs | 1.02 ms |
| verify | 485 µs | **489 µs** | 518 µs | 532 µs |

Proof: **8,065 B**. Matrix derivation is the dominant one-time cost.

## 10. v9 mixed

Prepared contexts, 50/200 iterations:

| Path | min | p50 | p99 |
|---|---:|---:|---:|
| input prove | 656 µs | **662 µs** | 1.06 ms |
| output prove | 378 µs | **381 µs** | 615 µs |
| input verify | 310 µs | **315 µs** | 403 µs |
| output verify | 181 µs | **184 µs** | 204 µs |

Wire: **28,361 / 16,297 B**.

## 11. v9 transfer with Path-A range

Prepared contexts. 1×2/2×2 prove n=20/50, verify n=100/200; 8×8 one
measured prove/verify.

| Shape | Wire | Prove p50 | Verify p50 |
|---|---:|---:|---:|
| 1×2 | **98,819 B** | **2.87 ms** | **1.48 ms** |
| 2×2 | **139,779 B** | **4.01 ms** | **2.04 ms** |
| 8×8 | **558,915 B** | **15.96 ms** | **7.56 ms** |

Prove p99 tails (1×2 5.08 ms, 2×2 10.1 ms) are rejection-sampling
tails. The range data is per note: `C_b` 20 polys, `t0/t1`, 20 unit
responses, dummy, noise response, and a 32 B commitment digest.

## 12. v9 chain transaction model

Scenario: 1 input (1000), 2 outputs (500 + 493), fee 7, Path-A range.

| Operation | p50 |
|---|---:|
| `V9Tx::prove` (uncached prepared pair) | **6.64 ms** |
| `V9Tx::validate_consensus` (uncached prepared pair) | **5.21 ms** |
| `build_note` (address+serial+commitments) | **489 µs** |
| proof wire | **98,819 B** |

The v9 model currently rebuilds/prepares matrices per call; the transfer
proof alone (prepared contexts) is 2.87/1.48 ms. Caching the v9
prepared pair and chain matrices is the obvious next optimization.

## 13. One-time setup costs

| Setup | p50 |
|---|---:|
| v8 matrix derive (9×10) | **250 µs** |
| v8 prepare matrix | **90.6 µs** |
| v9 derive 5 input matrices (20×20) | **7.95 ms** |
| v9 prepare input context (5 NTT matrices + digests) | **2.12 ms** |
| v9 prepare output context (3 matrices) | **1.26 ms** |

These are per-context, not per-proof; the chain caches v8 contexts and
should cache v9 contexts before production use.

## 14. Capacity projections

Wire-limited at 1 Gb/s (125 MB/s), single core verification:

| Object | Wire | Wire tx/s | Verify/core |
|---|---:|---:|---:|
| v8 1-in-2-out | 24,325 B | **5,138** | **2,309** (433 µs) |
| v9 transfer 1×2 | 98,819 B | **1,265** | **676** (1.48 ms) |
| v9 transfer 2×2 | 139,779 B | **894** | **490** (2.04 ms) |
| v9 transfer 8×8 | 558,915 B | **224** | **132** (7.56 ms) |
| v9 chain tx model 1×2 (uncached) | 98,819 B | 1,265 | **192** (5.21 ms) |

v8 remains the high-throughput testnet path; v9 pays for MLWE hiding and
the Path-A range proof.

## 15. Project verification at the time of measurement

| Gate | Result |
|---|---|
| Engine tests (release) | **144 root + 21 core = 165/165** |
| Legacy-feature tests | **169/169** |
| Chain tests (release) | **64/64** in 0.97 s |
| Clippy (all targets, legacy) | 0 errors |
| fmt | clean |
| docs / API gate / params table / `no_std` | clean |
| Fuzz (range-inclusive) | 4.97M parse + 176k transfer-verify, 0 crashes |
| Fuzz (pre-range, retained) | 61.8M + 9.7M parse + 400k verify, 0 crashes |

Runtime peak RSS of the benchmark binaries was 2.3–9.8 MB (largest:
v9 transfer), measured with `/usr/bin/time -v` on the built binaries.

## 16. Interpretation and limitations

- These are single-machine, single-threaded wall-clock measurements, not
  a production capacity certification. Shared-runner and CPU-scaling
  noise is visible in p99 tails.
- v8 mixed prove p50 is a salt-search/rejection distribution, not a
  per-attempt cost; minima and p50 are both reported.
- v9 Path-A range is verifier-enforced and locally tested, but the
  extraction/soundness write-up, Sage certification, production
  tx/ledger/wallet wiring, and PRF-noise review remain open.
- v9 chain numbers use uncached prepared contexts; the transfer row is
  the prepared-context reference.
