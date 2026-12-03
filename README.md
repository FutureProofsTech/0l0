<div align="center">

# 0l0

### Post-quantum confidential transfers on lattice proofs — built from scratch in safe Rust

[![CI](https://github.com/FutureProofsTech/0l0/actions/workflows/ci.yml/badge.svg)](https://github.com/FutureProofsTech/0l0/actions)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Rust 1.99.0](https://img.shields.io/badge/rust-1.99.0-orange.svg)](rust-toolchain.toml)
[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)](src/lib.rs)
[![no_std](https://img.shields.io/badge/no__std-compatible-informational.svg)](src/lib.rs)
[![dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](Cargo.toml)

*No trusted setup. No elliptic curves. Nothing here for a quantum computer to break.*

</div>

---

> **Protocol status (2026-12-03): v9 is the only active protocol.**
> v8 source is frozen as a historical/differential reference; new work
> targets v9 only. See [`docs/v9-only.md`](docs/v9-only.md).

## What is this?

**0l0** is two things that belong together:

> The active target is the **v9 MLWE engine + mixed/transfer + Path-A
> range** stack. The v8 `R_bin`/`R_mixed` text below is retained as
> frozen historical context; it is no longer the development target.

1. **`sq-pq-core` + `sq-pq` — a post-quantum ZK proof engine.** The active v9 stack uses
   20×20 MLWE commitments over `R_q = Z_q[X]/(X⁶⁴+1)`: `R*` short-preimage
   proofs, per-note mixed proofs, and transfer-level balance plus Path-A
   unit range equations. `sq-pq-core` is the no_std/no-alloc proof core;
   the `sq-pq` facade owns mixed/transfer. v8 `R_bin`/`R_mixed` are frozen
   historical reference code.
2. **`sq-chain` — a confidential-transfer layer.** v9 keys, noisy
   addresses/serials, notes, `V9Tx` with transfer proof + Merkle/nullifier/
   spent validation. The v8 validator is frozen historical code.

```mermaid
flowchart LR
    subgraph ENGINE["sq-pq engine"]
        RSTAR["R* · short preimage"]
        RBIN["R_bin · binary witness"]
        RMIX["R_mixed · transfer notes"]
    end
    subgraph CHAIN["sq-chain statement layer"]
        NOTES["notes · nullifiers · Merkle tree"]
        TX["transactions + wallet"]
    end
    RMIX -->|"proves"| TX
    TX --> VALIDATE["validate: shape → membership → freshness → lookup → balance → proofs"]
    VALIDATE --> LEDGER[("ledger")]
```

## Numbers, not adjectives

Measured release builds on i5-14400F (see [`docs/benchmarks-full.md`](docs/benchmarks-full.md) for the full project benchmark and [`paper/whitepaper.pdf`](paper/whitepaper.pdf) §4):

| Relation | Proof size | Prove | Verify |
|---|---|---|---|
| `R*` (v8, prepared) | **1,265 B** | 115 µs p50 | **28.5 µs** |
| `R*` (v9 MLWE, 128-bit target) | **8,065 B** | ≈916 µs p50 | ≈485 µs |
| `R*_mixed` in/out (v9, prepared) | **28,361 / 16,297 B** | ≈672 / 392 µs p50 | ≈336 / 193 µs |
| `R*_transfer` 1×2 / 2×2 (v9, Path-A range) | **98,819 / 139,779 B** | ≈2.83 / 3.96 ms p50 | ≈1.47 / 2.02 ms |
| `R_bin` (v8) | **1,265 B** | same machinery | same machinery |
| `R_mixed` input (v7) | **3,385 B** | ~1.5 ms | ~410 µs unprepared / prepared in-chain |
| `R_mixed` output (v7) | **2,841 B** | ~1.2 ms | ~365 µs unprepared / prepared in-chain |
| 1-in-2-out transfer | **≈ 9.1 KB proofs** | ~5–10 ms wallet-side | **≈ 0.48 ms** (~2,000 TPS/core) |

v9 rows are the **active target**; their Path-A range equations are
verifier-enforced, but production tx/ledger wiring and independent review
are pending. v8 rows are frozen historical numbers.

Times: 2026-10-12 optimization pass (prepared matrices, sparse challenge
products, cached NUMS matrices; byte-identical outputs). Prepared
prove/verify APIs: `prove_ctx_hedged_prepared`, `verify_ctx_prepared`;
`R_mixed` has `*_prepared` counterparts used by the chain. Batch
verification (`verify_ctx_batch`) preprocesses `A` once per block
(31.7 µs/proof for 4-proof batches; no super-linear gain over the
prepared single-proof path).

Measured network capacity, 10 s blocks (full derivation in
[`0l0_chain/tps-estimate.md`](0l0_chain/tps-estimate.md)):

| Sustained TPS | Block | Server per validator | Disk/day (pruned, P2 policy) |
|---|---|---|---|
| 100 | 29.5 MB | 8 cores / 16 GB / 1 Gb/s | 0.26 TB (2.4 GB) |
| 250 | 73.8 MB | 8 cores / 16 GB / 1 Gb/s | 0.64 TB (5.9 GB) |
| 500 | 147.6 MB | 16 cores / 32 GB / 2.5 Gb/s | 1.28 TB (11.8 GB) |
| 1,000 | 295.2 MB | 32 cores / 32 GB / 2.5 Gb/s | 2.55 TB (23.5 GB) |

Gossip converges in-slot to 300 validators on the spec'd ports
(1000 TPS *requires* 2.5 Gb/s at 100+ validators — 7.66 s vs 7 s
budget on 1 Gb/s, computed not guessed). Confirmation ≈ one block.

> [!NOTE]
> Every figure above is measured, with the exhibit named in
> [`docs/results.md`](docs/results.md). Nothing on this page is projected.

## Quickstart

```rust
use sq_pq::commit::derive_matrix;
use sq_pq::prover::{prove, sample_witness_for};
use sq_pq::verifier::verify;

let a = derive_matrix(&[11; 32]).expect("matrix");
let (w, y, t) = sample_witness_for(&a, &[22; 32]);
let salt = [0x33; 32]; // callers rotate fresh salts per proof
let proof = prove(&a, &w, &y, t, &salt).expect("prove");
verify(&a, &y, t, &proof).expect("verify");
```

A full private transfer (spend with change, fee, end-to-end proofs,
validation) is worked in
[`sq-chain/tests/real_prover.rs`](sq-chain/tests/real_prover.rs).

## Security — proven, fenced, and published

| Claim | Exhibit |
|---|---|
| Completeness | Roundtrips + 200-salt census bands |
| Linear soundness (`2⁻⁸⁵` ROM) | 10,120-bitflip exhaustive sweep · 26,120-mutant mixed-in + 21,768 mixed-out sweeps · 20k-trial grinding game (0 accepts, digest fixed-point barrier) |
| Extraction | Tiny-model extractors 488/488, zero grinds |
| Second implementation | Independent Python model — byte-identical proofs (6/6 · 1/1 · 2/2 full vectors + 13/13 · 8/8 · 10/10 mutant agreement) |
| Formal bounds | Kani 11/11 harnesses VERIFIED, incl. 2 compositional `i128`-accumulator proofs + 3 mixed amount-bound harnesses (`docs/formal-bounds.md`) |
| Hash correctness | Official BLAKE3 KATs + XOF vectors, cross-checked vs `b3sum` |
| Hiding | χ² uniformity exhibit · ternary-secret legs unique-regime (gap `2²⁵⁺`) |
| Memory safety | Miri full-lib 46/46 (post-optimization) + v9 params 2/2; prior 37/37 + streaming-hash unit + `mixed_in_roundtrip` PASS (2541 s, v7 re-run) · libFuzzer 12.4M parse + 132M mixed-parse + 75M tx-deserialize, 0 crashes (corpora kept; R* parse corpus predates the v8 1265 B wire — reject-paths only until re-fuzzed) · post-optimization 61 s/target re-run: 6.17M verify-parse + 15.7k prove + 53.6M mixed-parse + 52.1M tx-deserialize, 0 crashes |
| Side channels | Branchless core (asm-verified) · Welch + dudect harness |
| Mutation-tested | Cutover re-triage rounds 1–5: 28/28 targeted kills · salt-shape blind spot found & fixed (round 1) · KAT-insufficiency shown (round 3) · v7 digest/recompute/schedule mutants executed live (round 4) · prune/order mutants executed live (round 5) |

> [!WARNING]
> **O-RANGE (open property, consensus-contained):** amount *range* is not
> proven at verify time (`|a| < 2²⁷` centered — not `0 ≤ a < 2²⁰`). Fenced by tripwire
> tests + three measured forgery exhibits (1.1M, q−100, non-monomial-ab — all
> accepted by the real verifier); honest APIs refuse `≥ 2²⁰`. But
> consensus does not need range: norm-checked balance forces exact
> conservation (SIS gap `2²¹`), killing inflation — residual is wallet
> mislabeling, met by receipt verification. Full analysis in
> [`0l0_chain/rmixed.md`](0l0_chain/rmixed.md) and
> [`docs/extraction.md`](docs/extraction.md) §7. Range-as-property stays
> open until Stern-grade machinery lands (v2 scope).

> [!IMPORTANT]
> Prototype, not production: no external audit · ROM soundness `2⁻⁸⁵` by
> owner decision (was `2⁻¹⁷⁰`) · QROM reduction heuristic · no lab
> side-channel evaluation. Known limits live in
> [`docs/negative-results.md`](docs/negative-results.md).

## Verify it yourself

```sh
cargo test                          # 131/131
(cd sq-chain && cargo test)         # 54/54, real proofs + file ledger included
cargo clippy --all-targets && cargo fmt --check
python3 tools/diff_vectors.py tools/diff_bin.py tools/diff_mixed.py
```

<details>
<summary><b>Full verification matrix (click to expand)</b></summary>

```sh
cargo build --no-default-features                 # no_std (+ thumbv7em, wasm32)
cargo kani --harness h_amount_block_exact ...     # formal bounds (docs/formal-bounds.md)
cargo +nightly fuzz run verify_parse -- -max_total_time=100
cargo +nightly miri test --lib                   # 37/37 on the v3 snapshot (+ mixed_in_roundtrip PASS)
python3 tools/renyi.py && python3 tools/svp_estimate.py
```

Papers with sources: [`paper/whitepaper.pdf`](paper/whitepaper.pdf)
(protocol, theorems, evidence) ·
[`paper/yellowpaper.pdf`](paper/yellowpaper.pdf) (formal wire + algorithms).
Design docs: [`docs/spec.md`](docs/spec.md) ·
[`0l0_chain/`](0l0_chain/) (relation, gadgets, consensus, TPS).

</details>

## Repository map

```
src/        zero-dependency engine: ring · hash · transcript · commit ·
            prover · verifier · proof · params · error — plus R_bin, R_mixed
sq-chain/   statement layer: keys · notes · nullifier · Merkle tree · tx ·
            wallet · real R_mixed prover/verifier — plus pipeline tests
0l0_chain/  chain spec: relation · gadgets · consensus · R_mixed design · TPS
tests/      130 engine tests: KATs · brutal red-team · audit · timing (dudect) ·
            canonical rules · properties · prover fuzz · extractor gates
tools/      independent Python model · tiny extractors · estimator scripts
fuzz/       libFuzzer targets (corpus kept)
docs/       spec · extraction · threat model · params · lattice margin ·
            QROM · audits · mutation log · results
paper/      whitepaper + yellowpaper (PDFs with LaTeX sources)
ROADMAP.md / FUTURE_ROADMAP.md — L1 program + post-L1 frontier, gated
```

## Roadmap

- **To L1 mainnet:** [`ROADMAP.md`](ROADMAP.md) — phases A–I
  (consensus, node, wallet, pruning P3, crypto verdicts, testnet,
  audits, economics, launch gates). Nothing ships without its gate.
- **Beyond L1:** [`FUTURE_ROADMAP.md`](FUTURE_ROADMAP.md) — money
  first (mobile wallet, stable asset, payments), rails second
  (channels, validium kit, recursion bet), programmable privacy
  third (covenants, credentials, dark-pool DEX), platform always
  (SDKs, grants, infra), research with kill dates. Sequenced on
  purpose: each horizon funds the next.

## Contributing

Bug reports with exhibiting reproducers (a failing test or script, never
prose alone) are welcome. Security-sensitive findings: please open an
issue with a minimal reproducer against the latest tagged version.

---

<div align="center">

*Built proof-by-proof, in the open. GPLv3 — see [`LICENSE`](LICENSE).*

</div>
