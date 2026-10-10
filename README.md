# 0l0 — Post-Quantum Confidential Transfers on Lattice Proofs

0l0 is a from-scratch **post-quantum zero-knowledge proof engine** and a
**confidential-transfer chain layer**, written in 100% safe Rust
(`#![forbid(unsafe_code)]`, `no_std`-compatible, zero runtime
dependencies). No trusted setup, no elliptic curves, nothing a quantum
computer gets for free: every hardness assumption is lattice-shaped.

Three proof relations share one engine (`sq-pq`), and a statement layer
(`sq-chain`) wires the third into real private transfers:

| Relation | Proves | Proof size | Prove / verify (release, i5-14400F) |
|---|---|---|---|
| `R*` (v4) | Short preimage: `A·w = y`, ternary `w` | **3,545 B** | 282 µs / 123 µs (p50) |
| `R_bin` (v4) | Binary witness: `A·b = y`, `b ∈ {0,1}` (range gadget) | **3,545 B** | same machinery |
| `R_mixed` (v6) | Confidential note: value + note commitments, address link, nullifier, amount element | **9,401 B** in / **7,385 B** out | ~2.8 ms / 532 µs in, ~0.57 ms / 418 µs out |

A reference 2-in-2-out private transfer is **≈ 34 KB** and verifies in
**≈ 2 ms** (~500 transactions/second per validator core).

> **Status: production prototype, not production.** No external audit.
> Range soundness is an open item (O-RANGE — amounts are proven bounded,
> not yet proven `< 2^20`; see below). ROM soundness is `2^-85` by owner
> decision (was `2^-170` at two rounds). Everything else in this README
> is measured, with the exhibit named. Start with
> [`docs/negative-results.md`](docs/negative-results.md) for what does
> *not* work.

- **License:** GPLv3 — see [`LICENSE`](LICENSE).
- **Version:** 0.5.1 ([changelog](CHANGELOG.md), [roadmap](ROADMAP.md)).
- **Papers:** [`paper/whitepaper.pdf`](paper/whitepaper.pdf) (protocol,
  theorems, measured evidence) ·
  [`paper/yellowpaper.pdf`](paper/yellowpaper.pdf) (formal wire + algorithm
  specification).

## How it works

**Engine (`sq-pq`).** Single-round Lyubashevsky proofs over
`R_q = Z_q[X]/(X^64+1)`, `q = 1073750017`: mask, commit, derive a
weight-26 sparse ternary challenge from a BLAKE3 transcript, respond
`z = r + c⋆w` with rejection sampling. Responses pack at 15 bits with
zero pad bits (compile-time asserted); `t1` commitments ride a
from-scratch NTT; the wire is exact — no reserved tails, every byte
functional-and-bound or enforced-zero (audit finding F24).

**Chain (`sq-chain`).** Notes are `(cv, cm, pk)`: `cv = A_v·rcv + a·1`
(key-free, so balance works), `cm = A_m·ρm + a·1 + A_pk·(pk‖0)` (binds
amount to recipient), `pk = A_p·sk`, nullifier `N = A_n·sk`, Merkle
membership (depth 32), transparent fees. `R_mixed` proves all of it in
zero knowledge; validators check shape → membership → freshness →
proofs → balance, all fail-closed:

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

End-to-end transfers on genuine proofs live in
[`sq-chain/tests/real_prover.rs`](sq-chain/tests/real_prover.rs).

## Security summary (claims with exhibits, not adjectives)

| Claim | Evidence |
|---|---|
| Completeness | Roundtrips across salts + 200-salt census bands |
| Linear soundness (`2^-85` ROM) | Wrong-statement, tamper, 30,856-bitflip exhaustive sweep (all reject); 74,248-mutant mixed sweep; 20,000-trial grinding game (0 accepts) |
| Exact packing / extraction | Tiny-model extractor 488/488 + `docs/extraction.md` (with exact scope: completeness direction) |
| Hash correctness | Official BLAKE3 KATs + XOF vectors, re-run in an independent Python model |
| Second implementation | `tools/model.py` — byte-identical proofs (6/6 R*, 1/1 R_bin, 2/2 R_mixed) + mutant agreement |
| Hiding | χ² conditional-uniformity exhibit; ternary-secret legs unique-regime (gap `2^25+`); `v` wire value removed after variance analysis |
| Memory safety | Miri lib run green; libFuzzer 9.3 M + 25.8 k runs, 0 crashes |
| Timing discipline | Constant-scan checks, branchless field core (asm-verified), Welch + dudect harness |
| Mutation-tested | Targeted re-mutation of every cutover-touched line 6/6 killed; salt-shape blind spot found and fixed globally |

**Open / accepted limits.** O-RANGE: amount *range* is not proven at
verify time (bounded `≲ 2^26`, not `< 2^20`) — fenced by tripwire test
`mixed_zb_unconstrained_range_gap`, honest APIs refuse `≥ 2^20`, full
analysis in `0l0_chain/rmixed.md`. `R_bin` binarity is short-preimage
only as implemented. QROM reduction heuristic (`docs/qrom.md`). No lab
side-channel evaluation, no external audit. Consensus is prototype
plumbing, **not deployable** until O-RANGE closes.

## Verification (all green)

```sh
cargo test                                        # 125/125
(cd sq-chain && cargo test)                       # 19/19 incl. real-prover pipeline
cargo clippy --all-targets && cargo fmt --check  # deny(warnings), clean
cargo build --no-default-features                 # no_std (+ thumbv7em, wasm32 targets)
cargo kani --harness h_amount_block_exact ...     # formal bounds (docs/formal-bounds.md)
cargo +nightly fuzz run verify_parse -- -max_total_time=100
python3 tools/diff_vectors.py tools/diff_bin.py tools/diff_mixed.py
```

## Repository map

```
src/        zero-dependency engine (ring, hash, transcript, commit,
            prover, verifier, proof, params, error) + R_bin + R_mixed
sq-chain/   statement layer (keys, notes, nullifier, Merkle tree, tx,
            wallet, real R_mixed prover/verifier) + pipeline tests
0l0_chain/  chain spec (relation, gadgets, consensus, R_mixed design, TPS)
tests/      125 tests: KATs, brutal red-team (exhaustive bitflips, grinding
            game, census), audit, timing (dudect), canonical rules,
            properties, prover fuzz, extractor gates, differentials
tools/      independent Python model, tiny extractors, estimator scripts
fuzz/       libFuzzer targets (corpus kept)
docs/       spec, extraction argument, threat model, params rationale,
            lattice margin, QROM, audits, mutation log, results
paper/      whitepaper + yellowpaper (PDFs with LaTeX sources)
```

## Contributing

Bug reports with exhibiting reproducers (a failing test or script, never
prose alone) are welcome. Security-sensitive findings: please open an
issue with a minimal reproducer against the latest tagged version.
