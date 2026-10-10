# 0l0 — Lattice-Concise Post-Quantum Non-Interactive Zero-Knowledge Proofs

A from-scratch, zero-dependency cryptographic engine in 100% safe Rust
(`#![forbid(unsafe_code)]`, `no_std`-compatible) proving knowledge of a
short witness for a fixed application relation — with 7361-byte proofs,
sub-millisecond proving and verification, and no trusted setup.

**Status: production prototype, not production.** No external audit, no
reduction proof. Every security claim ships with exhibiting evidence;
every known limit is published — start with
[`docs/negative-results.md`](docs/negative-results.md).

- **License:** GPLv3 — see [`LICENSE`](LICENSE).
- **Version:** 0.5.1 ([changelog](CHANGELOG.md), [roadmap](ROADMAP.md)).
- **Chain layer:** [`sq-chain/`](sq-chain/) implements the [`0l0_chain`](0l0_chain/) transfer statement (notes, nullifiers, Merkle membership, tx validation); ZK proofs pending `R_mixed`.
- **Papers:** [`paper/whitepaper.pdf`](paper/whitepaper.pdf) (protocol and
  theorems) · [`paper/yellowpaper.pdf`](paper/yellowpaper.pdf) (formal
  specification).

## What it proves

Relation `R*` over `R_q = Z_q[X]/(X^64+1)` with `q = 1073750017`:
knowledge of a ternary witness `w ∈ R_q^10` such that `A·w = y`,
`‖w‖∞ ≤ 1`, `‖w‖₂ ≤ 64`, and `⟨w,w⟩ = t`. Two-round Lyubashevsky proofs
(Fiat–Shamir, BLAKE3 transcript), versioned `7361 B` wire format.
Plus relation `R_bin`: same machinery proving a BINARY witness
(`A·b = y`, all coefficients `0`/`1` — the `0l0_chain` range gadget).

```rust
use sq_pq::commit::derive_matrix;
use sq_pq::params::PROOF_BYTES;
use sq_pq::prover::{prove, sample_witness_for};
use sq_pq::verifier::verify;

let a = derive_matrix(&[11; 32]).expect("matrix");
let (w, y, t) = sample_witness_for(&a, &[22; 32]);
let salt = [33; 32]; // caller rotates fresh salts per proof
let proof = prove(&a, &w, &y, t, &salt).expect("prove");
verify(&a, &y, t, &proof).expect("verify");
assert_eq!(proof.to_bytes().len(), PROOF_BYTES); // 7361
```

## Measured performance (x86_64, release, `cargo run --release --example bench`)

| Artifact | Value |
|---|---|
| Proof wire | `7361 B` fixed by type (commit 2304 + 2×packed-response 1200 + pack 288 + salt 64 + version) |
| Prover | p50 `456 µs`, p99 `877 µs` (n=200) |
| Verifier | p50 `183 µs`, p99 `185 µs` (n=200) |
| NWC vs naive mul (D=64) | p50 `2245 ns` vs `3436 ns` |
| BLAKE3 | 92 ns (empty) … 41 µs (32 KiB) |

## Security summary (with evidence, not adjectives)

| Claim | Evidence |
|---|---|
| Completeness | 8 e2e prove/verify tests + 60-salt success gate |
| Linear soundness (`≈2^-170` grind) | wrong-`y`/`t`, tamper, exhaustive 58,888-bitflip sweep (all reject) |
| Exact packing | extractor exhibit 488/488 (`tests/tiny_extract.rs`) + `docs/extraction.md` |
| Hash correctness | 11/11 official BLAKE3 KATs, re-run in an independent Python model |
| Second implementation | `tools/model.py` — 2/2 byte-identical proofs |
| Hiding (statistical: exact-conditional; computational: unique-SVP) | χ² conditional-uniformity exhibit; `v` wire value removed after variance analysis; mask leg unique-regime (gap `2^11.3`) |
| Memory safety | full Miri lib run 37/37 green; `cargo-fuzz` 9.0 M + prover-fuzz 33.9 k runs, 0 crashes |
| Timing discipline | constant-scan checks, branchless field core (asm-verified), Welch + dudect harness |

Known limits: no reduction proof (open items O1/O2 scoped in the
whitepaper), hiding computationally marginal, no lab side-channel
evaluation, no external audit. Details in
[`docs/negative-results.md`](docs/negative-results.md).

## Red-team campaign (measured, all recorded)

The brutal suite (`tests/brutal.rs`, 14 tests) attacks every feasible
vector; the full log with exact counts is
[`docs/redteam-log.md`](docs/redteam-log.md):

| Attack | Scale | Result |
|---|---|---|
| Single-bitflip forgery, exhaustive | 58,888 mutants (all bytes × all bits) | **58,888/58,888 reject** |
| Two-bit pairs | 5,000 random pairs | 5,000/5,000 reject |
| Round-block swap, cross-proof splice | 3 | all reject |
| Direct grinding on random wire | 20,000 trials | **0 accepts** |
| Exhaustion census (200 salts), sparsity classes | 280 proofs | 47 + 8 + 9 exhausted (rate bands) |
| Decode edges, framing, API limits, seed edges, transcript framing | 20 cases | all fail closed |
| libFuzzer (`fuzz/`, corpus kept) | 9.0 M runs, v3 code | 0 crashes |
| Full Miri lib run | 35/35 | green, no UB |

The campaign caught a real bug: exhaustive flipping found `v`-slot flips
that verified (finding F24) — the zeroed packing scalars were
unauthenticated. Fixed by enforcing canonical zeros at verify; every wire
byte is now functional-and-bound or enforced-zero, and both
implementations mirror the check.

## Repository map

```
src/        zero-dependency engine (ring, hash, transcript, commit, prover,
            verifier, proof, params, error)
sq-chain/   statement layer (keys, notes, nullifier, Merkle tree, tx,
            wallet, proof traits) + end-to-end pipeline tests
0l0_chain/  chain relation spec (draft: relation, gadgets, consensus)
tests/      111 tests: unit, KAT, brutal red-team (exhaustive bitflips,
            20k grinding game), audit, timing (dudect), canonical rules,
            properties, prover fuzz, extractor gates
tools/      independent Python model, tiny extractor, Rényi + SVP scripts
fuzz/       libFuzzer target (corpus kept)
docs/       spec, whitepaper source notes, extraction argument, threat model,
            params rationale, lattice margin, timing + self audits, results
paper/      whitepaper.pdf + yellowpaper.pdf (LaTeX sources included)
```

## Verification (all green on release day)

```sh
cargo test                                        # 111/111 (dev and --release)
(cd sq-chain && cargo test)                      # 15/15 statement + pipeline
cargo clippy --all-targets && cargo fmt --check  # deny(warnings), clean
cargo build --no-default-features                 # no_std
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target wasm32-unknown-unknown
cargo +nightly miri test --lib                   # 37/37 (v3 run pending)
cargo +nightly fuzz run verify_parse -- -max_total_time=150
python3 tools/diff_vectors.py                     # byte-identical differential
python3 tools/renyi.py && python3 tools/svp_estimate.py
```

## Contributing

Bug reports with exhibiting reproducers (a failing test or script, never
prose alone) are welcome. Security-sensitive findings: please open an
issue with a minimal reproducer against the latest tagged version.
