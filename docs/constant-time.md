# Constant-time and speculative-execution note

Status: 2026-12-04, internal. This note records why the active v9
verifier has no secret-indexed memory access and why LFENCE is not part
of the proof core. It is not a formal constant-time proof and not a
microarchitectural audit.

## Scope

The threat model treats the following as **public**: statements `(cv,
cm, pk, n, recipient)`, commitments, challenges, digests, proof bytes,
context bytes, chain id, and Merkle paths. The following are **secret**:
witness blocks `b, a, sk, rv, rm`, noise blocks, masks, and hedging
entropy.

The verifier processes public data only. The prover processes secrets,
but runs in the wallet/owner process; prover-side timing is a separate
concern from verifier consensus behavior.

## Audit of the verifier path

- `sq-pq-core/src/v9/ring.rs`: all polynomial loops are fixed `0..64`
  and fixed matrix dimensions; indices are loop counters or public
  challenge positions. `.get()` is bounds-checked; no secret-derived
  index.
- `sq-pq-core/src/v9/commit.rs`: `commit_precomputed`, `add_noise`,
  `twisted_ntt_matrix`, and Gaussian elimination use fixed loops over
  public dimensions. `slots_invertible` branches on public matrix
  coefficients; the matrix is a NUMS/public value.
- `sq-pq-core/src/v9/prover.rs`: `check_relation` and `responses_ok`
  branch on witness/response values. These are prover-only gates.
- `sq-pq-core/src/v9/verifier.rs`: version, context length, transcript,
  and digest checks branch on public proof data.
- `src/v9/mixed.rs` / `src/v9/transfer.rs`: verification unpacks public
  proof bytes with `.get()`, recomputes commitments, and compares
  digests. The only secret-dependent branches are in the prover-side
  `sample_*`/`check_*` helpers and `unit_vector` (prover bit encoding).
- `sq-chain/src/v9.rs`: key/address/serial derivation uses secret key
  material in fixed loops; the serial cache is keyed by public chain id.
  Branches on ternary values are in witness construction, not
  verification.

No verifier table lookup, array index, or loop bound depends on a
secret. Consequently, a speculative load cannot target a
secret-dependent address through the verifier, and an LFENCE around
verifier memory accesses would not add a security property.

## Prover-side caveat

Rejection sampling in `sample_masks`, `sample_noise`, `sample_full`, and
`expand_challenge_full` has data-dependent iteration counts. The
sampled values are masks/challenges, not the long-term witness; the
mask seed is hedged with witness bytes, so prover timing can depend on
the witness. This is acceptable for the local wallet model but must be
revisited if proving is delegated to an untrusted service.

## Fences

- The proof crates keep `#![forbid(unsafe_code)]`; no asm/LFENCE is
  emitted there.
- `sq-pq-fence` is an optional, standalone crate with one audited
  x86-64 `LFENCE` intrinsic (and a compiler-fence fallback). It is not a
  dependency of the proof core, so the default build remains safe Rust.
- Use it only for defense-in-depth on platforms where a deployment
  threat model requires it; it does not replace the data-flow argument
  above.

## Measurements

`tools/dudect_v9.sh` runs a dudect-style Welch test on two valid output
proofs from different secret witnesses. At 10,000 samples on the
development host the last run measured `t = -0.425` (an earlier run
measured 4.351); both are below the threshold 10. This is a smoke test, not
a leakage certification.

## Residual risks

- Microarchitectural effects (port contention, cache conflicts from
  public addresses, frequency scaling) are not modeled.
- The prover-side rejection sampling timing is variable.
- No formal constant-time proof (e.g. ct-verif) or hardware evaluation
  has been performed.
