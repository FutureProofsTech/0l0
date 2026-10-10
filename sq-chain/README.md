# `sq-chain` — `0l0_chain` statement layer

Production statement/validation code for confidential transfers (see
`../0l0_chain/` for the relation spec). Zero-knowledge proofs are
NOT implemented here — [`src/proof.rs`](src/proof.rs) defines the stable
`TransferProver`/`TransferVerifier` traits the `R_mixed` protocol fills;
`tests/` carries a naive recomputation oracle (pipeline tests only).

## Layout

- `src/keys.rs` — spending keys, LWE addresses, rotation duties.
- `src/commitments.rs` — value/note commitments, amount codec, balance check.
- `src/nullifier.rs` — deterministic serials + ledger ids.
- `src/merkle.rs` — depth-32 membership tree + paths.
- `src/tx.rs` — tx type, canonical bytes, validator pipeline.
- `src/wallet.rs` — fresh-key-per-note helpers.
- `src/proof.rs` — stable proof traits (interface only).
- `tests/pipeline.rs` — end-to-end validation with the oracle.

## Verify

```sh
cargo test   # unit + pipeline (oracle), all green required
```
