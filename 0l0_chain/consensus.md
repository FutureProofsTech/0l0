# `0l0_chain` Consensus Constants and Ledger Rules (DRAFT 0)

## Constants (proposed — owner sign-off required, ★)

- ★ `MAX_AMOUNT = 2^20` (1,048,576 base units). Rationale: balance needs
  `(nin+nout)·MAX_AMOUNT < q ≈ 2^30`; with `8+8` notes the load is `2^24`
  (256× margin). Larger supply needs bigger `q` (new engine params),
  limb-splitting, or smaller note caps — an explicit future decision, not
  a silent overflow.
- `MAX_IN = 8`, `MAX_OUT = 8` notes per transfer.
- Merkle tree: BLAKE3, depth 32, leaf = `BLAKE3(flatten(cm))`
  (validator-computed, public).
- Address bytes: `pk` = 3 ring elements (768 B); serial `N` = 3 ring
  elements (768 B) (frozen v1: 3×4 submatrices — see `relation.md` §7).

## Context format (bound via the ctx path — exact bytes)

`ctx = cid ‖ proto_ver ‖ htx`, where:

- `cid`: 32 B chain id (genesis hash; distinct per chain — cross-chain
  replay fails closed by domain separation).
- `proto_ver`: 4 B LE (`0l0_chain` draft version; bump on any relation
  change — proofs do NOT cross versions).
- `htx`: 32 B tx body hash (covers all public inputs + `Rt` + outputs).

Recommended total ≤ 128 B (transcript ctx policy caps at 2048 B).

## Ledger rules (validators enforce, in order)

1. Shape: `nin ≤ 8`, `nout ≤ 8`, all fields present, proofs parse (vX only).
2. Membership: Merkle path for each `cm_in[i]` against current `Rt`.
3. Freshness: no `N_in[i]` in the nullifier set (reject duplicates =
   double-spend rejection).
4. Proofs: input-note proofs + output-note proofs verify under `ctx`;
   `A_v·Δrcv = Σcv_in − Σcv_out` (balance check).
5. Effects (atomic): insert `N_in[*]` into nullifier set; insert
   `cm_out[*]` into the tree (new `Rt`).

## Wallet duties (NOT consensus-enforced, documented for integrators)

- Fresh key per received note (one-key-one-spend carb — `relation.md` §4).
- Fresh OS entropy per proof (use hedged entry points).
- Unique `cid` per chain; never reuse salts.

## ★ Owner decisions — DECIDED 2026-10-10 (owner delegated)

1. `MAX_AMOUNT = 2^20` base units CONFIRMED (overflow margin 256×).
2. Chain-proof envelope ACCEPTED (~29.5 KB/tx typical at v7 — 12.5 KB proofs + leaf-ref inputs/outputs, 80 KB cap); aggregation
   research stays a separate project.
3. Implementation crate: **`sq-chain`** (Cargo forbids the leading digit
   of `0l0_chain`; matches the `sq-pq` convention; lives at `sq-chain/`
   in the same repo). Statement layer IMPLEMENTED (v0.1.0).
4. Address diversification: LATER (fresh-keys-per-note enforced by wallet
   + nullifier set now).
5. Fees: TRANSPARENT public fee output (balance `Σin = Σout + fee`,
   `MAX_FEE = 2^24`) — IMPLEMENTED in `sq-chain` validation (no ZK needed).
