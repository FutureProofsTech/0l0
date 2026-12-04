# v9-only project policy

Date: 2026-12-03. Status: **ACTIVE POLICY**.

## Decision

`v9` is the **only active protocol** in this project. All new code,
tests, benchmarks, documentation, reviews and release work target v9.
The v8 tree is **frozen** as a historical/differential reference; no new
v8 features, fixes, parameter changes, benchmarks or release claims are
made from this point.

## What "frozen" means

- v8 source and tests remain in the tree for regression/history.
- v8 is not a product path and receives no new work.
- Existing v8 numbers in `docs/results.md` and the benchmark report are
  historical measurements, not the active target.
- Any CI/benchmark budget work from now on is v9-first; v8 tests may
  remain until they are retired, but they do not gate new v9 work.

## Active v9 surface

- `sq-pq-core`: no_std/no-alloc v9 ring, commitments, `R*` proof/verify,
  BLAKE3, transcript (physical split, 2026-12-03).
- `sq_pq::v9::ring` / `commit` / `proof` / `prover` / `verifier` (re-exported):
  20×20 MLWE engine, 8,065 B R* proof.
- `sq_pq::v9::mixed`: per-note input/output proofs (28,361/16,297 B).
- `sq_pq::v9::transfer`: transfer-level balance + Path-A unit range
  equations; 69,923–558,915 B depending on shape.
- `sq_chain::tx` / `ledger` / `wallet`: live v9 transaction pipeline,
  persistent note/spent storage, and v9 key rotation.
- `sq_chain::rollup`: compact rollup settlement state (optimistic L1
  direction; see `docs/rollup.md`).
- `sq_chain::archive`: local content-addressed archive/DA blob store;
  storage budgets in `docs/storage.md`.
- `sq_chain::v9`: 20-wide keys, noisy addresses/serials, notes,
  `V9Transfer`, `V9Tx`, Merkle/nullifier/spent validation.
- `docs/v9-mlwe.md`, `docs/security-128.md`,
  `docs/benchmarks-full.md` (v9 rows are the active target).

## Open v9 work (in priority order)

1. ~~Written extraction/soundness review of the Path-A unit-quadratic
   range equations.~~ **Done:** `docs/path-a-review.md`, with Z3/SymPy
   checks and a Creusot/AORAI split.
2. Sage-based official-estimator certification of the final v9 tree.
3. ~~Production `tx`/ledger/wallet wiring for v9.~~ **Done:** live
   `sq_chain::tx`/`ledger`/`wallet` are v9-native; v8 remains under
   `v8_tx`/`v8_ledger`/`v8_wallet` as frozen reference.
4. ~~Prepared-context/matrix caching for v9 chain operations.~~ **Done:**
   cached per chain id (bounded) for transfer and note prove/verify.
5. PRF-derived key/serial noise separation review.
6. ~~v9 vectors and Python differential model.~~ **Done:** differentials
   are byte-identical (6/6 proof, 1/1 bin, 1/1 mixed).
7. Independent audit and Sage certification (external).

## Non-goals

- No new v8 work.
- No v8 parameter or wire changes.
- No claim that v8 is audited or 128-bit.
- No claim that v9 is audited/mainnet-certified until (1) and (2) land.
