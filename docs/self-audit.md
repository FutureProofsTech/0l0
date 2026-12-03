# Self-Audit Report (`0l0` — implementer audit, no external firm)

Date: 2026-10-12. Auditor: the implementer (agentic), module by module,
claims checked against code + exhibits, not docs.
Scope: `sq-pq` (params, commit, hash, ring, transcript, prover,
verifier, mixed, proof) + `sq-chain` (keys, nullifier, commitments,
merkle, ledger, tx/validate, real, wallet, proof).

## Standing limitation (not hidden)

A self-audit by the implementer shares the implementer's blind spots —
it does NOT replicate independent review. What it does replicate:
adversarial re-reading of every module, live exploit exhibits for the
critical findings (since fixed), differential second implementations,
and gates that keep fixed findings fixed. Prior passes live in
`docs/audit-log.md` (Q10, historical).

## Method per module

Read the code; state each load-bearing claim; verify by exhibit
(unit test, differential, KAT, arithmetic recompute, or targeted
fault test). Findings below are NEW in this pass (earlier findings:
SR-1…SR-10 fixed with live exhibits, recorded in `docs/redteam-log.md`
v8 note; F1…F23 in `docs/audit-log.md`).

## Module verdicts

| Module | Verdict | Evidence |
|---|---|---|
| `hash.rs` (BLAKE3 from scratch) | CORRECT | IV/schedule/`g`/feedforward/tree-split match the reference; official KATs (empty→1025, multi-chunk XOF to 8192) + `b3sum` cross-check to 100 KiB; XOF caps verified at every call site (≤2048); torn/empty-chunk paths asserted unreachable-by-construction |
| `ring.rs` (NTT/NWC) | CORRECT | naive↔NWC differential; root-order pins; `nwc_has_zero` uses the twisted (not cyclic) spectrum (F18 lesson kept) |
| `commit.rs` | CORRECT | fast==naive differential; NUMS recompute test; per-poly XOF domains at the 2048 cap |
| `prover.rs` / `verifier.rs` (R*) | CORRECT (post-fixes) | SR-1/SR-2 exhibits (fixed); 6/6 + 11/11 Python differential on v8 |
| `mixed.rs` prover + verifier | CORRECT (post-fixes) | linkage equation balances (`cm` carries the `pk` link — checked term by term); amount riding linear; `z_b` unconstrained by architecture (O-RANGE tripwire); 2/2 + 10/10 differential |
| `keys.rs` / `nullifier.rs` | CORRECT (post-fixes) | chain-bound serials pinned (`serial_chain_bound`); ternary gates; wallet rotation enforced + tested |
| `merkle.rs` | CORRECT | odd-count paths tested; file backend differential-tested (P1a) |
| `wallet.rs` | CORRECT | rotation enforced; receipt verification vs O-RANGE mislabeling tested |
| `tx.rs` `validate` | CORRECT | check order (bounds → root → membership → spent → lookup → balance → proofs); cosmetic-label residual consistent with the documented model (labels uncheckable without openings, never consumed by consensus) |
| `ledger.rs` stores | CORRECT (post-fixes) | repair/commit-ordering/rollback read in full; Bloom rebuild on open; cache invalidation on prune; torn-file fail-closed; merge patterns correct; 42 lib tests + mutation round 5 |

## New findings (this pass)

- **SA-1 — block-application composition rule (future node, WS9 input).**
  `mark_spent` is durable per call, but there is no atomic batch API:
  a crash between a tree commit and its spend marks leaves a
  committed-but-unmarked spend (double-spend hole on reopen).
  Composition requirement for the future node: mark spends BEFORE
  inserting leaves (the reverse order leaks bodies at worst, never
  mints), or replay unmarked spends of committed blocks on open.
  No code exists to fix — recorded here as a build constraint.
- **SA-2 — stale index entries after merge (informational, no change).**
  Tombstones drop from the folded set, so pre-prune base entries
  persist in the index. Safe by three independent backstops:
  leaf-verified reads (reused slots mismatch → `None`), the spent set
  (never pruned — pruned notes always report `DoubleSpend`), and
  determinism (identical op histories converge identically).
- **SA-3 — variable-time DIV/`__modti3` on secret-adjacent data.**
  Filed as accepted residual R3 in `docs/ct-audit.md` (no
  secret-dependent branches or memory accesses anywhere in ring ops;
  dudect-silent in situ; bandwidth negligible local-only). Full
  Barrett field arithmetic filed as future hardening. Deliberately NOT
  rewritten now: hot-path surgery for a non-measurable gain.
- **SA-4 — ct-audit rationale corrections.** The `add_mod/mul_mod`
  "wrapping, no branches" line overstated (conditional-sub +
  DIV, empirically silent); `inner_prod` row updated for the Barrett
  reduction; `u`-absorb row updated for v8. Verdicts unchanged.
- **SA-5 — secret-type `Debug` hygiene (fixed + gated).** Removed or
  redacted `Debug` on `MixedWitnessIn/Out`, `InputRandomness`,
  `OutputRandomness`, `Wallet` (both crates deny
  `missing_debug_implementations`, so redacting manual impls where
  forced); redaction pinned by unit tests; non-derivation enforced by
  `tools/api_gate.py`. `SpendKey`/`Address` keep `Debug` (test
  assertions need it; rationale in `keys.rs`).

## Explicitly NOT covered by this audit

- Lattice-hiding bits (needs the Sage estimator — brief ready).
- Path-B range proof (research, not yet designed).
- Consensus/networking/node behavior (do not exist).
- The `v1` decisions D1–D14 (different document).
- Fuzz nightly (needs the nightly toolchain; targets migrated to the
  deployment path, pending a nightly run).


## v9 addendum (2026-12-03, implementer audit)

Scope: `src/params_v9.rs`, `src/v9/{ring,commit,proof,prover,
verifier,mixed,transfer}.rs`, `sq-chain/src/v9.rs`,
`tests/v9_engine.rs`, `tests/v9_mixed.rs`.

| Module | Verdict | Evidence |
|---|---|---|
| v9 ring/NTT | CORRECT | roots pinned; NTT↔naive products; ternary challenge test; separate `-1` encoding (v8 expansion is NOT `-1 mod v9_q`) |
| v9 commit/matrix | CORRECT | 20×20 derivation deterministic; per-NTT-slot invertibility; noise range; prepared vs unprepared differentials |
| v9 R* engine | CORRECT (bounded claims) | 8,065 B wire; roundtrip/wrong-y/t/ctx/version; full 8,065 B byte-stride mutation; matrix-derivation cost measured |
| v9 mixed | CORRECT for the linear relation | 28,361/16,297 B; per-note equations; full-body mutation; statement/matrix/chain binding; the bit block was removed because an unconstrained response is malleable and does not prove range |
| v9 transfer | CORRECT for linear balance + Path-A range v1 | single full-field challenge; per-note + aggregate `t1`; unit-quadratic/amount equations; **unchecked-prover imbalance test rejected**; range-region mutation/wire-limit tests; 1×1/1×2/2×2/8×8 |
| v9 amount response | CORRECT hiding | full-field uniform mask + canonical `<q` packing makes `z_a` independent of the 20-bit amount; no norm bound (documented) |
| v9 chain model | MODEL (not production) | keys/addresses/serials/commitments; note and transfer prove/verify; `V9Tx::validate_linear`/`validate_consensus` check transfer proof + Path-A range + Merkle path + serial/spent set |

Fixes found in this pass: the mixed recipient absorption exceeded the
transcript cap (hashed instead); the unconstrained `b` block was removed
from the mixed wire; the aggregate balance `t1` initially carried the
amount mask and did not enforce the fee (corrected to `A·Δr_v + Δe`,
with the public fee in the verifier equation, pinned by the imbalance
test); chain `tx_ctx` now length-prefixes the chain id.

Remaining v9 blockers (not claimed): written Path-A range/extraction
review, production tx/ledger/wallet wiring, PRF-noise separation, and
Sage certification. The self-audit limitation at the top applies unchanged:
this is not independent review.
