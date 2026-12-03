# Security Policy (`0l0`)

## Status: research prototype — NOT production, NOT audited

No external audit has been performed. Do not deploy for value that
matters. Testnet-0 (when it exists) runs under the non-confidential
label in `docs/range-acceptance.md`.

## Reporting vulnerabilities

Open a GitHub issue titled `[security]` with a minimal reproducer, or
mail the owner (`FutureProofsTech`). There is no bounty program and no
CVE process yet (tracked as R13). Do NOT open a public issue with live
key material or a mainnet-targeting exploit before the owner
acknowledges — describe the impact class first.

## Protocol policy

v9 is the only active protocol from 2026-12-03. v8 is frozen historical
reference code; see `docs/v9-only.md`. The v8 rows below are retained for
history and do not indicate active support.

## Supported versions

| Wire | Status |
|---|---|
| R* v8 (`PROOF_VERSION = 8`, 1265 B) | **FROZEN** historical/differential reference; no new work |
| v9 engine/mixed/transfer (`PROOF_VERSION = 9`) | **ACTIVE** development target; review/production wiring pending |
| R* v7 and earlier | REJECTED at parse (version gate); kept in git history only |
| Mixed v7 (`MIXED_VERSION = 7`, 3385/2841 B) | **FROZEN** historical reference |
| `legacy` cargo feature (salt-mask provers, non-ctx verifiers) | NEVER for production — Python differential and byte-pinned vectors only; enforced by `tools/api_gate.py` |

## Scope: reviewed, fenced, and open

- Reviewed in-tree: differential Python model, mutation testing,
  Kani harnesses, fuzz corpora, red-team log (`docs/redteam-log.md`).
- Fenced (tested, not proven): O-RANGE tripwires (`tests/forge_range.rs`,
  `mixed_zb_unconstrained_range_gap`), SR-1/SR-2 exhibits (fixed —
  records in `docs/redteam-log.md` v8 note).
- OPEN, explicitly: lattice-hiding bits (Sage estimator pending —
  `docs/lattice-estimator-brief.md`), range soundness by proof (Path A
  memo — `docs/range-acceptance.md`), mixed-`u` joint-distribution
  analysis (Stage-2 follow-up), QROM soundness loss, external review.
- v9-specific OPEN: written extraction/soundness review of the Path-A
  unit-quadratic range equations, transfer-balance extraction write-up,
  PRF-derived key/serial noise separation, production tx/ledger/wallet
  wiring, and Sage-based estimator certification of the final tree.

## Guarantees the code DOES make (fail-closed)

- Unsatisfied relations refuse before any bytes are emitted.
- Malformed wires reject at parse; mutated honest proofs reject.
- All-zero hedging entropy is refused (`Error::EntropyRequired`).
- Short contexts are rejected (chain-id extraction fails closed).
- Library code never panics on attacker input (`#[deny(warnings)]`,
  `forbid(unsafe_code)`, zero dependencies).
