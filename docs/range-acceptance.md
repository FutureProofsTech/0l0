# Range Soundness Acceptance Memo (Path A — Testnet-0 label)

Status: DRAFT for owner signature (WS2, per `0l0-security-and-testnet-plan-v2.md` §WS2).
Date: 2026-10-12.

## Claim being accepted (not proven)

The proof system (`R*`, `R_bin`, `R_mixed`) does NOT establish, at
verify time, that amounts are in `[0, 2^20)`, that binary witnesses are
binary, or that the packing equation holds. A verifier accepts any
short-encoded statement satisfying the linear equations — including
negative and over-range amounts. This is measured, not hypothesized:
three hand-forged over-range/negative/non-monomial proofs verify
(`tests/forge_range.rs`), and `z_b` flips verify
(`tests/rmixed.rs::mixed_zb_unconstrained_range_gap`). Plain-words
account: `docs/negative-results.md` ("What the verifier checks").

## What stands in for a range proof (Path A)

1. **Prover-side refusal.** Honest APIs check the relation BEFORE any
   bytes exist: `check_relation*` refuse non-ternary/non-binary and
   `≥ 2^20` amounts (`Error::UnsatisfiedRelation`). Pinned by
   `sq-chain/tests/real_prover.rs::oversize_amount_refused` and the
   `minus_one_coefficient_refused` / `mixed_refusal_paths` gates.
2. **Norm-checked balance.** Consensus verifies exact integer
   conservation with short correction (`‖Δrcv‖∞ ≤ nin+nout`): inflation
   via over-range, negative, or overflow vectors is dead up to SIS
   (estimator gap `2^21`). Residual of an over-range note is wallet
   mislabeling, met by receipt verification — never minting.
3. **Tripwires.** The forgeries above are kept as passing tests that
   MUST keep passing while the gap is open; if any fails, range may be
   closing and this memo must be revisited (each tripwire names the
   deletion protocol in its module docs).

## Explicit label (Testnet-0 banner)

> Amounts and keys are not confidential; range soundness is provided
> by norm checks and tripwires only, not by the proof system; the
> network may reset. Do not use for value that matters.

## Path to Path B (mainnet blocker)

A real range proof (verifier-checkable bit-ness + lattice linkage), or
an external review accepting Path A with rationale. Tracked as O-RANGE
in `0l0_chain/rmixed.md`. The Stern-grade sketch was evaluated and
rejected for v1 scope (novel NWC-challenge protocol design — see
`rmixed.md` O-RANGE); it is not made cheaper by wishing.

## Sign-off

Owner: ________________  Date: __________
