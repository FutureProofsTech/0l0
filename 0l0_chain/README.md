# `0l0_chain` — Confidential Transfer Relation (design draft)

Target relation for `0l0` chain transfers: hidden amounts, key ownership,
double-spend resistance, set membership, cross-chain replay protection —
all over the v3 lattice engine, no circuit proofs anywhere.

Status: **DRAFT 0 — nothing here is implemented or analyzed.** This is the
Phase 0 exit work (the relation redesign the hardening plan demanded
before Phase 1 parameter estimation for chain use). Reading order:

1. `relation.md` — formal statement: keys, notes, nullifiers, validity.
2. `gadgets.md` — proving strategy per condition, incl. the `R_bin`
   binary-ness trick (proven) and the `R_mixed` work package (open).
3. `consensus.md` — constants, ctx format, ledger rules, owner decisions.

Parent docs: `docs/phase0.md` (target statement `S_chain`),
`0l0-hardening-plan.md` (phase gates). Implementation: `sq-chain/`
(statement layer, validation, wallet — production) + `R_bin` in the
engine (range-gadget building block, tested, differentials green).
Next work (in order): `R_mixed` protocol design → estimator runs →
fill the proof traits → review. The ZK proofs do NOT exist yet.
