# `0l0_chain` — Confidential Transfer Relation (design draft)

Target relation for `0l0` chain transfers: hidden amounts, key ownership,
double-spend resistance, set membership, cross-chain replay protection —
all over the v3 lattice engine, no circuit proofs anywhere.

Status: **DRAFT 0 — nothing here is implemented or analyzed.** This is the
Phase 0 exit work (the relation redesign the hardening plan demanded
before Phase 1 parameter estimation for chain use). Reading order:

1. `relation.md` — formal statement: keys, notes, nullifiers, validity.
2. `gadgets.md` — proving strategy per condition, incl. the `R_bin`
   binary-ness trick (integer math proven; verifier-side enforcement open — O-RANGE class) and the `R_mixed` work package (open).
3. `consensus.md` — constants, ctx format, ledger rules, owner decisions.

Parent docs: `docs/phase0.md` (target statement `S_chain`),
`0l0-hardening-plan.md` (phase gates). Implementation: `sq-chain/`
(statement layer, validation, wallet — production) + `R_bin` in the
engine (range-gadget building block, tested, differentials green).
Status (2026-10-10): `R_mixed` v5 is DESIGNED, IMPLEMENTED
(`sq_pq::mixed`), and WIRED into the chain (`sq-chain/src/real.rs`,
`tests/real_prover.rs` green on genuine proofs). Design details and
measured numbers: `rmixed.md`. OPEN SOUNDNESS ITEM: O-RANGE (amount
range unproven at verify time — `rmixed.md`, tripwire
`sq-pq/tests/rmixed.rs::mixed_zb_unconstrained_range_gap`;
consensus NOT deployable until it closes).
