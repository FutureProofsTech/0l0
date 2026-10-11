# `0l0_chain` Gadgets and Proving Strategy (DRAFT 0)

How each validity condition in `relation.md` is proven, what already exists
in the engine, and what must be built (`R_mixed` work package).

## R_bin: binary-ness from one quadratic equation (NEW, proven here)

**Claim.** Let `b ∈ R_q` with `‖b‖∞ ≤ 1` (ternary, 64 coeffs) and
`⟨b,b⟩ − ⟨b,1⟩ = 0 (mod q)`, where `1` is the constant-one polynomial.
Then every coefficient of `b` is `0` or `1` (as integers).

**Proof.** Over integers, `Σ_i (b_i² − b_i) = Σ_{b_i=−1} 2 = 2·N_{−1}`,
since `(−1)(−2) = 2` and `0`, `1` contribute `0`. We have
`0 ≤ 2·N_{−1} ≤ 128 < q`, so the congruence forces `2·N_{−1} = 0` over the
integers, i.e. `N_{−1} = 0`. ∎

**Why it matters.** Range proofs need bit-ness (`b_k ∈ {0,1}`), and the
engine (`R*`) already closes exactly one quadratic equation through
extraction. `R_bin` = `R*` with the packing equation generalized to
`⟨b,b⟩ − ⟨b,1⟩ = 0`: same architecture (extractor rewinds, recovers `b*`,
checks linear + bound + quadratic — the tiny-model exhibit pattern from
`tests/tiny_extract.rs` must be extended to the new equation). Amount
`a = Σ_{k<20} 2^k·b_k` links to the commitment's constant term (below);
the 44 unused bit positions are inert (binary-valid, no column, no
statement meaning — documented, not constrained).

**Cost:** one `R*`-shaped proof per ranged value (~7.4 KB at v3 sizes).

**Status correction (2026-10-10):** the Claim above is pure integer
mathematics (proven, stands). But "closes through extraction" does NOT
establish binarity at verify time: rewinding yields a SHORT preimage
(`A·b* = y` + bounds), and the quadratic is extractor-CHECKED
(completeness), not soundness-anchored — a prover answering from a
short non-binary preimage verifies (same open class as O-RANGE; see
`docs/extraction.md` §7 and the exhibited `R_mixed` case
`tests/rmixed.rs::mixed_zb_unconstrained_range_gap`). As implemented,
`R_bin` proves knowledge of a SHORT preimage; its use as a range gadget
(promised below for `cv`) is UNSOUND until a verifier-side binary
mechanism exists. Tracked alongside O-RANGE; do not wire `R_bin` into
consensus on the strength of this section.

## Value commitment and balance

- `cv = A_v·rcv + a·1` (key-free). Opening knowledge + range on `a` is one
  `R_bin`-shaped proof per note (witness block `b` binary via the equation
  above, randomness block bounded — see `R_mixed`).
- Balance: prover publishes `Δrcv` with `‖Δrcv‖∞ ≤ nin+nout`
  (norm-checked); verifiers check `A_v·Δrcv = Σ cv_in − Σ cv_out`. The
  norm check is load-bearing, not cosmetic: without it the equation is
  vacuous (any amounts balance via linear algebra — exhibited by
  `solved_delta_inflation_rejects`). With it, forging a non-conserving
  `Δrcv` is SIS (estimator gap `2^21`), and every validating transaction
  EXACTLY conserves true signed value — no overflow cap, no amount
  bounds, no count changes needed. Revealing `Δrcv` leaks nothing (fresh
  uniform randomness, amount-independent). Cost: one ring-vector check
  plus the norm scan, no proof bytes beyond `Δrcv` itself.
- Overflow safety is a CONSENSUS theorem, not cryptography: exact
  conservation holds for all validating transfers (norm-checked balance
  up to SIS) — enforced in code, not by constants.

## Note integrity (amount↔address linkage)

`cm = A_m·ρm + a·1 + A_p·pk_r`: the joint proof covers the `cv` equation
(same `a` via shared bit block `b`) AND the `cm` equation (same `a`,
public offset `A_p·pk_r`). Key substitution (mixing `a` from note A with
`pk` from note B) fails the joint equations. `pk_r` is public input, not
witness — no bound needed on it.

## Ownership and nullifiers

Per input note, the joint proof additionally covers `A_p·sk = pk_in`
(ternary `sk` block) and `N_in = A_n·sk`. Knowledge of `sk` IS spend
authorization (note-based design, cf. Zerocash — no signatures).
`N` determinism ⇒ double-spend = duplicate `N` ⇒ ledger rejection.
Hiding of `sk` from `(pk, N)`: ternary-secret recovery legs (new
instances for `A_p`, `A_n` dims — estimator work package).

## Membership without circuit proofs (key simplification)

`cm`, Merkle paths, and `Rt` are PUBLIC. Validators check paths
themselves (BLAKE3, depth 32). The ZK proof binds `cm` (and `Rt`) as
public inputs through the transcript + ctx — a proof about note X cannot
be replayed as a proof about note Y, and a membership path for X says
nothing about Y's key. NO hash-circuit proofs are needed anywhere: the
fixed-relation engine never sees a hash preimage as witness. (This is
what keeps `0l0_chain` feasible without a circuit engine.)

## `R_mixed`: the protocol work package (NOT yet designed)

Required relation (per note, composed per tx):

- Witness blocks: `b` (binary, via `R_bin` equation), `sk` (ternary,
  `‖·‖∞ ≤ 1`), `ρ`-family (bounded-large, `‖·‖∞ ≤ B_ρ` — same response
  machinery, second acceptance band).
- Linear equations over shared blocks: `cv` opening, `cm` opening
  (inputs+outputs), `pk` link, nullifier (inputs). One transcript binding
  all of them + ctx.
- Extraction: rewind architecture as `R*` (recover all blocks, check all
  claims incl. the `R_bin` quadratic). Tiny-model exhibit must be built.
- Parameters: `B_ρ` from hiding needs; `A_p`/`A_n` dims from estimator;
  challenge space re-derived for the larger statement (grind target
  `≤ 2^-128` ROM minimum, margin TBD).
- Size estimate (rough, v3-scale): input-note proof ~12–18 KB, output-note
  proof ~8–10 KB, 2-in-2-out tx ~40–60 KB + `Δrcv` + paths. The 10 KB `R*`
  envelope does NOT apply to chain proofs — new budget is an owner
  decision (`consensus.md`).

## What the engine already provides vs needs

| Need | Status |
|---|---|
| Ternary short-preimage proofs + extraction | EXISTS (`R*`) |
| Quadratic exact-equality via extraction | EXISTS (packing) → generalize to `R_bin` |
| Multi-equation transcripts + ctx binding | EXISTS (Phase 1.7 pattern) → extend |
| Mixed bound classes (`binary` / `ternary` / `bounded-large`) | MISSING — core of `R_mixed` |
| `R_bin` tiny-model exhibit | MISSING |
| Estimator runs for `A_v/A_m/A_p/A_n` instances | MISSING |
| QROM argument for `R_mixed` | MISSING |
| Second implementation / audit | Phase 3–4 |
