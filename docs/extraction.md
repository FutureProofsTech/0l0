# Extraction & Packing Closure (Q1 — the end of "PARTIAL")

## 1. Why no verifier equation can pin `⟨w,w⟩ = t` (kernel ambiguity)

Fix public `(A, y, t)` and any verifier predicate `E(d, c, z)`
computable from proof material alone (`d` = mask-commitment digest,
`c` = transcript challenge, `z` = response). Let `w'` be ANY witness with
`A·w' = y` (possibly `⟨w',w'⟩ ≠ t`). An adversarial prover runs the honest
prover algorithm on `w'`: it produces `(t1, c, z)` satisfying the
recompute-digest check `H(A·z − c⋆y) = d` (it holds by construction for
every `w'` with `A·w' = y`), the response bound, and canonicality.
Hence `E` accepts a proof whose witness violates the
packing claim. CONCLUSION: exact-equality packing cannot close through
verifier equations; it closes through knowledge soundness (rewinding
extraction), exactly as in Lyubashevsky/Dilithium-style analyses. (v8:
the former pre-challenge packing scalar `u = ⟨r,r⟩` is off the wire AND
out of the transcript — it leaked an exact witness equation per proof,
SR-2 — and the post-challenge scalar `v = ⟨r,c⋆w⟩` was already removed:
its variance encodes `‖cw‖₂`. See whitepaper §5.)

## 2. Rewinding extraction (per round) — CLOSED

Rewind a convincing prover to two accepting transcripts sharing the mask
commitment digest (same `r`) with distinct challenges `c ≠ c'`:
`z = r + c⋆w`, `z' = r + c'⋆w` (same `r` by the fork point).

- Case INVERTIBLE (`Δc = c − c'` a unit in `R_q`): recover
  `w* = Δc⁻¹ ⋆ (z − z')` and check `A·w* = y`, `‖w*‖` bounds, and
  `⟨w*,w*⟩ = t` EXACTLY (integer arithmetic on centered representatives).
  Exhibited: `tests/tiny_extract.rs` checks all three claims on all 488
  usable pairs — 488/488.
- Case VANISHING (`Δc` has an NWC-spectrum zero): the pair is discarded;
  usability holds with probability `≈ 1 − 64/Q` per pair (measured 0/200
  on full params, 488/552 usable on the tiny model where `Q' = 17` makes
  vanishing common — the exhibit covers both paths). Turning a vanishing
  pair into an SIS solution (zero-slot kernel relation) is noted as the
  classical Lyubashevsky-case direction but is NOT needed for the
  soundness conclusion: forking succeeds as long as usable pairs exist
  with overwhelming probability, which is measured, not assumed.

## 3. Slack: no slack needed (analysis correction)

An earlier revision stated a slack formula
(`‖w*‖∞ ≤ ‖Δc⁻¹‖₁·130944`) and listed the inverse-norm tail as open item
O1. That formula answers the wrong question: the extractor does not need
a BOUND on `w*` — it checks all three claims on the recovered `w*`
DIRECTLY (exact integer arithmetic). Since `Δz = Δc⋆w` holds algebraically,
an invertible `Δc` recovers the prover's witness EXACTLY
(`w* = Δc⁻¹⋆Δc⋆w = w`), and the checks then pass iff the prover knew a
satisfying witness. O1 is therefore CLOSED by analysis (with the tiny
exhibit as evidence), not by a tail bound. What remains measured: the
invertibility frequency itself (`challenge_differences_invertible`).

## 4. Grinding, precisely separated (both measured)

- Direct grinding (random `(t1, z)` vs transcript-derived `c`): each trial
  must satisfy `n·d` equations over `Z_q`. Tiny: `17^-8`/trial, measured
  `0/2400` (expectation `≈ 6e-7`). Full: `(2^30)^-576 = 2^-17280`/trial.
- Forking error (same commitment, fresh challenge): `1/|C|` per round.
  Tiny: `1/24` (exact, enumerated). Full: `1/(C(64,26)·2^26) = 2^-85.1`
  per round, `≈2^-85` over one round (v4 cutover halved TAU=2→1; pinned
  by `grinding_space_floor`).

## 5. Quantified items (final status)

- O1 (inverse-norm tail): CLOSED by analysis (§3) — no tail bound needed
  since the extractor verifies directly; invertibility measured (0/200).
- O2 (quantitative forking): structure + cases above, empirical side
  exhibited (488/488 three-claim recovery, 0/2400 direct grinds);
  closed-form reduction constants explicitly out of prototype scope.
- O3: see `tools/renyi.py` + `docs/lattice-margin.md` (closed with
  marginal verdict).

## 6. Measurement lessons (published mistakes)

- The first invertibility test used the CYCLIC spectrum and failed at pair
  3 — correctly so: weight-2 cyclic differences ALWAYS vanish
  (`ω^{i·d} = −1` solvable for every `d < 64`). The negacyclic (NWC)
  spectrum is the right question (`nwc_has_zero`); weight-2 negacyclic
  differences are provably always invertible (`ζ^d = ±1` impossible for
  `0 < |d| < 64`). Heuristics lose to measurement; both are recorded.

## 7. What extraction does NOT close (O-RANGE correction, 2026-10-10)

§1's impossibility argument cuts both ways, and §§2–3 overclaim in one
sentence: "the checks then pass iff the prover knew a satisfying
witness" proves extraction-COMPLETENESS (honest prover ⇒ checks pass),
not soundness (acceptance ⇒ valid witness exists). Rewinding a
convincing prover yields `w*` satisfying the LINEAR equations with
shortness-derived bounds — nothing more. Any NON-LINEAR property
(packing, binarity, amount consistency, amount range) is
extractor-CHECKED, not soundness-anchored: a prover whose responses
satisfy the linear equations + response bounds verifies, whether or not
any valid full witness exists. Status per property:

| Property | Verifier equation? | Proven at verify time? |
|---|---|---|
| Linear `A·w = y` + shortness | yes (per-row + bounds) | YES (standard forking) |
| Packing `⟨w,w⟩ = t` | no (v8: no packing scalars exist on the wire at all) | NO (admitted §1; the retired `biased_packing_scalars_still_verify` exhibited acceptance with false `u`, and the retired SR-2 OLS recovered 640/640 coordinates — both retired by the v8 removal, pinned by `v8_wire_has_no_pack_block`) |
| `R_bin` binarity | no (bound only) | NO — `R_bin` proves SHORT preimage; binary-ness is extractor-checked only |
| `R_mixed` bit↔element consistency | no | NO (same class) |
| `R_mixed` amount range `0 ≤ a < 2^20` | no (`z_b` bound-checked only; statement commits solely to the amount element) | NO — O-RANGE: proofs establish `|a*| < 2^27` centered only (response-level: `(c⋆ab)[k] = ±a·c[k]` for monomial `ab`, so `|a| ≤ M_MASK_A + M_RESP_A`; negatives included). Exhibited twice: `z_b` flips verify OK, and a hand-forged 60M-amount proof verifies (`tools/forge_range.py` + `tests/forge_range.rs`). A custom prover can validate ~2^27-scale amounts under cosmetic labels; since norm-checked balance forces exact conservation (SIS gap `2^21`), that mints nothing — residual is wallet mislabeling, met by receipt verification. Honest APIs cannot (`check_relation` refuses `≥ 2^20` pre-proof). |

A bound label or transcript absorb WITHOUT equation-use cannot fix this
(vacuous — the `yrc` precedent works only because the link equation
consumes it). A sound range needs Stern-grade binary machinery
(scalar-challenge quadratic cross-check), which does not adapt to NWC
challenges without novel protocol design — out of v1 scope, tracked as
O-RANGE in `0l0_chain/rmixed.md`. The chain overflow theorem holds via
norm-checked balance (exact integer conservation up to SIS) — no amount
bounds needed; prototype plumbing is complete and correct.
