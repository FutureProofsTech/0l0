# `0l0` Whitepaper (v0.3, Phase 1.2): Fixed-Relation Lattice NIZK

> Currency note (2026-10-12): the parameter table and §2 sketch below
> predate the v7 digest cutover (proofs send `H(t1)`, not `t1`) and the
> v8 pack-block removal (`u`/`v` gone, 1265 B wire). The §2 sketch is
> updated to v8; the §1 table keeps v3 values as history. Authority for
> current params/wire: `src/params.rs`, `src/proof.rs`,
> `paper/whitepaper.tex`.

## 1. Notation and parameters

`R_q = Z_q[X]/(X^D + 1)`, `D = 64`, `q = 1073750017 = 2^30 + 2^13 + 1`
prime, `q ≡ 1 (mod 128)`. Vectors over `R_q`; `⟨·,·⟩` is the coefficient
inner product (centered representatives, result mod `q`); `⋆` is the ring
product; `‖·‖∞`, `‖·‖₂` are over centered representatives.

| Symbol | Value | Meaning |
|---|---|---|
| `n × m` | `9 × 10` | Ajtai matrix shape over `R_q` |
| `β`, `B` | `1`, `64` | witness infinity / Euclidean bounds |
| `S`, `S'` | `13000`, `12972` | mask half-width / response bound |
| `w_c` | `26` | challenge weight (nonzero `±1` coeffs) |
| `τ` | `2` | independent rounds |
| retries | `8` | rejection attempts per round |
| proof | `7361 B` | `1 + 2·(2304+1200) + 288 + 64` |

Relation `R*`: public `(A, y, t)`, witness `w` with (i) `A·w = y`,
(ii) `‖w‖∞ ≤ 1`, `‖w‖₂ ≤ 64`, (iii) `⟨w,w⟩ = t (mod q)`.

## 2. Protocol (per round `j`, Fiat-Shamir compiled)

```
Prover (knows w):                          Verifier (knows A,y,t,π):
m ← H(tag‖w‖A,y-digests‖t‖ctx‖salt‖entropy) [legacy: m = salt]
r ← [-S,S]^640 (XOF mask base m)
t1 = A·r, d = H(t1)
 ── (d, z, s) ──►                      c = H(params,A,y,t,salt,j,d)
c ← expand (sparse ternary, wt 26)      c ← expand (recompute)
z = r + c⋆w
accept iff ‖z‖∞ ≤ S' else retry
── (d, z, s) ──►                     check H(A·z − c⋆y) = d ...... (L')
                                         check ‖z‖∞ ≤ S' ............ (B)
                                         check canonicality .......... (C)
```
(v8 wire: `version‖d‖z‖s`, 1265 B — no packing block, no `t1`
sections; history: v7 replaced `t1` sections with digests, v8 removed
the `u/v` packing scalars. The authoritative wire description is
`src/proof.rs` + `paper/whitepaper.tex`.)

Challenge space per round: `C(64,26)·2^26 = 2^85.06`; two rounds give
forking error `≈ 2^-170.1`.

## 3. Theorem 1 (Completeness)

*An honest prover with `R*(w)` outputs an accepting proof with probability
`≈ 0.81` (per-proof; `SamplingExhausted` otherwise, caller retries
with fresh salt).*

*Proof sketch.* Linear equation holds by `R_q`-linearity of `A`:
`A·z = A·r + c⋆A·w = t1 + c⋆y`. Bounds: `‖c⋆w‖∞ ≤ 26` (26 signed unit
products per coefficient), so per-coefficient acceptance is
`(2·12972+1)/(2·13000+1)` and independence across the mask gives
per-round accept `≈ 0.252` (measured 2–19/40, `response_acceptance_in_band`);
two rounds with 8 retries each fail with probability `≈ 0.19`
(measured 47/200 exhaustions, `b6_census_200_salts`; statistical gate
`≥ 38/60`, `full_proof_success_rate`). ∎

## 4. Theorem 2 (Knowledge soundness)

*From two accepting transcripts sharing `(t1, u)` with distinct challenges
`c ≠ c'`, either (INVERTIBLE) extract `w* = Δc⁻¹⋆Δz` satisfying all three
claims of `R*` exactly, or (VANISHING) obtain an SIS solution from the
zero NWC slot. Forgery without extraction needs transcript grinding at
`≈2^-170` (ROM) per attempt, each attempt additionally facing a
`q^{-576}` direct-equation barrier.*

*Proof sketch.* Same mask `r` (fork point) gives `Δz = Δc⋆w`. If `Δc` is a
unit, `w* = Δc⁻¹⋆Δc⋆w = w` follows algebraically and `A·w* = y` holds by
`R_q`-linearity; all three claims (linear, norms, packing) are then
checked on `w*` directly by the extractor — no slack bound is needed
(`docs/extraction.md` §3 explains why the earlier slack formula answered
the wrong question). Packing `⟨w*,w*⟩ = t` closes here: exact integer
equality on recovered material (see §1 there for why no verifier equation
can do it). Vanishing pairs are discarded (usability `≈ 1 − 64/Q` per
pair, measured); the SIS-case direction is noted but unneeded for the
conclusion. Empirical exhibit: `tests/tiny_extract.rs` checks all three
claims on all 488 usable pairs (488/488) with 0/2400 direct grinds;
invertibility frequency measured (`challenge_differences_invertible`,
0/200). Closed-form reduction constants explicitly out of prototype
scope (O2). ∎

## 5. Theorem 3 (Zero knowledge, quantified)

*Accepted responses are EXACTLY witness-independent: for fixed shift
`|s| ≤ S−B` (proven `≤ 26`, compile-time slack `28`), acceptance keeps
precisely the `(2B+1)` values mapping bijectively onto `[-B, B]`, so the
conditional output distribution is uniform with total-variation distance
ZERO (exhibited: `accepted_response_uniform_chi2`). Mask commitments
`(d, z)` and salts are functions of hedged uniform randomness only. The
former packing scalars `v = ⟨r,c⋆w⟩` and `u = ⟨r,r⟩` were REMOVED from
the wire after analysis showed their variance/joint distribution encodes
witness information (`w = 0` forces `v ≡ 0`; SR-2 OLS recovered 640/640
coordinates from `u` + `z` — v8 cutover, D16); no pack slots exist.*

*Computational hiding (mask recovery from the `t1` digest) sits in the unique-SVP
regime at gap `2^11.3` over GH (`docs/lattice-margin.md`) — no longer
marginal. Determinism: hedged proofs replay per (salt, entropy) pair
(callers rotate both; the salt-mask legacy path is feature-gated for the
differential). The unconditional joint union bound
(`640·26/26001 ≈ 0.64`, `tools/renyi.py`) is vacuous as a TV claim and is
NOT used; hiding rests on conditional-exactness plus abort locality
(rejection events never leave the prover) plus the mask leg above. ∎

## 6. Open-lemma list (exact status, Phase 1)

- O1: tail bound on `‖Δc⁻¹‖₁`. Status: CLOSED by analysis — unnecessary,
  since the extractor verifies directly on exactly-recovered material
  (`docs/extraction.md` §3); invertibility frequency measured 0/200.
- O2: quantitative forking reduction with our distributions. Status:
  structure + cases written, empirical side exhibited (488/488 three-claim
  recovery); closed-form numbers explicitly out of prototype scope.
- O3: module-lattice (slot-wise) attack surface. Status: ANALYZED interim
  (`tools/param_search.py`: per-slot δ-inversion fails everywhere; exact
  SVP finds only random kernel vectors) — Sage `lattice-estimator`
  confirmation is the Phase 1 gate input.
- O4: quantum rewinding for packing extraction. Status: OPEN — `R_chain`
  needs a verifier-checkable packing equation or auditor-accepted
  rewinding loss (`docs/qrom.md`).
- O5: XOF cascade vs seek mode. Status: CLOSED — migrated to official
  seek-mode XOF, pinned by 2 official extended-output vectors.
