# `R_mixed` Protocol Design v1 (LOCKED — implements `0l0_chain` notes)

> **v9 staged (2026-12-03):** `sq_pq::v9::mixed` is the per-note MLWE
> rebuild (28,361/16,297 B) and `sq_pq::v9::transfer` adds aggregate
> balance plus Path-A unit range equations (see `docs/v9-mlwe.md`).
> Production tx/ledger wiring and independent review are pending; v8
> remains the live wire. The v8 design below is unchanged.

Status: design locked by estimator search (`/tmp/rmixed_search.py` logic,
rerun via `tools/lattice.py` legs). Ternary secrets throughout — the
decision that makes one mask scale, one response bound, and v3-shaped
analysis all work at once. IMPLEMENTED: `sq_pq::mixed` (wire v5) +
`sq-chain/src/real.rs` (chain prover/verifier) + `sq-chain/tests/real_prover.rs`
(end-to-end pipeline on genuine proofs, green).

## Witness blocks (input note; output drops B1)

- B0 `b`: 1 poly, BINARY (amount bits, 20 used + 44 zero — `check_bits`:
  ternary pre-check + per-coeff `v·(v−1) = 0` sum-of-squares + literal-zero
  tail; pinned by Kani `h_bits_exact`).
- B0' `a`: 1 poly, AMOUNT ELEMENT (`[a,0,…,0]`, `a < 2^20`, rest zero —
  `check_amount_block`, pinned by Kani `h_amount_block_exact`; response
  bound `M_RESP_A`, pinned by Kani `h_amount_response_exact`). Linked to
  `b` by the consistency equation `a[0] = Σ2^k·b_k`, which is
  prover-side + extractor-checked ONLY (same open class as below —
  no verifier equation consumes `b`). Tiny-model exhibit
  `tools/tiny_mixed.py` (488/488 usable pairs extract on HONEST
  transcripts — extraction-completeness evidence, not a soundness
  argument; see `docs/extraction.md` §7).
- B1 `sk`: 4 polys, ternary (spending key; input only).
- B2 `rv`: 10 polys, TERNARY (value-commitment randomness).
- B3 `rm`: 10 polys, TERNARY (note-commitment randomness).

Ternary randomness is the load-bearing choice: hiding = ternary-secret
recovery (chain-note leg gap `2^25.0`, address leg `2^25.6` —
unique-regime on the in-house estimator, rerun 2026-10-10), shifts stay
small, masks stay `S_m = 16384`. (Big-secret alternatives collapse rate
or gaps — search output on file.) Commitments are computationally (not
statistically) hiding — stated, matching Dilithium practice.

## Equations (input note; output: E_cv + E_cm only)

- E_cv: `A_v·rv + a·1 = cv` (9 polys; amount element rides coeff-0 —
  identical to the chain `commit_value` encoding).
- E_cm: `A_m·rm + a·1 + A_pk·pk_pub = cm` (9 polys; `pk_pub` PUBLIC,
  zero-padded to 10; identical to chain `commit_note`).
- E_pk: `A_p·sk = pk_pub` (3 polys; same `pk_pub` — the linkage).
- E_N: `A_n·sk = N` (3 polys; same `sk` — ownership + freshness link).
- B0 binary + amount-block + consistency (above). All blocks
  ternary/bounded (`‖·‖∞ ≤ 1`); norm cap `M_NORM_SQ` defense-in-depth.

## Masks, challenges, responses

- Per block uniform `±16384` (S_m; amount block `±2^26`), one sparse
  challenge `c` (weight 26, same expansion), responses `z = r + c⋆secret`,
  accept `‖z‖∞ ≤ 16356` (amount block `≤ 2^26 − 2^20`).
- Honest rates (frozen bounds, corrected 2026-10-10 — the v1 draft
  omitted the amount-block factor): per-attempt ≈ 0.025 (output, 1408
  small coeffs + amount block at ≈ 0.37) / ≈ 0.015 (input, 1600 small
  coeffs + amount block); one salt (16 inner retries) proves w.p.
  ≈ 0.33 / ≈ 0.21. The chain prover wraps this in a 64-salt outer
  search (`SALT_SEARCH`; miss ≈ 1e-11 output / ≈ 2e-7 input — at TAU=1
  one salt is one round, so these per-salt figures stand as written,
  then the caller retries assembly with fresh note randomness). Search
  is prover-local: no soundness or wire impact (every salt is
  challenge-bound).
- Packing scalar `u = Σ_blocks ⟨r,r⟩` per round (output sums b/a/rv/rm
  only — no `sk` block; a model/RTL mismatch here was caught by the
  byte-identical differential and fixed). Same pack layout as R*:
  `u0 0 u1 0` + reserved; `v` slots zero.

## Transcript (domains v0.4, wire v5)

`sq-pq/v0.4/R*-mixed` (and `-ctx` with `ctx`): absorbs params (incl.
version) + rel label `R-mixed` + per-equation `A` digests + `y` set +
optional `ctx` + `salt` + `round` + per-equation `t1`s + `u`. No `t`
(binary equation has no free scalar — same as `R_bin`).

- Input `y` set: `ycv ‖ ycm ‖ ypk ‖ yn` (flat statements).
- Output `y` set: `ycv ‖ ycm ‖ yrc` (flat recipient — v5 CHANGE: the
  recipient was previously bound only through the link equation
  `A_m·z_rm + z_a + c⋆link_pub = t1cm + c⋆cm`; it is now ALSO
  challenge-bound, mirroring input-side `ypk`. Found by the chain
  integration test asserting recipient-swap rejection at the verifier
  level; differential `tools/diff_mixed.py` moved in lockstep,
  byte-identical under v5.)

## Wire (version 7 — digest cutover, 2026-10-11)

- Input: round `digests (32×4 = 128 B) ‖ z (3000+216 B)` =
  3344 B; proof `1 + 3344 + 8 + 32 = 3385 B` (one round; packing block
  is `u0 v0` only, challenge block salt only; v7 deleted the 6144 B
  `t1` sections — verifier recomputes, see `v7-digests.md`).
- Output: round `64 + 2736 = 2800 B`; proof `1 + 2800 + 8 + 32
  = 2841 B`.
- Reference 2-in-2-out proofs ≈ 12.5 KB (≈ 29.5 KB wire with
  leaf-ref inputs, statements, paths, Δrv), inside the 80 KB chain envelope
  with margin (was ≈ 33.6 KB proofs at v6, ≈ 68.2 KB at TAU=2).
- Version byte 7 (cutover signal; all relations share one wire revision —
  5/6 were mixed-internal). The version also rides the params block,
  so v6 proofs fail v7 verification twice over (version byte + challenge).
- Measured release (i5-14400F, frozen-vector single-salt draws): input
  prove ≈ 2.7 ms / verify ≈ 512 µs; output prove ≈ 1.2 ms / verify ≈
  365 µs (was 2.8 ms / 532 µs and 0.57 ms / 418 µs at v6; out-prove
  delta is frozen-salt draw luck — per-attempt work is unchanged).

## Security legs (locked config, `tools/lattice.py` legs)

| Proof | mask gap | kernel gap | dual | grind |
|---|---|---|---|---|
| Input (n=1600, m=1536) | 2^12.8 floor | 2^11.8 floor | vacuous (m<n) | 2^-85 ROM (TAU=1) |
| Output (n=1344, m=1152) | 2^9.7 floor | 2^8.7 floor | vacuous | 2^-85 ROM (TAU=1) |

Bars: unique-floor + gaps ≥ 2^8 + rate ≥ 0.05 + dual-vacuous + grind.
(S=32768 fails output-kernel 2^7.7; S=13000 fails rate. S=16384 unique.)

Chain-note hiding legs (ternary randomness, rerun 2026-10-10):
hide-tern (9×10, `B = √640`) gap `2^25.0`, bind-tern gap `2^10.3`,
addr-34 (3×4, ternary) gap `2^25.6` — all unique-regime (`beta=None`).

### Mixed-`u` joint-distribution analysis (owed, Stage-2 follow-up)

R* removed its packing scalar `u = ⟨r,r⟩` from wire and transcript in
v8 after least-squares recovered 640/640 witness coordinates from 1000
proofs (SR-2/D16 — the joint `(z,u)` distribution was
witness-dependent). The mixed proofs KEEP per-round packing scalars
(`packing_u_in/out` over the round's mask blocks, challenge-bound like
R* `u` was). No mixed-adjoint OLS has been run: the response structure
is multi-block with amount riding (`z_A` cancels in verification), so
the R* equation does not transfer verbatim — but "different shape" is
not "no leak". Owed before any confidentiality claim on transfers: a
mixed-adjoint least-squares exhibit against real mixed proofs (same
method as the retired R* one), then remove-or-commit the mixed `u`
scalars on its evidence. Until then, mixed `u` is a known,
labeled exposure, covered by the Testnet-0 non-confidential banner.

## Extraction (rewind architecture, exhibit required)

Same fork pattern as R*: two transcripts (same commitments, distinct
challenges) → recover all blocks via `Δc⁻¹` → check linear equations,
ternary bounds, binary equation, AND amount consistency. The exhibit
(`tools/tiny_mixed.py`, `RESULT invert=488/552 extracted=488/488
grind=0/2000`, gated by
`tests/tiny_extract.rs::tiny_mixed_consistency_total`) demonstrates the
extractor on HONEST transcripts (completeness). It is NOT a soundness
argument for the non-linear properties — see `docs/extraction.md` §7.
QROM/rewinding status: same as R* (quantified in the QROM analysis doc).

## O-RANGE — amount range unproven as a property (contained at consensus)

`R_mixed` as built proves linear equations + shortness: every validated
note opens to an amount ELEMENT with `|a*| < 2^27` centered. Why exact:
for monomial `ab = [a,0,…]`, `(c⋆ab)[k] = ±a·c[k]`, so `‖c⋆ab‖∞ = |a|`;
the cheater needs `ra` (`‖ra‖∞ ≤ 2^26`) with `z_a = ra + c⋆ab` inside
`±(2^26−2^20)`, forcing `|a| ≤ M_MASK_A + M_RESP_A < 2^27` — negatives
included. Response-level (verifier-enforced on every forgery attempt;
extraction slack is irrelevant to the ceiling). Keys/linkages bound. It does NOT prove
`0 ≤ a < 2^20`: `z_b` is bound-checked only (no verifier equation
consumes the bits — exhibited by
`tests/rmixed.rs::mixed_zb_unconstrained_range_gap`), the statement
commits solely to the amount element, and bit↔element consistency is
extractor-checked only. Threat (measured, not hypothetical): a custom
prover reimplementing the documented deterministic blocks validates
~2^26-scale amounts under cosmetic labels (validator checks labels
`< MAX_AMOUNT`, but labels are not proof inputs — balance runs on
commitments), minting spendable value once deployed. Honest APIs cannot
mint (`check_relation` + `commit_value`/`commit_note` refuse `≥ 2^20`
pre-proof — pinned by `real_prover.rs::oversize_amount_refused`).
Transcript/label binding cannot fix this without equation-use (vacuous);
a sound range needs Stern-grade binary machinery whose NWC-challenge
adaptation is novel protocol design — sketched and rejected for v1
(the scalar-challenge quadratic identity is vacuous without
cross-binding; Stern-ternary needs ~200 rounds).

### Conservation closes consensus WITHOUT range (shipped)

The old balance argument was vacuous: `A·Δrcv + fee = Σcv − Σcv'` with
unbounded public `Δrcv` is satisfied for ANY amounts by linear algebra
(T1 exhibit: `solved_delta_inflation_rejects` — equation holds, mint
passes). The fix is one norm check (`‖Δrcv‖∞ ≤ nin+nout` in
`balance_check`): honest openings are ternary sums, always within
bound; finding a SHORT `Δrcv` for a non-conserving target is SIS
(estimator gap `2^21` at the 8+8 bound, unique-regime). With it, every
validating transaction EXACTLY conserves true signed value (minus fee)
— no overflow cap, no amount bounds, no count or fee changes needed:
forgery needs a norm-`≤ 16` preimage of a public target under a NUMS
matrix, independent of witness sizes or conditioning. Inflation
(over-range AND negative-input vectors, including the exact `q`
overflow above) is dead up to SIS. Residual: cosmetic mislabeling
(amounts on receipts vs in commitments) — pure wallet griefing, met by
`wallet::verify_note_opening` (recompute-before-credit). O-RANGE stays
OPEN as a property (tripwires intact) but is NO LONGER a consensus
soundness item. Until O-RANGE closes,
`sq-chain` consensus is contained (norm-checked balance forces exact
conservation up to SIS — inflation dead; residual is wallet
mislabeling). Measured forgery: `tools/forge_range.py` crafts VALID input proofs
for amount 1,100,000 (above `MAX_AMOUNT`) and for `ab = [q-100]`
(centered −100) by running the exact prover pipeline minus the relation
asserts; `tests/forge_range.rs` feeds both to the real Rust verifier and
asserts acceptance (seconds, deterministic). Bigger positive amounts need
mask grinding (~1e7 tries at 60M, minutes in Rust).

Exact overflow vector (why negatives matter, not just big positives):
per-note `|a| ≤ M_MASK_A + M_RESP_A = 133,169,152`, so 8 maxed outputs
total 1,065,353,216 — short of `q` by 8,396,801, and pure-positive
overflow is UNREACHABLE (any 8 outputs sum `< q`). But centered amounts
include negatives: 8 inputs totaling −8,396,806 (e.g. seven at
−1,049,601 and one at −1,049,599 — all within bound, all verifying,
labels cosmetic) with fee 5 gives
`Σout − Σin − fee = q` EXACTLY, so balance holds mod `q` and validates
while net-minting ≈ 2^30 of true output value. The consensus overflow
theorem is not merely unwitnessed — it is constructively violated. Output-wire sweep: 21,768/21,768
constrained mutants reject (`mixed_out_wire_exhaustive_bitflip_constrained`).
This section, both tripwire tests, the forge gate, and
`docs/extraction.md` §7 are the fence: if range ever closes, all must
be updated together.

## v2 range paths (decision record, 2026-10-10 — design only)

Three paths were evaluated against the constraint that tests cannot
catch unsoundness (any candidate must be reviewable, not just green):

1. **Stern-permutation sidecar** (prove the 20 bits binary in a separate
   Stern proof per note + linkage to the mixed amount element):
   ~215 rounds for 2^-85 at 2/3 per round ≈ 65 KB per range proof,
   doubling tx size, PLUS the linkage step is unsolved (equality of
   committed vectors across protocols hits the same kernel obstruction
   as the main gap). Rejected for v2 scope: cost without closure.
2. **Trusted-setup range gadget** (Groth16/Plonk sub-circuit for
   bit-ness + lattice-linkage): small, fast, proven patterns — but a
   ceremony (months), a second engine with dependencies (ends
   zero-dependency/`no_std` purity), and above all it kills the
   project's post-quantum property for every transfer. Rejected unless
   the owner explicitly trades PQ for size.
3. **PQ-native folding** (LatticeFold/LaBRADOR-style accumulation of
   the whole block): preserves every property, one proof per block —
   but research-grade (2023–24), no audited implementation, and folding
   our NWC/Stern structure is novel protocol design. Track, do not
   build on yet.
4. **Stern-permutation range: CLOSED AS DEAD (measured 2026-10-10).**
   Stern reveals *permuted* bits; weighted amounts need *positions*.
   Measured: 3,560 distinct 20-bit amounts share weight 10 alone — weight
   (all a position-hiding verifier sees) cannot determine amount.
   Unary amounts cap at 64/instance; 2^20 needs 16k instances. No
   Stern variant escapes: position-hiding ⟂ weighted sums, structurally.
5. **General-circuit transparent ZK (MPCitH/Ligero-class) for the range
   sub-circuit: the only viable v2 direction.** Proves arbitrary circuits
   (range + linkage by construction, single circuit) with no setup and
   PQ from symmetric primitives — at ~100KB–1MB per proof and a new
   engine (months + external review). Not started; not startable soundly
   in-session. This is the v2 program when funded.

No path is approved. O-RANGE stays open with the fence above until one
is — that is the honest production state.

## Chain integration (`sq-chain/src/real.rs`, 2026-10-10)

- `MixedProver`/`MixedVerifier` implement the `proof` traits with genuine
  `R_mixed` bodies (opaque bytes; no openings inside). Statement
  pre-checks fail closed (`RealError::StatementMismatch`); relation
  pre-check rejects wide randomness (`RealError::Relation`); 64-salt
  search covers sampling (`RealError::Proving` on total miss).
- Salts are `H(ctx ‖ tag ‖ cv ‖ cm)` (+ nonce in the search) —
  deterministic per note body, test-stable.
- `TxInput` carries `pk` (public claimed address, `relation.md` §5
  `pk_in`): validator feeds it to `verify_input`, which binds it via
  the link equation + `ypk`. Tampered `pk` → `BadInputProof`.
- Fail-closed ordering pinned: inputs verify before outputs, so any
  body tamper (amount, recipient, cid) surfaces as `BadInputProof`
  through ctx-binding; output-statement binding (recipient/ctx) is
  additionally pinned at the verifier level (`RejectedProof`).
- `tests/real_prover.rs`: valid 100 → 70 + 25 + fee-5 transfer accepts;
  five negatives reject with the right errors; serialization roundtrip
  preserves validation; wide randomness fails closed; mismatched amount
  labels refuse with `StatementMismatch` (the prover is the enforcement
  point for label/commitment agreement).
