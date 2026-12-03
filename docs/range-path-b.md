# Path B: Sound Range Proof (design — not a research direction)

Status: DESIGN for owner pick (A or B1 below), then build. Date: 2026-10-12.
Supersedes the "Stern-grade sketch" paragraph in `0l0_chain/rmixed.md`
O-RANGE. Stern mechanics measured live (`examples/stern_proto.rs` —
12/12 verify, tampered responses reject in all 3 cases, class
predicate exhibited in isolation with all hashes matching).

Goal: the verifier becomes convinced that each note amount satisfies
`0 ≤ a < 2^20` (canonical residue) — by proof, not prover discipline
(Path A) — at the deployed soundness bar (`2^-85.1` ROM).

## 1. Structural lemma: no linear-only fix exists

A verifier predicate computed from proof material alone (`d`, `c`, `z`)
that accepts every honest binary proof also accepts a proof made by
running the honest prover on a moderately-small non-binary preimage
`w̄`. The kernel-ambiguity argument (`docs/extraction.md` §1, proved
for packing) covers binarity identically. Measured envelope: the three
forged witnesses sit in entries `O(10^2)` centered, i.e. amounts up to
`~2^27` — matching the O-RANGE bound. Corollary: range closes ONLY by
(A) new verifier-checked equations on `w`-derived quantities, or (B) a
challenge structure that forces bit-ness.

Linkage corollary (kills supplement architectures): two SEPARATE
proofs — a range supplement about bits `b̃*` plus the mixed proof
about `b*` — cannot be soundly equated at our bounds. Equating them
needs binding uniqueness covering the mixed-extracted `b*`, whose
entries scale with `‖Δc⁻¹‖` (up to `~q`), far above the uniqueness
floor (gap `2^10.3`). Hence: ONE proof, ONE witness, ONE extraction —
unified Stern (B1) or single-proof aggregation (A). A range supplement
"alongside" the mixed proof is unsound, however its bytes look.

## 2. Dead ends (do NOT propose these)

- Tighter response bounds / larger weight / `TAU = 2`: raise forgery
  cost, change nothing about which witnesses verify.
- Transcript absorbs without equation-use: vacuous (the `yrc`
  precedent works ONLY because the link equation consumes it).
- Bound tweaks on `z_b`: move the `2^27` ceiling, never reach `2^20`
  with binary-ness.
- Hash-based side proofs: do not bind to the lattice commitment.
- A range supplement proof next to the mixed proof: linkage corollary
  above — unsound at our binding gap.
- Smaller ring / bigger `q`: rescales the envelope, never closes it.
- Convolution consistency row (evaluated, dropped): encoding
  `a[0] − Σ2^k b_k` as convolutions works but needs a statement poly
  plus a consensus rule — strictly worse than §3 below.

## 3. Shared prerequisite: bit-riding amounts (exact, no new crypto)

Drop the amount element block: commit amounts ONLY through bits.
With `B(b) = Σ_{k<20} 2^k·b_k·X^k` (public linear map),
`cv = A_v·rv + B(b)·1⃗`, `cm = A_m·rm + B(b)·1⃗ + link`
(same riding shape as today, `B(b)` for `aval`). The amount IS
`Σ2^k b_k` definitionally — no separate amount element, no
consistency equation, no extra statement beyond today's shape.
Wallets compute `B(b)`; receipt verification recomputes it from
openings (same as now). Hiding posture unchanged (public offset in
an LWE commitment — same analysis as `aval`). Range then reduces to
exactly one claim: the 20 bit positions are binary (with §4/§5
machinery proving it).

## 4. Construction A (primary): exact-quadratic aggregation

Keep FS linear proofs; add checked quadratic aggregation for
`b_k² − b_k = 0` (20 diagonal forms per note; `R*` packing rides the
same machinery). LaBRADOR shape adapted to our ring/commitment:
commit cross-terms blinded, JL-project, FS-compile, check ONE
aggregate equation (equals 0 for honest provers — zero ZK leakage
by construction, unlike Stern §5). Immune to the linkage corollary
(single proof, single extraction). Soundness = base forking
(`2^-85.1`) + aggregation term (target `≤ 2^-128`; JL dimension
pinned in-build from LaBRADOR's theorems — the explicitly gated
build milestone, not pretended here). Sizes: projected openings +
auxiliary commitments only, est. `2–8 KB`/note (LaBRADOR-class). At
`+20 KB` per 4-proof transfer: `≈ 110 KB`/tx, `≈ 11 MB/s` at 100 TPS
pre-fanout — `≈ 70%` of the 1 Gb/s fanout-8 budget (`≈ 15.6 MB/s`;
current load `≈ 3 MB/s`). Wire-invasive (v9, one bump with the
parameter redesign).

## 5. Construction B1 (measured fallback): unified Stern

ONE Stern proof per note covering ALL mixed linear equations plus
the binary class — unified (linkage corollary forbids the supplement
shape), REPLACING mixed FS for ranged notes. Textbook 3-move Stern
(permutations + hash commitments over our Ajtai/BLAKE3), 146 rounds
(`(2/3)^146 = 2^-85.4`, recomputed; the "~215" in `rmixed.md` is the
128-bit figure). Constraint classes over the 25-poly witness
(1600 coeffs; amount element gone per §3): 40 bit-positions
(bits + random padding, exact weight 20 — hides popcount, see
below) shuffled together; all else permuted freely, unchecked.
Stern extraction is textbook (single fork, exact binary vector).

Measured (`examples/stern_proto.rs`, release, 640-dim core):
prove `≈ 109 µs`/round, verify `≈ 91 µs`/round; flat responses avg
`4448 B`/round (cases 3936/3936/5216). Production packing
(seed-compressed masks/perms, 15-bit responses, bit-packed binary
openings): `≈ 955 B`/round. Mixed-witness scale (1600 coeffs,
25-row relations) arithmetically (hashes linear in bytes, commits in
matrix size): `≈ 3100 B`/round → `≈ 445 KB`/note, prove `≈ 100 ms`,
verify `≈ 70 ms` per note (pinned by bench in-build). Per transfer
(4 notes): `≈ 1.8 MB` — fits `≤ ~5 TPS` on 1 Gb/s. No rejection
sampling anywhere (deterministic-time prove — the R1 channel dies).

Residual leakages (analyzed, not hidden): case-2 openings reveal the
permuted multiset — weight fixed at exactly 20 by random padding
(ZERO popcount leak; textbook Stern leaks `~4.4` amount bits, closed
here by design — padding bits are pure dummies, no linkage needed
since they enter no equation); ternary-key multisets leak `~10`
bits about single-use keys (infeasible to complete at `2^246`, key
retired on spend — accepted, documented). Stern responses need
hiding treatment (rejection or wide masks — prototype uses
statistical masking; production pins it).

## 6. Recommendation and build plan

Steady state is A (bytes decide at scale; zero-leakage aggregation;
no multiset residual). B1 is the sound interim for `≤ ~5 TPS`
(rigorous now, pure engineering — no novel math). Staged plan: build
B1 for Testnet-1 range soundness at reduced TPS while A is built for
mainnet scale; both share §3. Per construction: constraint encoding
→ extraction argument (new `§` in `docs/extraction.md`) →
implementation → byte-identical second model → sweep + tripwire
updates → focused review → wire freeze. Gates: aggregation term
pinned by test (A); Stern round count by formula and round
bytes/time by bench (B1, measured above); capacity table redone
post-freeze.

## 7. What this document does NOT do

No wire is cut here: A is wire-invasive (v9) and B1 adds a proof
type — both commit formats and sizes, so implementation starts on
owner pick, not unilaterally.
