# 0l0 — Security Hardening & Testnet Readiness Plan (v2, source-informed)

**Repo:** https://github.com/FutureProofsTech/0l0 (`sq-pq` v0.5.1 / wire v7, `sq-chain` v0.1.0)
**Date:** 2026-10-12
**Supersedes:** `0l0-security-and-testnet-plan.md` (v1, written from docs only)

---

## 0. What changed since v1, and what this review covers

v1 was written from the README, `negative-results.md` and `ROADMAP.md`. This version adds a read of five source files:

| File | Lines | Read |
|---|---|---|
| `src/prover.rs` | 1290 | lines 1–~1000 (everything except the tail of the `tests` module) |
| `src/params.rs` | 131 | complete |
| `src/verifier.rs` | 260 | complete |
| `src/transcript.rs` | 140 | complete |
| `sq-chain/src/nullifier.rs` | 85 | complete |

**Not read yet** (they decide several conclusions below): `sq-chain/src/keys.rs`, the `R_mixed` prover/verifier, `src/commit.rs`, `src/hash.rs` (your BLAKE3), `src/ring.rs`, `src/proof.rs`, the chain validation/transaction code, `tests/forge_range.rs`, `docs/extraction.md`, `docs/lattice-margin.md`.

### 0.1 Confidence labels used below

- **[CODE]**: follows directly from the code I read.
- **[SIM]**: I additionally reproduced it numerically in a script (scripts are described in section 9 so you can rerun them).
- **[EST]**: my own rough estimate. It needs the official lattice-estimator or an expert before anyone relies on it.
- **[ASK]**: depends on a file I have not read.

### 0.2 Headline conclusion

The engineering discipline in this repo is real (differential Python model, mutation tests, Kani, fuzzing, domain separation, a context-bound and hedged API). But reading the code changes the picture in three ways:

1. **Four public prover entry points derive their masks from the public salt** (SR-1). Anyone who sees such a proof can recompute the mask and recover the witness. This is a code fix, but it is critical if `sq-chain` calls any of them.
2. **The published packing scalar `u` still leaks an exact equation about the witness** (SR-2), the same flaw that was fixed by deleting `v`. I reproduced it: about 700 proofs that reuse one witness give full recovery by ordinary least squares.
3. **The lattice parameters look designed for uniqueness, not hardness** (SR-3). The docs treat a large gap over the Gaussian heuristic as "deep unique-SVP", which is good for binding and extraction but makes the secret *easier* to find. Your own README puts the mask leg at `2^38–2^42`. My rough estimate for the witness and nullifier legs is lower still.

Plus a known weak soundness level (SR-4, `2^-85.1`, confirmed in `params.rs`) and a verifier that does not check ternary-ness, binary-ness or `t` (SR-5, which you already document as O-RANGE).

**Consequence for the plan:** crypto redesign moves to the front and is on the critical path to a *public adversarial* testnet. A liveness/consensus testnet can still proceed in parallel if it is explicitly labeled as non-confidential (section 6).

---

## 1. Findings from the source (SR-1 … SR-10)

Severity is for a confidential-transfer chain. IDs are new in v2.

### SR-1 — Critical [CODE] [ASK]: unhedged provers use the public salt as the mask seed

**What the code does.**
- `prove`, `prove_ctx`, `prove_bin` and `prove_bin_ctx` pass `mask_base: salt` into `prove_round`.
- `prove_round` derives the mask as `r = sample_mask(H(mask_base ‖ round ‖ attempt))`, with `attempt ∈ 0..8`.
- The same `salt` is written into the proof body (`finish_proof`, at `CHAL_OFF`) and the verifier reads it from there.

**Why it breaks hiding.**
- The salt is public, so anyone holding the proof can recompute the 8 candidate masks.
- For the right attempt, `z − r = c⋆w` is short (`‖·‖∞ ≤ 26`). The challenge `c` is recomputable, so `w` follows by one ring division or a linear solve.
- This turns a single proof into a full witness leak, with no lattice attack at all.

**Which entry points are affected.**

| Entry point | Mask seed | Safe? |
|---|---|---|
| `prove`, `prove_ctx` | public salt | **No** |
| `prove_bin`, `prove_bin_ctx` | public salt, and **no hedged variant exists** | **No** |
| `prove_hedged`, `prove_ctx_hedged` | `H(w ‖ salt ‖ entropy)` | Yes (see SR-1b) |

The `R_bin` provers are the range-gadget provers for `0l0_chain`. Their witnesses are the bit decompositions of amounts, so this would reveal amounts. `[ASK]` I have not seen which functions `sq-chain` and `R_mixed` call. If `R_mixed` is built on `prove_bin_path` or on the unhedged path, this is a confidentiality break today.

**SR-1b — hedge digest is incomplete.**
- `hedge_digest` is `H(w ‖ salt ‖ entropy)`. It does not bind `ctx`, `y` or `t`.
- The doc comment says all-zero entropy "degrades to witness+salt hedging, still better". For the *same witness and same salt* with a different `ctx`, the masks are identical.
- Then `z1 − z2 = (c1 − c2)⋆w`, which gives `w` by a ring division. Your own measurement says invertibility failures were 0/200.
- So entropy must be mandatory, fresh and internal, not a caller parameter.

**Fix (WS3):**
- Make the four unhedged provers `pub(crate)`/`#[cfg(test)]` (tests and the Python differential keep using them).
- Add hedged `R_bin` variants.
- Mask seed = `H(domain ‖ w ‖ y-digest ‖ t ‖ ctx ‖ salt ‖ OS-entropy)`, with the entropy obtained inside the library through an RNG trait, never accepted as a plain parameter.
- Make legacy `verify` and `verify_bin` unreachable from production builds (feature flag), since the docs already say "MUST use `verify_ctx`" but nothing enforces it.

**Gate:** a test that passes the same `(w, salt, ctx-A)` and `(w, salt, ctx-B)` to every public prover and checks the masks differ, plus a compile-level check that no unhedged prover is exported.

---

### SR-2 — High [CODE] [SIM]: the packing scalar `u` leaks an exact equation per proof

**What the code does.**
- `u = ⟨r,r⟩` is published in the proof (`PACK_OFF`).
- `z = r + c⋆w` is published. So `r = z − c⋆w` over the integers (`|z| ≤ 12972 ≪ q/2`).

**The leak.**
- `‖z‖² − u = 2⟨z, c⋆w⟩ − ‖c⋆w‖²`. Everything on the left is public. The value is about 10^6, far below `q ≈ 10^9`, so reduction mod `q` does not hide it.
- The code comment that removed `v` says `v` "encodes `‖cw‖₂`". But `‖z‖² − u = −2v − ‖cw‖²`, so keeping `u` keeps the same information. The comment's claim that "`(t1,u)` are exactly witness-independent" holds for each marginal, not for the joint distribution with `z`.

**Why it matters.**
- For `w = 0` the test `u ≡ ‖z‖²` is always true.
- More seriously, each proof gives one exact integer linear equation in the 640 unknown trits, `⟨c̃⋆z, w⟩ = (D + ‖cw‖²)/2`, where the error term `‖cw‖²/2 ≈ 5·10^3` is small compared with the coefficient scale (about `4·10^4`).
- **Simulation:** with a fixed ternary witness reused across proofs and responses sampled uniformly, ordinary least squares recovered 58.9% of coordinates from 300 proofs and **100% from 700, 1000 and 1500 proofs**.

**Scope.** This matters only when the same witness (or a component of it, such as a spend key or commitment randomness) is used in many proofs. `[ASK]` `keys.rs` and the chain code decide whether that happens. Even if not, it breaks the statement in the README that hiding is "statistical: exact" for the proof as a whole.

**Fix options (needs the owner of `docs/extraction.md`):**
1. Remove `u` from the wire and from the transcript. The verifier never checks it beyond range (`biased_packing_scalars_still_verify` pins that), so it only serves the extraction argument.
2. Replace it with a salted commitment `H(u ‖ blind)` that is never opened.
3. Implement the P5 follow-up (an aggregation check that does not reveal `u`).

Whichever is chosen, re-run the least-squares simulation as a regression test.

---

### SR-3 — Critical for confidentiality [CODE] [EST]: the lattice parameters are in the easy direction

**Parameters (`params.rs`):** `D=64`, `q=1,073,750,017≈2^30`, `N_ROWS=9`, `M_COLS=10` (so `n=576` equations, `m=640` unknowns), ternary witness (`‖w‖₂≈20.7`), mask uniform in `±13000`.

**The shape.**
- The q-ary lattice has `vol^(1/m) = q^(n/m) ≈ 2^27`, so the Gaussian-heuristic length is about `8·10^8` (nearly `q`).
- The witness has norm 20.7: a gap of **`2^25`** below that. The mask has norm `1.9·10^5`: a gap of **`2^12`**. The nullifier key (3×4 ring elements, ternary, `‖sk‖≈13`) has gap **`2^20.7`**, matching your "gap `2^20.5`".
- In the docs a large gap is described as "deep unique-SVP regime" and presented as a margin. A large gap makes the planted short vector easier to find: lattice reduction separates it once the gap exceeds roughly `δ^m`.

**Rough numbers [EST].** My script (standard primal uSVP condition, all columns used, no hybrid tricks) returns:

| Leg | n | m | gap over GH | my estimate | your docs |
|---|---|---|---|---|---|
| witness `A·w = y` | 576 | 640 | `2^25.2` | block size below ~40 (LLL-class) | not stated |
| mask `A·r = t1` | 576 | 640 | `2^12.1` | block size ~40, about `2^12` | `2^38–2^42` |
| nullifier `A_n·sk = N` | 192 | 256 | `2^20.7` | LLL-class | "deep unique" |

The estimates are cruder than yours (yours is higher for the mask leg), so treat the table as direction, not as a number to quote. The qualitative point does not depend on the estimator: **a 2^40-class cost is a break, not a margin**, and the other two legs look easier than the mask leg.

**Why the mask leg matters for zero-knowledge (v7).**
- The proof ships only `H(t1)`, but the verifier recomputes `t1 = A·z − c⋆y`. So anyone can compute `t1 = A·r` from public data.
- Then "find short `r` with `A·r = t1`" is an ISIS instance that any observer can attack. A solution gives `c⋆w = z − r` and hence `w`.

**What is and is not at risk.**
- **Binding** is statistical: no short nonzero vector exists below the GH length, so two different short openings cannot exist. This is the property the parameters were chosen for.
- **Hiding/confidentiality** is the weak side: amounts and keys committed as `A·w` (public `y`) are recoverable by lattice reduction at a cost your own README puts around `2^40`.
- `[ASK]` If public keys or note commitments are `A·sk`-style values, spend keys may be recoverable from public chain data, which would allow theft. `keys.rs` decides.

**Direction of the fix [EST].** Hardness grows with the number of rows `n` and with `m/n`, at the cost of larger matrices. In my rough model, reaching roughly 100–150 bits needs `n` on the order of 3000–4000 (about 5–7× today) with `m` about 1.2–1.5× `n`, which scales commit/verify cost about 30× and the proof by several KB. This number comes from a crude model that does not choose sub-dimensions optimally, so it is likely wrong in detail; it is only meant to show the order of magnitude (milliseconds, not microseconds). Alternatives for the specialist to compare:
- keep the small commitment for binding only, and add a separate noise-based (MLWE-style) hiding component;
- change `q` and ring degree;
- move hiding off the lattice commitment entirely (hash-based commitment inside a different proof structure).

**Gate:** a lattice-estimator report for every leg (witness, mask, nullifier, any `R_mixed` leg) with explicit target bits, and a parameter freeze only after it passes.

---

### SR-4 — High [CODE] [SIM]: soundness is `2^-85.1`, by deliberate step-down

**What the code says.**
- `TAU = 1`, `CHAL_WEIGHT = 26`. The challenge space is `C(64,26)·2^26 = 2^85.1` (I recomputed it).
- The comment in `params.rs` records an owner decision on 2026-10-10 to step down from `2^-170` (two rounds) to one round to halve the proof.

**Attack cost.**
- A forger without a witness picks any short `z` and any challenge `c`, sets `t1 = A·z − c⋆y`, and checks whether `c` equals the challenge derived from `H(t1)`. Success probability is `2^-85.1` per attempt.
- Each attempt costs a sparse multiply (26 rotations of 9 rows), a 2.3 KB hash and an XOF squeeze. My estimate is a few dozen hash-equivalents per attempt, so about `2^90` hash-equivalents in total [EST]. That is not a casual attack, but it is a long way below the usual 128-bit bar and within reach of a funded adversary.
- Against a quantum adversary, searching a `2^85` space with Grover-style speedup is about `2^42` sequential queries. The claim "post-quantum" needs the QROM discussion (D5) to state this explicitly.

**Levers (measure each in the benchmark harness):**

| Lever | Soundness | Cost |
|---|---|---|
| Raise `CHAL_WEIGHT` from 26 to about 44 | up to `2^98.1` (maximum for `D=64`; 40 → 97.8, 44 → 98.1, 48 → 96.8) | slack `MASK_BOUND − RESP_BOUND` must grow to ≥ weight; acceptance rate drops slightly; re-derive extraction and lattice margins |
| `TAU = 2` | doubles the bits (about `2^170` at weight 26, about `2^196` at weight 44) | about 2× proof size and verify time |
| Larger ring degree | bigger challenge space | rewrite of NTT/ring code |

**Recommendation:** weight about 44 with `TAU = 2` for mainnet; for the first public testnet, at least the weight increase and a written decision for `TAU`. Do not decide this before SR-3, because new dimensions change all costs.

---

### SR-5 — High [CODE]: the verifier does not check ternary-ness, binary-ness, or `t`

**What the code does.**
- `verify_round` checks exactly two things: `H(A·z − c⋆y) = d` and `‖z‖∞ ≤ RESP_BOUND`. It also checks canonical decoding and that the `v` slot is zero.
- `u` is range-checked only, `t` is only absorbed into the transcript. The test `biased_packing_scalars_still_verify` pins this.
- `check_relation_bin`'s binary equation and `check_relation`'s `‖w‖₂`, `‖w‖∞` and `⟨w,w⟩ = t` are enforced only inside the prover. The docstring says verification "establishes a SHORT preimage".

**Consequence.**
- A cheating prover can set `r = 0`, pick any preimage `w̄` of `y` with `‖c⋆w̄‖∞ ≤ 12972`, and the proof verifies. Entries of `w̄` can be hundreds or thousands, not 0/1.
- Because binding is statistical, `w̄` is the unique short preimage. For a range gadget, a non-binary `w̄` encodes an out-of-range or negative value, which is the usual inflation route.

**Status.** This is your O-RANGE item. The code confirms it is a real verifier gap, not only an open proof obligation, and that the "fence" is the only protection. The three measured forgeries in `tests/forge_range.rs` (not read) should be converted into regression tests that fail if the fence weakens.

**Plan:** D4 stays P0. For testnet, Path A (signed acceptance memo) is acceptable only with the explicit label "range soundness not provided by the proof system"; Path B (a real range proof) is a mainnet blocker.

---

### SR-6 — Medium [CODE]: nullifier design (`nullifier.rs`)

- `N = A_n·sk` depends **only on `sk`**. It is not bound to the note, its position, the chain id or a nonce. [ASK] If one key can own several notes, they all share one nullifier, and spending one marks the rest as double-spent (funds locked); if the design is "one key per note" it must be stated and enforced in the wallet.
- `N` is a **linear** function of `sk`: `N(sk1) + N(sk2) = N(sk1 + sk2)`. There is no PRF-style hardening, so relations between keys leak through public serials.
- Hiding of `sk` from the public serial has gap `2^20.7` (SR-3).
- The serial matrix seed is the constant `0l0-chain/serial/v0`, so a key reused on two networks gives the same nullifier. Derive it from the chain id.
- `serial_matrix()` calls `derive_matrix` on every `nullifier()` call (expensive XOF expansion) and `expect`s inside library code. Cache it, and return an error instead of panicking.
- `serial_id` is a plain hash of the flattened serial, which is fine, but add a domain tag.

**Plan:** WS7 (chain layer) must specify the note ↔ key ↔ nullifier relationship and test it, including the fork-switch and double-spend cases.

---

### SR-7 — Medium [CODE]: transcript hygiene (`transcript.rs`, `prover.rs`)

- `absorb` hashes `state ‖ label ‖ len16 ‖ data`. The **label has no length prefix**, so different `(label, data)` splits could in principle produce the same byte string. With the fixed constant labels in this protocol I found no exploitable case, but the construction should be length-delimited for the label too.
- The transcript's `pbytes` binds `D, Q, BETA, B_NORM, RESP_BOUND, TAU, PROOF_VERSION` but **not** `N_ROWS, M_COLS, CHAL_WEIGHT, MASK_BOUND`. `A`'s digest binds dimensions implicitly, but `CHAL_WEIGHT` and `MASK_BOUND` should be in a params hash so a build with different constants cannot accept the same proofs.
- Domain strings still say `sq-pq/v0.3/...` while `PROOF_VERSION = 7`. Harmless, but confusing for auditors; version them consistently.
- `verify_path` checks only bytes `PACK_OFF+4..PACK_OFF+8` as the zero `v` slot; that is correct for `TAU = 1` and wrong if `TAU` changes. Add a compile-time assertion tying the check to `TAU`.

---

### SR-8 — Low/Medium [CODE]: side-channel and secret handling

Good already: `centered` is branchless, `response_ok_n` is constant-scan, and the rejection loop's iteration count is the standard Dilithium-style leak.

To tighten:
- `inner_prod` uses `i128 %`. On some targets that compiles to a software routine with data-dependent timing. It currently touches public or mask-derived values, but it sits on the secret path in `check_relation`'s `t` computation for witnesses; use a fixed-width reduction.
- `prove_round` and `prove_path` clone/hold `w`, `r`, `cw` and seeds on the stack; there is no wiping, and `forbid(unsafe_code)` makes reliable wiping hard (decision D13 in v1 stands).
- `.expect(...)` in `sample_polys` is an unreachable-in-theory panic path in a secret-handling function; return the error.

---

### SR-9 — Informational [CODE]: things that are better than v1 assumed

- Hedged (`prove_hedged`, `prove_ctx_hedged`) and context-bound (`prove_ctx`, `verify_ctx`) variants **already exist**, with total domain separation between `R*`, `R*-ctx`, `R*-bin` and `R*-bin-ctx`.
- The challenge expansion samples positions uniformly (`byte % 64` is exact), and the fallback path is documented.
- `params.rs` has compile-time assertions for the proof size, packing width and slack.

So v1's WS3 ("make randomness hedged") is largely implemented; the remaining work is SR-1 and SR-1b: remove the unsafe entry points, finish the hedge and make entropy internal.

---

### SR-10 — Documentation drift [CODE]

- `params.rs` header says "Frozen v0.3 parameters", `N_ROWS 4→9` and `CHAL_WEIGHT 16→26` history, while the README shows older numbers (`4577 B`, `75 tests`, soundness `≈2^-130`, `q` description).
- The `q` comment says `107_375_0017 = 2^30 + 2^13 + 1`, which is a typo for `1,073,750,017`.
- The security table in the README should list `2^-85.1`, not `≈2^-130`.

---

## 2. Revised risk register

| ID | Risk | L | I | Score | Priority |
|---|---|---|---|---|---|
| SR-1 | Public-salt masks leak witnesses (unhedged and all `R_bin` provers) | 4 | 5 | 20 | **P0** |
| SR-3 | Lattice parameters too easy: commitments and keys recoverable | 4 | 5 | 20 | **P0** |
| SR-5 | Verifier does not check ternary/binary/`t` (range soundness absent) | 4 | 5 | 20 | **P0** (testnet: label; mainnet: fix) |
| SR-2 | `u` leaks an exact witness equation per proof | 3 | 5 | 15 | **P0** |
| SR-4 | Soundness `2^-85.1`, quantum erosion | 3 | 5 | 15 | **P0/P1** |
| SR-6 | Nullifier not bound to note/chain; linear; weak hiding | 3 | 4 | 12 | P1 |
| R7 | Consensus bugs (no consensus code exists yet) | 4 | 4 | 16 | P1 |
| R8 | Mempool/RPC DoS (1.83 ms/tx verify) | 4 | 3 | 12 | P1 |
| R9 | PQ signature sizes vs quorum certificates | 3 | 3 | 9 | P1 |
| R10 | Post-quantum note-delivery encryption unspecified | 3 | 4 | 12 | P1 |
| SR-7 | Transcript hygiene (label framing, params binding) | 2 | 3 | 6 | P2 |
| SR-8 | Side-channel and wiping gaps | 3 | 3 | 9 | P2 |
| R13 | Supply chain / release process | 2 | 5 | 10 | P1 |
| SR-10 | Documentation drift | 4 | 2 | 8 | P1 |

(R7–R13 are unchanged from v1 and use its IDs.)

---

## 3. Workstreams (revised)

### WS0 — Housekeeping, CI, performance gate (P0, 1–1.5 weeks)

Unchanged from v1 plus:
- WS0.8 Fix README/`params.rs` doc drift (SR-10) and add an auto-generated "current parameters" table from `params.rs`.
- WS0.9 CI check that the public API surface contains no unhedged prover (a `cargo public-api`-style script or a grep gate) once SR-1 is fixed.
- Keep the benchmark regression gate (fail on >5% p50 prove/verify regression or any proof-size change without a version bump). The upcoming parameter redesign will change numbers on purpose; the gate then records an explicit new baseline.

### WS3 — Prover randomness and API (P0, 1–2 weeks) — **now first**

| ID | Task | Exit gate |
|---|---|---|
| WS3.1 | Fix SR-1: make `prove`, `prove_ctx`, `prove_bin`, `prove_bin_ctx` non-public; add `prove_bin_hedged` and `prove_bin_ctx_hedged` | Public API listing shows only hedged provers |
| WS3.2 | Fix SR-1b: mask seed = `H(domain ‖ w ‖ y-digest ‖ t ‖ ctx ‖ salt ‖ entropy)` | Test: same `(w, salt)`, different `ctx` ⇒ different masks, for all provers |
| WS3.3 | Entropy internal: RNG trait with OS implementation for `std`, injected for `no_std`; refuse all-zero entropy | Test with a deliberately failing RNG: prover returns an error, never degrades silently |
| WS3.4 | Gate legacy `verify`, `verify_bin` behind a `legacy` feature (off by default) | Production build cannot call them |
| WS3.5 | Negative tests: with public salt and the old provers (kept under `cfg(test)`), a script recovers `w` from one proof (documenting the old failure), and fails against the hedged provers | Test pair committed |
| WS3.6 | Type-level hygiene: `Witness`/`SpendKey` without `Debug`/`Clone`; compile-fail checks | Checks green |

### WS1 — Parameters and cryptanalysis (P0, 5–8 weeks) — **expanded after SR-3/SR-4**

| ID | Task | Exit gate |
|---|---|---|
| WS1.1 | Run the Sage `lattice-estimator` on every leg: witness `A·w = y`, mask `A·r = t1`, nullifier, `R_mixed`; include hybrid and combinatorial attacks on the ternary secret and the sub-dimension optimization I did not model | Reproducible report `docs/lattice-estimator-report.md` with inputs, versions, outputs |
| WS1.2 | State the target explicitly per property: binding bits, hiding bits, key-recovery bits, soundness bits, classical and quantum | One table, signed by the owner |
| WS1.3 | Decide the parameter architecture (section SR-3 alternatives): same commitment for binding and hiding, or split | Design note with cost model |
| WS1.4 | Soundness: pick weight and `TAU` (SR-4), re-derive slack, acceptance rate, extractor norms | Table: variant ‖ bits ‖ proof bytes ‖ prove p50 ‖ verify p50 |
| WS1.5 | Fix SR-2 (remove or commit `u`) and re-derive the hiding argument for the **joint** transcript, not only for `z` | Updated `docs/extraction.md`; least-squares regression test green |
| WS1.6 | Module-lattice review for the splitting-friendly `q` | Review memo |
| WS1.7 | Freeze as the next wire version; bind a params hash (all constants) into the transcript (SR-7) | Frozen-params test, version bump |

**Performance note.** SR-3 implies a large increase in dimension. Expect verify time to move from about 80 µs toward milliseconds. That is still cheap, but it changes the capacity table (550 tx/s per core) and the 29.5 KB transaction size. Redo `tps-estimate.md` after WS1.7. If speed must be recovered: batch verification across a block, NTT table reuse, parallel verification.

### WS2 — Range soundness (P0 → mainnet blocker)

Per SR-5, the verifier gives no range guarantee.
- Testnet: Path A memo, with the label "range soundness provided by norm checks and tripwires only", plus regression tests of the known forgeries.
- Mainnet: Path B (a real range proof) or an external review that accepts Path A.

### WS4–WS6 (side channels, transcript, verification evidence) — adjusted

- WS4: add SR-8 items (fixed-width reduction in `inner_prod`, remove `expect` in `sample_polys`, wiping decision).
- WS5: add SR-7 (label length-prefix, params hash, version strings, `TAU`-dependent assertion). Re-run the Python differential after any transcript change (the Python model must be updated in lockstep).
- WS6: new regression tests: public-salt recovery (SR-1), least-squares recovery from `u` (SR-2), lattice-estimator results pinned as a doc check (SR-3), nullifier relations (SR-6).

### WS7 — Chain layer (P0/P1) — adjusted

Add to v1's list:
- WS7.11 Note ↔ key ↔ nullifier spec (SR-6): per-note keys or a nonce/position in the serial; chain id in the serial matrix seed; PRF-style hardening (hash the serial with a domain tag before it becomes the nullifier).
- WS7.12 Decide what is public about a key and note (`keys.rs`, not yet read). If a public key is `A·sk`, it is subject to SR-3.
- WS7.13 Confirm which prover/verifier functions `sq-chain` and `R_mixed` call; assert in a test that only `*_ctx_hedged` paths are reachable.

### WS8–WS14 — unchanged from v1

Consensus and networking (PQ signature sizes in quorum certificates, DoS pricing, deterministic simulation), node, wallet, storage/snapshots, supply chain, external review, and testnet operation are unchanged. Their timing is affected by the gating in section 6.

---

## 4. Sequencing (revised)

| Stage | Contents | Rough effort | Exit |
|---|---|---|---|
| 0 | WS0 | 1–1.5 weeks | CI, perf gate, README/docs fixed, `SECURITY.md` |
| 1 | WS3 (SR-1, SR-1b), `u` removal prototype (SR-2) | 2–3 weeks | No unhedged public prover; regression tests |
| 2 | WS1 (lattice-estimator, targets, architecture, soundness choice, freeze) | 5–8 weeks | Signed parameter table; new wire version |
| 3 | WS5/WS4 follow-ups, WS6 regressions, WS7.11–7.13 | 3–4 weeks | Transcript hygiene, nullifier spec, chain tests |
| 4 | Focused external crypto review (parameters, `sq-pq`, transcript) | 2–4 weeks elapsed | Findings closed or labeled |
| 5 | Consensus/network specs (WS8), node (WS9), wallet (WS10), ops (WS12) | 8–14 weeks (can start in parallel with 2–4 using placeholder parameters) | 24 h 4-node run, wallet journeys |
| 6 | Testnet-0 (liveness only, non-confidential) | can run once Stage 5 passes | see section 6 |
| 7 | Testnet-1 (public, adversarial, crypto claims) | 30+ days | exit gates from the ROADMAP + zero open critical findings |

---

## 5. Immediate actions (next 10 working days)

1. Open an issue "public-salt mask derivation in unhedged provers" and gate the four provers (SR-1). Check what `sq-chain`/`R_mixed` call.
2. Run the official `lattice-estimator` on the witness, mask and nullifier legs (SR-3). This decides everything in Stage 2.
3. Run my least-squares experiment against your real `Proof` bytes (decode `u` and `z`, compute `‖z‖² − u`) to confirm SR-2 end to end on actual proofs, then choose the fix.
4. Write down what the verifier does and does not check (section SR-5) in `docs/negative-results.md`, in plain words.
5. Decide the soundness target (SR-4) and put it in the parameter table.
6. Send me `keys.rs`, the `R_mixed` files, `commit.rs`, `hash.rs`, `ring.rs`, `proof.rs`, `tests/forge_range.rs`, `docs/extraction.md` and `docs/lattice-margin.md` for the second pass.

---

## 6. What "testnet-ready" means now

Two testnets, because the findings split the goals:

**Testnet-0 (liveness/consensus/ops, non-confidential).**
- Purpose: test the node, consensus, networking, mempool, wallet and operations, which do not depend on the final cryptographic parameters.
- Allowed with current parameters **only if** SR-1 is fixed (or the chain provably never calls the unsafe provers), and the banner states plainly: "amounts and keys are not confidential; range soundness not provided; may reset".
- Gate: the ROADMAP's 24 h 4-node run at 100 TPS, then a short public run.

**Testnet-1 (public, adversarial, crypto claims).**
- Requires: SR-1, SR-1b, SR-2 fixed; the SR-3 parameter table signed and frozen; SR-4 decided; SR-5 labeled (Path A) with regression tests; focused external review done; bug bounty live.
- Exit gates: the ROADMAP's 30 days at ≥99.5% finality liveness, one coordinated upgrade, no splits, plus no open critical or high findings from the bounty.

---

## 7. Decision register (additions to v1)

| ID | Decision | Recommendation | Needed by |
|---|---|---|---|
| D6′ | Soundness target (replaces D6) | weight ≈ 44 and `TAU = 2` for mainnet; at least the weight increase for Testnet-1 | Stage 2 |
| D15 | Parameter architecture for hiding (SR-3) | decide after the lattice-estimator report; keep binding small, hiding separate if cheaper | Stage 2 |
| D16 | What to do with `u` (SR-2) | remove from the wire unless the extractor needs it; otherwise commit and never open | Stage 1 |
| D17 | Key and nullifier model (SR-6) | key-per-note or nonce-bound serial; PRF-hardened nullifier | Stage 3 |
| D18 | Public API policy | only `*_ctx_hedged` provers and `verify_ctx`/`verify_bin_ctx` verifiers are public | Stage 1 |

All v1 decisions (D1–D14) remain.

---

## 8. Honest limits of this review

- I read five files, most but not all of the prover. A second pass on the files listed in section 0 may add, change or remove findings. In particular SR-1's severity and SR-2's scope depend on what `sq-chain` and `R_mixed` call and on whether witnesses are reused.
- The lattice numbers (SR-3) are from a rough script. I trust the sign (large gap means easy) and the order of magnitude of the weakness, not the specific bit counts or the redesign sizes. Use the official estimator.
- The quantum remark in SR-4 is a back-of-envelope statement about a `2^85` search; the right treatment is a QROM analysis.
- I did not compile or run your code. The simulation in SR-2 is a separate model of the equations, not a run against your binary.

---

## 9. Reproducing my numbers

1. **Challenge space** (SR-4): `log2(C(64,w)·2^w)` for `w = 26, 32, 36, 40, 44, 48, 52` gives `85.1, 92.7, 96.0, 97.8, 98.1, 96.8, 93.6`.
2. **Lattice gaps** (SR-3): `GH = sqrt(m/(2πe))·q^(n/m)`; compare with the secret norm. For `n=576, m=640`: `GH≈8.2·10^8`, witness norm `≈20.7` (`2^25.2`), mask norm `≈1.9·10^5` (`2^12.1`). For `n=192, m=256`: `GH≈2.3·10^7`, key norm `≈13.1` (`2^20.7`). Then apply the primal uSVP condition `sqrt(β/d)·‖t‖ ≤ δ_β^(2β−d−1)·vol^(1/d)` with `δ_β = ((πβ)^(1/β)·β/(2πe))^(1/(2(β−1)))`.
3. **`u` leak** (SR-2): sample a fixed ternary `w` (10 polynomials of degree 64), many sparse challenges `c` (weight 26), uniform `z ∈ [−12972, 12972]`, set `r = z − c⋆w`, `D = ‖z‖² − ‖r‖²`; the attacker's equation is `D/2 = ⟨c̃⋆z, w⟩ − ‖c⋆w‖²/2`. Regress `D/2` on the stacked vectors `c̃⋆z` plus an intercept, round, clamp to `{−1,0,1}`.
4. **Public-salt recovery** (SR-1): for `attempt` in `0..8`, compute `r = sample_mask(H(salt ‖ round ‖ attempt))`, then `c⋆w = z − r`; the right attempt gives `‖z − r‖∞ ≤ 26`. Run it against a proof from the unhedged `prove`.
