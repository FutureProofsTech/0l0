# Red-Team Log — brutal campaign (v3: 2026-10-10, measured, no editing of failures)

Environment: x86_64 (i5-14400F), rustc 1.99.0, `0l0` v0.4.0-dev (v3 params),
dev profile unless noted. Every entry below ran; counts are exact assertions
in `tests/brutal.rs` (plus cited suites), not estimates. v2 campaign
(2026-09-30, 36,616-bitflip) is superseded by the v2→v3 cutover (new params,
new XOF, new wire); its F24 finding stays recorded below.

## B-series (`tests/brutal.rs`, 14 tests)

| ID | Vector | Method | Trials | Result |
|---|---|---|---|---|
| B1 | Single-bitflip forgery | all 7361 bytes × all 8 bits flipped, one at a time (v3; v4: 3545 B → 30,856/30,856 reject) | 58,888 | **58,888/58,888 reject** |
| B2 | Two-bit forgery | 5000 random distinct position pairs, 1 bit each | 5,000 | **5,000/5,000 reject** |
| B3 | Round confusion | swap round-0 ↔ round-1 body blocks | 1 | reject (round index bound) |
| B4 | Cross-proof splice | `t1_0` transplant between two proofs (same `y`), both directions | 2 | reject both |
| B5 | Direct grinding | fully random 7361 B wire (version fixed; half with zeroed reserved) | 20,000 | **0/20,000 accepts** |
| B6 | Exhaustion census | 200 distinct salts, honest proving | 200 | **47 exhausted** (band 10–70; expect ≈ 38) |
| B7 | Sparsity classes | zero witness vs dense witness, 40 salts each | 80 | **8 + 9 exhausted** (expect ≈ 7.6 each) |
| B8 | Mask entropy | `z`-region byte distance across two salts | 1 | **1196/1200 bytes differ** |
| B9 | Decode edges | `t1` coeff `= Q`; pack scalar `= 0xFFFFFFFF` | 2 | both `MalformedEncoding` |
| B10 | Framing | lengths 0 / 7360 / 7361 / 7362 / 4577 | 5 | only exact length parses |
| B11 | API limits | 32769 B hash; 2049 B XOF out; 65 B label; 4097 B absorb; 0x00/0xFF matrix seeds | 6 | all fail closed / derive fine |
| B12 | (in B11 file section: seed edges) | — | — | deterministic + reduced + distinct |
| B13 | Transcript framing | `("ab","c")` vs `("a","bc")`; tag separation | 2 | diverge |
| B14 | Zero witness | `(w=0,y=0,t=0)` proves ×2 salts, verifies, diversifies | 2 | accept + diversify |

## Prior suites (re-verified this campaign)

- 65-pos sampled sweep (`prove_verify`): reject (kept; B1 supersedes with
  58,888 exhaustive).
- Wrong-`y`/`t`, tamper ×2, prover refusal, version/truncation, norm
  edges, grinding floor `C(64,26)·2^26 ≥ 2^85` (two rounds `≥ 2^170`), salt
  determinism/discipline, NUMS recompute, ctx/hedge paths (7 new
  `p1_ctx_hedge` tests): all green.
- Python adversarial agreement: 13/13 mutants rejected identically by both
  implementations (`tools/diff_vectors.py`, v3 layout positions).
- In-tree fuzzer: 2000-case mutation sweep + random arrays + transcript
  fuzz, green. `cargo-fuzz` run below.

## F24 malleability (found by the v2 campaign, fix carried into v3)

Exhaustive B1 (v2 layout) found flips at wire 4229 (`v0` slot) that
verified: the zeroed `v` slots were unauthenticated (verifier never read
them).
  Impact: malleability only (same statement, no forgery, nothing learned).
  Fix: verifier enforces `v`-slots zero (`MalformedEncoding`); every wire
  byte is now functional+bound or enforced-zero. Python model mirrors the
  check. v3 B1 re-run post-cutover: 58,888/58,888 reject.

## Deliberately not executed (with reason, not silently dropped)

- Second-preimage on `t = A·w` / collisions on BLAKE3: infeasible by
  hardness assumption; covered analytically (`docs/lattice-margin.md`,
  KATs + official XOF vectors), not by trials.
- Fault injection / power / EM: no lab on this PC (threat model R3).
- Network adversary / cross-chain replay on the LEGACY path: legacy
  `prove`/`verify` bind no context by design; deployments MUST use the ctx
  entry points (Phase 1.7). Cross-chain replay on the ctx path fails closed
  (wrong-ctx rejection tested).
- `v1`/`v2` resurrect-attacks: version byte enforced (v3 only);
  legacy rejection tested.

## Tool runs (this campaign)

- `cargo-fuzz verify_parse`: 9.0 M runs, 0 crashes (v3 code, 90 s smoke;
  corpus kept at `fuzz/corpus/verify_parse/`).
- Miri full lib: 37/37 green on v3 code (3158 s).
- `cargo test`: 111/111 green dev and `--release` (37 lib + 14 brutal +
  8 p1_ctx_hedge + 7 rbin + 8 canonical + 6 timing + 5 properties +
  4 kat_hash + 3 fuzz_in_tree + 1 prove_fuzz + 1 model_diff + 1 bin_diff +
  1 tiny_extract + 2 p7_audit + 5 p8_redteam + 8 prove_verify).
- `cargo-fuzz prove_roundtrip`: 33,909 runs, 0 crashes (structure-aware
  prover fuzzing); `cargo-mutants` on `proof.rs`+`verifier.rs`: 186/186
  reachable killed (see `docs/mutation.md`).

## v4/v6 cutover note (2026-10-10, TAU=1 + reserved trim)

Campaign rows above record the v3 wire (7361 B, TAU=2) accurately and
stand as history. Current wire: R* 3545 B (v4), mixed 9401/7385 B (v6),
soundness `2^-85` ROM (owner decision). Deltas: B1 re-runs at
30,856/30,856 reject; B3 round-swap retired (no second round — the
`round` absorb remains); B5 zeroes the `v` slot (no reserved tails);
B10 lengths 0/3544/3546/2048; grinding floor per-round unchanged
(`≥ 2^85`), total now `2^-85` for one round. Mixed sweep: 74,248/74,248
constrained mutants reject + O-RANGE tripwire (see `rmixed.md`).

## v8 cutover note (2026-10-12, pack-block removal + hedged deployment path)

SR-1/SR-1b (public-salt masks) and SR-2 (`u` joint-distribution leak)
verified live against this codebase, then fixed — exhibits retired into
this log (code preserved in git history):
- SR-1: one legacy salt-mask proof yielded the full 640-trit witness in
  0.01 s from body bytes alone
  (`sr1_public_salt_recovers_witness_unhedged_only`; hedged path
  resisted). Worse than the report: the chain's mixed provers also used
  public-salt masks with deterministic salts — now hedged
  (`*_ctx_hedged`, `ctx` required, all-zero entropy refused).
- SR-2: `‖z‖² − u = 2⟨z,c⋆w⟩ − ‖c⋆w‖²` held exactly on 1000/1000 real
  proofs; OLS on stacked adjoint rows recovered 640/640 coordinates
  from 1000 proofs (`sr2_packing_scalar_equation_and_ols`, retired by
  the fix it motivated).
Deltas: R* 1273 → 1265 B (v8, `u/v` pack block gone, challenges drop the
`u` absorb); B1 re-runs at 10,120/10,120 reject; B5 drops the `v`-slot
zeroing (no pack block); B9 second half re-pinned to the salt kind
(`VerificationFailed`, bound-not-canonicalized); canonical C5–C7/C11
retired with the block (salt-kind rule + `v8_wire_has_no_pack_block`
pin); differentials re-run byte-identical on v8 (6/6 R*, 1/1 bin,
mutant agreement 11/11 + 8/8). Mixed wire unchanged (3385/2841 B,
sweeps 26,120 + 21,768 intact); mixed `u` scalars kept, filed as the
Stage-2 follow-up (R*-only analysis so far).
