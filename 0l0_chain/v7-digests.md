# v7 digest cutover: recompute-`t1`, don't send

Status: DESIGN (Phase 2 of the shrink program; Phase 1 leaf-refs shipped).
Date: 2026-10-11.

v8 follow-up (2026-10-12, SR-2/D16): R* moved to wire v8 (1265 B — the
`u/v` packing block is gone and the challenge absorbs no packing
scalars); `MIXED_VERSION` stays 7 (3385/2841 B). Versions no longer
unify; the digest binding analysis below is unchanged (digests and the
fixed-point barrier are untouched by v8).

## Problem

Reference 2-in-2-out wire is 50,642 B (leaf-ref codec), of which 21,504 B
(42%) are `t1` mask-commitment sections. The verifier recomputes
`A·z − c⋆y` anyway during verification — the sent `t1` bytes are
redundant with `(z, c, y)` plus 256 bits of binding.

## Construction

Proofs send `d = H(t1)` (32 B per `t1` section) instead of the section.
The challenge transcript absorbs `d` under the existing `t1*` labels.
The verifier derives `c` from the transcript over the sent digests,
recomputes `t1' = A·z − c⋆y` per equation, and accepts iff
`H(flat(t1')) == d` (per section) plus all existing bound/decoding checks.

No transcript-schedule change: `absorb` already digests inputs over
1024 B internally, so v7 absorbs exactly what v6 absorbed for 9-poly
sections (modulo the 2-byte length prefix, which differs — new version
either way, no compat claim). 3-poly mixed sections (768 B, absorbed raw
in v6) move to digests like everything else.

## Why this is sound (read before touching code)

The trap: if the verifier derives `c` from the sent `d`, can an attacker
pick arbitrary in-bounds `z` and compute a matching `d`? No — `d` is
256 bits, and the final check `H(t1'(c(d))) == d` is a 256-bit
fixed-point condition. Attack paths:

- Choose `(z, d)`: `c` is then determined, `t1'` is determined,
  `P(H(t1') == d) = 2^-256` per attempt (preimage per `d`, fixed-point
  per `z`). Strictly stronger than the v6 per-attempt grinding term.
- Forking (knowledge soundness, `2^-85.1` ROM): unchanged. At commit
  time the prover fixes `d` before seeing `c`, so `c` is uniform over
  the `C(64,26)·2^26` challenge space exactly as in v6; two accepts on
  the same masks extract identically (`Δz = Δc⋆w`, `t1` cancels as
  before — the extractor recomputes per transcript). No new slack, no
  new assumption beyond CRHF binding `d` to `t1'` (already assumed for
  every transcript absorb).
- The v6 `A·z = t1 + c⋆y` equation check becomes tautological under
  recompute and is REPLACED by the digest check — not dropped. The
  digest comparison must be explicit and fail-closed (mutation target).

What does NOT change: response bounds, decoding canonicality, `u`
packing scalars (still absorbed + sent), salt search, challenge Expand
(26-weight from 32 B squeeze), proof statements, O-RANGE status.

## New wire (exact)

- R*/Rbin v7: `ver(1) ‖ d(32) ‖ z(1200) ‖ pack(8) ‖ salt(32)` = **1273 B**
  (was 3545). `ROUND_BYTES` 3504 → 1232. `PROOF_VERSION` 4 → 7.
- Mixed-in v7: `ver(1) ‖ round(128 digests + 3216 z = 3344) ‖ pack(8) ‖
  salt(32)` = **3385 B** (was 9401).
- Mixed-out v7: `ver(1) ‖ round(64 + 2736 = 2800) ‖ pack(8) ‖ salt(32)` =
  **2841 B** (was 7385). `MIXED_VERSION` 6 → 7.
- 2-in-2-out proofs: 12,452 B (was 33,572). Reference wire:
  12,452 + 2×1832 inputs + 2×5380 outputs + 2,646 = **29,522 B**
  (≈29.5 KB — the "~28 KB" estimate, corrected for kept nullifiers).
- Digests need NO range check (any 32 B valid — no canonicality trap,
  unlike `t1` coefficients).
- Versions skip to 7 for all relations (5/6 were mixed-internal;
  one wire revision, one number).

## Cutover checklist (normative for the implementer)

1. `params.rs`: version 7, `T1_DIGEST_BYTES = 32`, `PROOF_BYTES`
   formula + asserts (floor assert must drop: 1273 < 2048).
2. `proof.rs`: round layout, asserts, docs.
3. `prover.rs`: `t1_digest` helper; `round_challenge*` take digests;
   `prove`/`prove_bin` assemble digests.
4. `verifier.rs`: parse digests; recompute `t1'` via commitment sub;
   digest check REPLACES equation check (mutation pin).
5. `mixed.rs`: same per section (flat9/flat3 + hash); versions; asserts.
6. `tools/model.py`: transcript digests + recompute check (lockstep).
7. Engine tests: bitflip positions, canonical lengths, framing,
   forge-script `zb` offsets, vector prefixes.
8. `sq-chain`: `M_IN/M_OUT_BYTES` exact lengths; body pins unchanged
   (bodies exclude proofs); tps recompute (~29.5 KB).
9. Re-verification: sweeps, grinding game, fuzz (new codec), Kani
   re-run, Miri spot, mutation round 4 (digest compare, sub swap,
   version gate, absorb swap).
10. Docs: yellowpaper wire tables, whitepaper sizes/vectors/evidence,
    README perf table, `results.md`, `formal-bounds.md` note.

## Explicit non-goals

- No domain-string change (version byte separates; TAU-cutover precedent).
- No `u`-scalar removal, no response repacking (already bit-exact).
- No statement compression in this cutover (outputs stay full).
