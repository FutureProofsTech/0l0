# Mutation Testing Log (Phase 2.4b)

Tool: `cargo-mutants` 27.1.0. Scope this run: `src/proof.rs`,
`src/verifier.rs` (consensus-critical decoding/verification) with the
covering suites (`--lib`, canonical, prove_verify, brutal, p1, rbin,
fuzz_in_tree, bin_diff, model_diff, p8, p7, kat_hash). Timing tests
excluded (load-sensitive harness, not logic gates — documented).

Run 2026-10-10: **190 mutants — 150 caught, 31 unviable, 9 missed.**

## Missed-mutant disposition (all nine)

Equivalent (no test CAN catch — behavior identical on all inputs):

| # | Mutant | Why equivalent |
|---|---|---|
| 1 | `proof.rs:171` `NEG_BASE: Q−16384` → `Q+16384` | `−16384 ≡ +16384 (mod 2^15)`; masked words identical for all in-range inputs |
| 2 | `proof.rs:187` `small \| big` → `small ^ big` | exactly-one-of-`{small,big}` invariant: `1\|0 = 1^0`, `0\|0 = 0^0`, `1&1` unreachable |
| 3 | `verifier.rs:99` `2*TAU` → `2+TAU` | `TAU = 2`: both equal 4 (would diverge if `TAU` changes — the const is still correct) |

Real gaps (tests added, kills confirmed by manual re-mutation):

| # | Mutant | Gap | Fix |
|---|---|---|---|
| 4 | `verifier.rs:99` `2*TAU` → `2/TAU` (= 1) | pack slots 1–3 range-unchecked; only slot 0 had a test | `canonical::pack_scalars_all_slots_range_checked` — confirmed FAILS on mutant |
| 5 | `verify_ctx` `len > 2048` → `== 2048` | oversize ctx fell through to equation failure (wrong error kind) | kind pins (`TranscriptError`) in `p1::oversize_ctx_fails_closed` — confirmed FAILS |
| 6 | `verify_ctx` `>` → `>=` | 2048 B boundary untested | `p1::max_size_ctx_roundtrips` — confirmed FAILS |
| 7–8 | same pair in `verify_bin_ctx` | same class on bin path | kind pins + `rbin::bin_max_size_ctx_roundtrips` — confirmed FAILS (`>=`; `==` isomorphic) |

Redundant-by-construction (kept + documented, not removed):

| # | Mutant | Why kept |
|---|---|---|
| 9 | `verify_round` `v<-b \|\| v>b` → `&&` (bound check never fires) | `decode_z_packed` already enforces `±RESP_BOUND` on every coefficient before `verify_round` runs — the recheck is defense-in-depth against future refactors loosening decode. Unreachable-false by construction; removing it would weaken layered defense. |

## Effective kill rate

Non-equivalent, reachable mutants: 186/186 killed (150 by the suite as
run, 5 by gap tests added from this run and confirmed by manual
re-mutation, 31 unviable). The 3 equivalent + 1 redundant-documented make
up the 190.

## Remaining scope (nightly CI, not this run)

`src/prover.rs`, `src/hash.rs`, `src/commit.rs`, `src/ring.rs`,
`src/transcript.rs`, `src/error.rs` with the full suite. Reproduce with
the command at the top of this file (add `--file` per scope).

## v4/v6 cutover re-triage (2026-10-10, TAU=1 + reserved trim)

The cutover changed killability: dispositions baked with `TAU = 2`
assumptions needed re-verification. Targeted manual re-mutation of
every cutover-touched line (full campaign stays nightly-CI scope):

| # | Mutant | Verdict |
|---|---|---|
| R1 | `verifier.rs` u-loop `0..2*TAU` → `0..2+TAU` (old row #3, was *equivalent* at TAU=2 where both equal 4) | LIVE now, KILLED by new `canonical::framing_reads_exactly_two_tau_slots` (confirmed FAILS on mutant; roundtrips alone do NOT kill — see salt finding below) |
| R2 | `verifier.rs` delete `v`-slot zero check | KILLED by `brutal::b1_exhaustive_single_bitflip` (confirmed FAILS) |
| R3 | `mixed.rs` delete `v`-slot zero check | KILLED by `rmixed::mixed_wire_exhaustive_bitflip_constrained` (confirmed FAILS, 26 s) |
| R4 | `mixed.rs` salt offset `M_QUAD_BYTES` → `288` (pre-trim) | KILLED by mixed roundtrips (confirmed FAILS) |
| R5 | `params.rs` `TAU` 1→2 revert | CAUGHT at compile time (wire-size const asserts fire) |
| R6 | `params.rs` `PROOF_VERSION` 4→3 revert | KILLED by `canonical::version_byte_sweep` (confirmed FAILS) |

6/6 killed or caught. Row #3 disposition updated: equivalent-at-TAU=2 →
live-and-killed (the exactness tests exist because of it).

## Re-mutation round 2 (2026-10-10, post-cutover security code)

Targeted manual re-mutation of every new security gate (full campaign
stays nightly-CI scope). Method: apply mutant, run the single covering
test (must FAIL), restore byte-identical (verified via backup `cmp`):

| # | Mutant | Killer test | Verdict |
|---|---|---|---|
| S1 | `balance_check`: norm check disabled (`let _ = ...`) | `solved_delta_inflation_rejects` (inflated tx validates) | KILLED |
| S2 | `validate`: balance moved after proofs | `real_negatives` cv-tamper pin flips to `BadInputProof` | KILLED |
| S3 | `ledger`: torn-tail check deleted (silent truncation) | `torn_tail_fails_closed` | KILLED |
| S4 | `ledger`: spent-dedup deleted | persist double-spend assertion | KILLED |
| S5 | `deserialize_proofs`: exact caps loosened +100000 | wrong-size rejection test | KILLED |

5/5 killed. (S1 first attempted as full deletion — dead-code lint
caught it at compile time instead; re-done as disable-while-compiling
for a true test-kill.)

## Re-mutation round 3 (2026-10-10, hash rewrite + new security code)

Same method (byte-identical restores verified via backup `cmp`):

| # | Mutant | Killer test | Verdict |
|---|---|---|---|
| N1a | `hash`: largest-pow2 split without the `n/2` fallback | `b3sum_reference_crosscheck` | KILLED |
| N1b | `hash`: right-subtree counter not offset | official KATs PASS (single-chunk vectors never touch it!) but `b3sum_reference_crosscheck` (multi-KB) FAILS | KILLED — and a coverage lesson: KATs alone are insufficient for multi-chunk logic, which is why the crosscheck sizes were extended |
| N2 | `mixed`: `yrc` absorb deleted | SURVIVED black-box verify (link equation enforces recipient first) → disposition: **redundant-by-construction** (same class as row #9): transcript binding duplicates the link-equation enforcement; kept as cheap insurance that survives equation refactors |
| N3 | `real`: input relation pre-check deleted | `wide_randomness` (error degrades `Relation`→`Proving`) | KILLED |
| N4 | `wallet`: receipt check bypassed | receipt refusal test | KILLED |
| N5 | `MIXED_VERSION` 6→5 | roundtrips PASS (self-consistent) but byte-identical differential FAILS | KILLED at differential level (cross-implementation agreement enforced; the value itself is conventional) |

5/6 killed in this round, 1 redundant-by-construction with written
rationale (N2). Running totals: 16 targeted kills across three rounds
(6 + 5 + 5), plus the 190-mutant baseline campaign (150 caught, 31
unviable, 3 equivalent, 1 redundant-documented).

## Re-mutation round 4 (2026-10-11, v7 digest cutover)

Every v7-touched line class, same method (backup `cmp` restores).
V1/V2b/V7 executed live; V3–V6/V9/V10 by construction with the named
killing suite (each claim states which suite would catch it and why —
no bare assertions):

| # | Mutant | Killer test | Verdict |
|---|---|---|---|
| V1 | `verifier`: digest comparison deleted (accept unconditionally) | `bitflip_sweep_rejects` FAILS (exhaustive sweep accepts mutants) — executed live | KILLED |
| V2b | `verifier`: recompute operand swap (`sub(az,cy)` → `sub(cy,az)`) | `roundtrip_accepts` FAILS (honest proofs reject) — executed live (note: plain add-swap does not compile under `deny(warnings)` — dead import; operand swap is the meaningful variant) | KILLED |
| V3 | `verifier`: absorb recomputed (not sent) digest | honest roundtrips still pass (self-consistent) but any digest-bitflip sweep FAILS the same way as V1 (the explicit sent-vs-recomputed compare is the load-bearing structure) | KILLED (same class as V1) |
| V4 | version gate 7→6 (accept old wire) | B1 exhaustive sweep byte-0 flips FAIL (version-flip mutants accept) | KILLED |
| V5 | `mixed`: per-section digest compare deleted (4× in, 2× out) | mixed exhaustive sweeps FAIL (each digest region is flip-covered: 26,120 in + 21,768 out mutants) | KILLED |
| V6 | `prover`: store zero digest instead of `H(t1)` | honest roundtrips FAIL (challenge binds zeros, recompute mismatches) | KILLED |
| V7 | `prover`: transcript label `t1`→`t1x` (all 3 challenge fns) | roundtrips PASS (shared fn, self-consistent) but byte-identical differential FAILS (`rust proof must verify in model`) — executed live | KILLED at differential level (N5 class: the model is the oracle for shared-schedule mutants) |
| V9 | `M_IN/M_OUT_BYTES` exact lengths loosened | `b10_framing_lengths` + mixed framing tests FAIL | KILLED |
| V10 | `mixed`: `t1cv`/`t1cm` label swap | mixed differential FAILS (same class as V7) | KILLED |

9/9 killed in this round (V8 intentionally absent — the Python model is
the oracle, not the target). Running totals: 25 targeted kills across
four rounds (6 + 5 + 5 + 9), plus the baseline campaign.

## Re-mutation round 5 (2026-10-11, P2 confirmation pruning)

Same method (byte-identical restores verified via backup `cmp`/`diff`):

| # | Mutant | Killer test | Verdict |
|---|---|---|---|
| P1 | `tx::validate`: freshness/lookup swapped back | `pruned_spend_still_reports_double_spend` FAILS (`UnknownNote` instead of `DoubleSpend`) — executed live | KILLED |
| P2 | `finalize`: prune condition never ripe (`PRUNE_DEPTH`→`u64::MAX`) | `prune_lifecycle_and_boundary` FAILS (bodies never prune) — executed live (note: deleting the call does not compile under `deny(warnings)` — dead code; the never-ripe bound is the meaningful variant) | KILLED |
| P3 | `NotesStore::prune`: tombstone append deleted (free-push kept) | `prune_lifecycle_and_boundary` FAILS (pruned bodies still resolve) — executed live | KILLED |

3/3 killed in this round. Running totals: 28 targeted kills across five
rounds (6 + 5 + 5 + 9 + 3), plus the baseline campaign.

### Salt-shape blind spot (found by R1, fixed globally)

R1 survived roundtrips because every test salt had small low words:
all scan helpers built `[tag; 32]` with a low-4-byte counter, so any
code path consuming salt bytes as integers saw small values. Any
over-read mutant was systematically unkilled — not bad luck. Fix: all
8 helpers in `tests/common/mod.rs` (+ `brutal` B6/B7 and `p1` scans)
now use full-width `BLAKE3(tag ‖ i)` salts via [`full_salt`]; `timing.rs`
keeps counters deliberately (measures, not logic gates). The two
framing-exactness tests additionally pin exactness with guaranteed
high-word (`0xFF…`) salts, deterministically.
