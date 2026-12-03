# 0l0 — 128-bit Post-Quantum Security Assessment and Rebuild Plan

Status: ASSESSMENT (2026-10-12). Supersedes "parameter bump" thinking.
Verdict: **the v8 architecture cannot reach 128-bit PQ confidentiality by
raising constants.** A protocol/parameter rebuild is required. This note
records why, with the checks that were actually run.

## 1. What 128-bit PQ requires (four independent legs)

| Leg | Attack model | Must be ≥128-bit classical AND quantum |
|---|---|---|
| Soundness (grinding/QROM) | FS transcript grinding, DFMS/LZ loss | challenge space and rounds |
| Binding (SIS) | short kernel vector of `A` | SIS at the relation's kernel bound |
| Hiding (ISIS/uSVP) | recover short mask/witness/`sk` from `A·x` | unique-SVP planted recovery |
| Key recovery (nullifier/address) | short `sk` from `A_n·sk`, `A_p·sk` | unique-SVP planted recovery |

Quantum cost model: Core-SVP with sieving `2^{0.265β}`.

## 2. What was run

- Official `lattice-estimator` (github.com/malb/lattice-estimator), current
  master, executed locally with a numeric Sage shim (`fpylll` present;
  shim only supplies `oo/floor/log/RR/...`, all formulas are theirs).
- SIS leg at the relation's kernel bound (`‖Δw‖∞ ≤ 2`, Euclidean
  `≤ 2√m`): the estimator reports no admissible reduction
  (`rop = ∞`, `β = d`): no short kernel vector exists below the
  Gaussian-heuristic floor for the random matrix — **binding is not the
  weak leg** at this bound.
- The hiding leg is an **inhomogeneous** problem (planted short preimage
  of `y`, not a kernel vector). The estimator's SIS module models random
  SIS; its LWE `primal_usvp` module asserts **m ≥ n**, while our setting
  is m_unknowns > n_equations (640 vs 576; 256 vs 192). The official
  tool therefore **cannot price our hiding/key legs as deployed** — the
  relevant attack is the positive-gap uSVP/ISIS case, not covered.

## 3. Why the current parameters are not 128-bit hiding

Under the standard primal uSVP condition, security is governed by the
gap `GH/B` between the Gaussian-heuristic length and the planted target
norm; a larger gap makes the planted vector easier (smaller required
block size β), not harder. Our measured gaps
(unique-regime rows in `docs/lattice-margin.md`):

| Leg | d | B (norm) | gap over GH | consequence |
|---|---|---|---|---|
| witness `A·w=y` | 640 | 20.7 | `2^25.0` | planted recovery in LLL/BKZ-40 class |
| mask `A·r=t1` | 640 | 1.9·10^5 | `2^11.3` | small β |
| nullifier/address `A·sk` | 256 | 13.1 | `2^20.5` | small β |

These are the same numbers the security plan flagged (SR-3). The docs'
old reading ("deep unique-SVP = margin") is inverted for *hiding*:
uniqueness helps binding/extraction, and hurts secrecy. **The existing
85-bit QROM number also does not cover a quantum adversary**
(`docs/qrom.md`: the generic QROM loss is vacuous at `|C|=2^85`).

## 4. Second, independent blocker: the verifier does not enforce the relation

`verify_*` checks the recomputed-digest equation and `‖z‖∞`; it does not
check `‖w‖≤β`, binary bits, or amount range (O-RANGE). Soundness against
a custom prover therefore rests on the response-bound envelope, not on
the claimed relation. Raising the challenge space or TAU does not fix
this; a verifier-enforced constraint system (Path A aggregation or
Path B Stern classes) is required.

## 5. Therefore: what "secure 128-bit" actually requires

1. **Relation**: commitments with genuine LWE/MLWE hiding (noise term)
   or dimensions/noise chosen so planted-gap uSVP is ≥128-bit quantum;
   standard-shape parameters so the official estimator can price every
   leg (including m ≥ n or the ISIS extension).
2. **Verifier-enforced bit/range**: Path A exact-quadratic aggregation
   (single proof, no leakage) or Path B unified Stern (measured; ~1.8 MB
   per 4-note transfer at 5 TPS).
3. **Soundness**: TAU = 3 at weight 26 (QROM `2^-135`, ROM `2^-255`),
   or D = 128 / weight 64 / TAU = 1 (`2^-132` QROM) — decide with the
   parameter set.
4. **Certification**: official estimator pass for every leg + a written
   parameter table; no "128-bit" label before that.

## 6. Cost envelope (honest)

The reviewer's dimension guidance (n≈3000–4000, m≈1.2–1.5n) implies
matrices ~0.5–1 MB, proofs in the multi-KB to tens-of-KB range per note,
and millisecond-class verify per proof (vs 28 µs today). That is the
price of real hiding at this modulus/dimension regime. Standard MLWE
with a much smaller q (Kyber-class) would be more efficient, but changes
the ring, NTT, commitment, proof, and all bounds — a ground-up v9.

## 7. Recommendation

Do not ship a "128-bit" label on v8. Two viable paths:

- **P1 (recommended): ground-up v9** — standard MLWE commitments and
  dimensions chosen by the official estimator, verifier-enforced
  bit/range (Path A), TAU=3. Breaking wire; multi-week; rewritten
  vectors/model; measured before/after capacity table.
- **P2 (interim, honest): keep v8 as Testnet-0** — non-confidential,
  range soundness by fence; only raise QROM soundness if desired; no
  confidentiality claims until P1 certifies.

No parameter-only shortcut exists. A constants bump would produce a
toy with a security sticker, which is exactly what must not ship.

## 8. Implementation progress (2026-12-03)

Built and tested locally (not wired into v8 consensus):

- v9 ring `q = 33,553,537`, D=64, NTT/roots, 20×20 invertible NUMS
  matrices, noisy commitments (`src/v9/`); R* engine wire 8,065 B,
  release prove/verify p50 896/484 µs.
- v9 per-note mixed relation: 28,361 B input / 16,297 B output;
  prepared release prove ≈672/392 µs, verify ≈336/193 µs; v9 has 21
  in-crate tests total, including full-body mutation. The per-note mixed
  wire omits `b`; the transfer-level Path-A range equations carry the
  unit bits. The amount response is full-field (perfect response hiding,
  no norm bound).
- v9 transfer-level balance + Path-A range (`src/v9/transfer.rs`):
  all note equations, aggregate balance (no caller-supplied `Δe`), and
  verifier-enforced unit/quadratic amount equations under one full-field
  challenge. Wire 69,923 B 1×1 / 98,819 B 1×2 / 139,779 B 2×2 /
  558,915 B max 8×8; release 1×2 prove/verify ≈2.83/1.47 ms, 2×2
  ≈3.96/2.02 ms, 8×8 ≈16.35/7.68 ms. An unchecked-prover imbalance
  test and range-region mutation tests reject.
- v9 chain note/transfer/tx model (`sq-chain/src/v9.rs`): 20-wide
  ternary keys, noisy addresses `pk = A_p·sk + e_pk`, chain-bound noisy
  serials, noisy value/note commitments, end-to-end note and `V9Transfer`
  prove/verify; `V9Tx::validate_linear` / `validate_consensus` check the
  transfer proof (including Path-A range) + Merkle paths + serial/spent
  set (model; production `tx`/ledger wiring still v8).

Still blocking a 128-bit claim: (1) written extraction/soundness review
of the Path-A unit-quadratic equations, (2) production tx/ledger/wallet
wiring (the v9 model exists), (3) Sage-based official-estimator
certification of the final tree, (4) review of PRF-derived key/serial
noise separation and the transfer balance extraction argument. v8
remains the live, non-confidential testnet wire.
