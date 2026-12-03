# Path-A range extraction review (internal)

Status: **internal technical review**, 2026-12-04. This is not an
independent external audit and not a Sage certification. It records the
soundness argument for the v9 Path-A unit/amount equations, the exact
checks implemented in `sq-pq/src/v9/transfer.rs`, and the machine-checked
lemmas that back them.

## 1. Statement

For each note the prover commits to 20 unit-encoded bits

```text
s_k = 2·b_k − 1 ∈ {−1, 1}   (mod q),      k = 0..19,
```

with `q = 33_553_537`, and to the amount element

```text
a = (Σ_k 2^k·s_k + (2^20 − 1)) / 2   (mod q).
```

The verifier must be convinced that:

1. every `s_k` is a unit (`s_k² = 1`), hence encodes one bit;
2. the published amount element `a` is exactly the bit-weighted sum;
3. the commitments `C_b`, `t0`, `t1` are bound to the challenge and the
   note statement.

Only (1) and (2) are Path-A. They are carried by the transfer proof; the
per-note mixed proof does not carry `b` (see the O-RANGE note in
`src/v9/mixed.rs`).

## 2. Verifier equations

The prover sends, per note:

- `C_b = A_b·b + e_b` (a commitment to the 20 bits);
- `t0 = Σ_k r_k² + r_dummy²`;
- `t1 = Σ_k r_k·s_k + r_dummy`;
- responses `z_k = r_k + c·s_k`, `z_dummy = r_dummy + c`,
  `z_e = r_e + c·e_b`.

`c` is the full-field challenge from `expand_challenge_full`; the
transcript binds `A_b`, the per-note note equations, the fee, the range
commitments, `d_b = H(C_b + A_b·r + e)`, and all other digests.

The verifier (`check_range`) checks:

```text
C_b commitment:   H( A_b·z_b + z_e − c·C_b ) == d_b
amount:           2·z_a == Σ_k 2^k·z_k + c·(2^20 − 1)
quadratic:        Σ_k z_k² + z_dummy²
                    == t0 + 2c·t1 + c²·(20 + 1)
response bounds:  |centered(z_e)| ≤ RESP_BOUND_V9
```

All arithmetic is coefficient-wise in `R_q = Z_q[X]/(X^64+1)`.

## 3. Extraction

Write `z_k = r_k + c·s_k` and `z_dummy = r_dummy + c`.

### Lemma 1 (unit square)

For `s ∈ {1, q−1}`, `s² ≡ 1 (mod q)`.

*Proof.* `1² = 1`; `(q−1)² = q² − 2q + 1 ≡ 1 (mod q)`. ∎

Machine checks:

- `formal/smt/range_identity_pos.smt2` (`s = 1`);
- `formal/smt/range_identity_neg.smt2` (`s = q−1`);
- `formal/sympy/range_identity.py` (unit square, quadratic expansion).

### Lemma 2 (coefficient quadratic)

For any `r, c` and unit `s`,

```text
(r + c·s)² ≡ r² + 2c·r·s + c²   (mod q).
```

*Proof.* Expand: `(r + c s)² = r² + 2c r s + c² s²`; by Lemma 1,
`s² ≡ 1`, so `c² s² ≡ c²`. ∎

This is exactly the per-coefficient form of the verifier quadratic
equation. Summing over the 20 bit coordinates and the dummy coordinate
gives

```text
Σ z_k² + z_dummy²
  = Σ r_k² + r_dummy²
    + 2c·(Σ r_k s_k + r_dummy)
    + c²·(20 + 1)
  = t0 + 2c·t1 + c²·(20 + 1)   (mod q),
```

because the response relation is linear and the dummy unit is 1.

If a malicious prover uses a non-unit `s` (e.g. `s = 2`), Lemma 2 fails:
the difference is `c²(s² − 1)`, which is nonzero for `c ≠ 0`. The
challenge is full-field and invertible (`challenge_invertible`), so the
quadratic check rejects except with negligible probability. The
regression test `range_quadratic_rejects_non_unit` uses `s_1 = 2` and
must fail verification.

### Lemma 3 (amount)

With `s_k = 2b_k − 1`,

```text
Σ_k 2^k·s_k + (2^20 − 1)
  = Σ_k 2^k·(2b_k − 1) + (2^20 − 1)
  = 2·Σ_k 2^k·b_k.
```

The verifier checks `2·z_a = Σ 2^k z_k + c(2^20−1)`. Writing
`z_a = r_a + c·a`, and using the linearity of the response relation,
the check is the same identity after multiplying by `c`; the honest
`a` is therefore the unique value in `[0, 2^20)` carried by `b`.
`formal/sympy/range_identity.py` checks the symbolic sum identity.

## 4. Binding and adversarial cases

- **Wrong bit commitment.** `d_b` binds `C_b`, the NTT mask `A_b·r`, the
  noise response, and the challenge; changing `C_b` changes `d_b`.
- **Swapped/permuted notes.** The transfer challenge absorbs the ordered
  statement digest and per-note digests; swapping notes changes the
  challenge (regression: `transfer_multi_note_roundtrip` swaps inputs).
- **Amount tampering.** The amount equation binds `z_a` to the weighted
  sum of `z_k`; changing `a` or any bit response changes the check.
- **Non-unit bit.** Covered by Lemma 2 and
  `range_quadratic_rejects_non_unit`.
- **Zero challenge.** `challenge_invertible` rejects a challenge with a
  zero NTT slot; the prover retries with a fresh salt.
- **Malformed wire.** Every slice uses `.get()`/`.ok_or`; truncation,
  version, count, and canonical-word errors fail closed in
  `verify_transfer`.

## 5. Machine-checked artifacts

| Artifact | Checks |
|---|---|
| `formal/smt/range_identity_pos.smt2` | Z3 `unsat`: quadratic identity for `s=1` |
| `formal/smt/range_identity_neg.smt2` | Z3 `unsat`: quadratic identity for `s=q−1` |
| `formal/sympy/range_identity.py` | exact polynomial expansion, unit square, amount sum, 20k random modular trials |
| `formal/sage/range_identity.sage` | same checks for a Sage certification run |
| `formal/creusot/src/lib.rs` | Creusot proves `add_mod`, `sub_mod`, `mul_mod`, `unit`, `unit_relation`, `unit_square` |
| `formal/aorai/` | AORAI + WP prove the range-check call order; negative control rejected |
| `tests/forge_range.rs` | end-to-end range forgery suite |
| `src/v9/transfer.rs::tests::range_quadratic_rejects_non_unit` | non-unit anchor |

The nonlinear quadratic identity is **not** discharged by Creusot
0.15/Why3 in this tree: the available SMT backends do not normalize the
modular polynomial expansion. It is discharged by the two Z3 queries
and the exact SymPy expansion above. This is a tool split, not a
soundness gap.

## 6. Residual assumptions / open items

- The argument is over the implemented equations; it assumes the
  MLWE/MSIS-style binding and hiding properties of the commitment
  scheme (see `docs/reduction.md`).
- Fiat–Shamir is analyzed in the random-oracle model; transcript domain
  separation is implemented in `challenge_full`/`transfer_challenge`.
- The noise bounds and `RESP_BOUND_V9` are enforced by the verifier but
  their statistical hiding argument is not re-proved here.
- This review is internal. An independent cryptographic review and Sage
  certification remain required before a production claim.
- Production tx/ledger/wallet wiring is separate (`docs/v9-only.md`).
