# Kani harnesses (v9)

Run all active harnesses:

```text
tools/kani_v9.sh
```

The suite is split by crate because the proof core, facade, and chain are
separate packages.

## `sq-pq-core` — 7 harnesses

| Harness | Property |
|---|---|
| `h_v9_add_mod_bounded` | `add_mod` is exact and stays canonical for `a,b < q` |
| `h_v9_sub_mod_bounded` | `sub_mod` is exact and stays canonical |
| `h_v9_mul_mod_bounded` | `mul_mod` matches the `u64` product modulo `q` |
| `h_v9_centered_range` | centered representative is bounded and congruent |
| `h_v9_bitrev6_involution` | `bitrev6` is a permutation/involution on 64 slots |
| `h_v9_add_poly_exact` | 64-coefficient modular addition is coefficient-wise exact |
| `h_v9_pack_roundtrip_one` | one-polynomial 25-bit response pack/unpack is lossless |

## `sq-pq` v9 facade — 2 harnesses

| Harness | Property |
|---|---|
| `h_v9_unit_vector_exact` | binary bits map to unit polynomials with only coefficient 0 set |
| `h_v9_proof_len_bounded` | every valid 1–8 × 1–8 shape fits `MAX_PROOF_BYTES` without overflow |

## `sq-chain` — 5 harnesses

| Harness | Property |
|---|---|
| `h_v9_amount_roundtrip` | every `a < 2^20` decomposes to bits and recomposes exactly |
| `h_v9_amount_elem_shape` | `amount_elem` sets coefficient 0 only |
| `h_v9_amount_rejects_over` | `a >= 2^20` is rejected by decomposition |
| `h_v9_recompose_rejects_non_binary` | non-binary low bits are rejected |
| `h_coeff_bound_exact` | frozen v8 coefficient predicate (differential reference) |

## Notes

- Kani runs nightly; normal builds keep `deny(warnings)`. Under
  `cfg(kani)` the crates allow the compiler’s injected
  `unstable_features` warning and the existing `const _: () = assert!(…);`
  semicolon transition lint.
- The one-polynomial pack/unpack harness is the slowest (≈7 minutes cold);
  cached reruns are fast.
- Harnesses are `cfg(kani)` only and add no dependencies to normal builds.
- CI: the per-commit job compiles all fuzz targets; the nightly
  `kani-fuzz` workflow runs this Kani suite, a short v9 fuzz smoke, and
  the live v9 mutation gate.
