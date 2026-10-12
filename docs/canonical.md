# Canonical-Encoding Rule Inventory (Phase 2.1)

Every decoding rule in the wire format, its exact rejection, and the test
that pins it. Parse (`Proof::from_bytes`/`from_slice`) enforces STRUCTURE
only (version, lengths); the verifier enforces SEMANTICS (ranges, zeros,
equations). This split is deliberate: callers get framing errors without
running crypto.

| # | Rule | Rejection | Pinned by |
|---|---|---|---|
| C1 | `t1` poly slice is exactly 256 B | `MalformedEncoding` | `canonical::decode_poly_length_rule` |
| C2 | scalar slice is exactly 4 B | `MalformedEncoding` | `canonical::decode_u32_length_rule` |
| C3 | `z` block is exactly 1200 B | `MalformedEncoding` | `canonical::decode_z_packed_length_rule` |
| C4 | version byte == 4 (all other 255 values) | `MalformedEncoding` at parse | `canonical::version_byte_sweep` (+ `p8::version_and_reserved`, `proof::bad_version_rejected`) |
| C5 | — REMOVED (pack tail trimmed, v4 cutover) | n/a (wire is exact) | retired; B1 sweep covers all live bytes |
| C6 | — REMOVED (challenge tail trimmed, v4 cutover) | n/a | retired; B10 framing covers lengths |
| C7 | `v` slot canonically zero (×1, TAU=1) | `MalformedEncoding` at verify | `canonical::reserved_regions_kinds` (+ B1, F24 exhibit) |
| C8 | salt: NO format rule (bound into challenges) | `VerificationFailed` on flip | `canonical::salt_is_bound_not_canonicalized` |
| C9 | round-block stride exact (`ROUND_BYTES`) | reject on boundary flip | `canonical::round_block_boundary` (B3 swap retired at TAU=1) |
| C10 | `t1` coefficients `< Q` | `MalformedEncoding` | `brutal::b9_decode_edges` |
| C11 | pack block REMOVED (v8/SR-2 — no scalars exist) | n/a (absence pinned by `v8_wire_has_no_pack_block` + `salt_follows_z_bound_not_canonicalized`) |
| C12 | `z` words in `[MIN,MAX]` | `MalformedEncoding` | `proof::z_pack_exhaustive_words` (32768/32768) |
| C13 | body length == 1265 (slice entry) | `MalformedEncoding` | `brutal::b10_framing_lengths` |
| C14 | transcript label ≤ 64, data ≤ 4096 | `TranscriptError` | `brutal::b11_api_limits`, `fuzz_in_tree` fuzz |
| C15 | hash input: NO length cap (streaming root); XOF out ≤ 2048 | `InputTooLong` (XOF only) | `brutal::b11_api_limits` (+ `kat_hash` b3sum cross-check to 100 KiB) |
| C16 | response words in range at encode | `InvalidParams` (prover-side) | `proof::z_pack_roundtrip_edges` |

`R_bin` paths share every rule above (identical wire/code paths — no
separate inventory needed).
