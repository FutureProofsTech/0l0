# `0l0` Threat Model (v3 bar — Phase 1.2 hardened params)

## Attacker goals (red-team gates P8)

1. Forge for `(A, y, t)` without a short satisfying `w`.
2. Smuggle `‖w‖_∞ = β+1` or `‖w‖_2 = B+1` past the norm opening.
3. Malleate a valid proof (bitflip → still accept).
4. Grind Fiat-Shamir (omit/bind fields for favorable challenges).
5. Replay a proof under different `(y, t)` or ring params.
6. Distinguish witnesses across proofs (ZK break: response statistics,
   packing-scalar joint distribution (CLOSED — `v` removed, then `u`
   removed in v8/SR-2), rejection-rate,
   salt reuse across proofs).
7. Swap `A` (weak matrix) or downgrade `version`.
8. Replay a proof under a different chain context (NEW in Phase 1:
   closed on the ctx path — `prove_ctx`/`verify_ctx` bind `ctx` under a
   dedicated domain; the legacy path binds no context BY DESIGN and MUST
   NOT be deployed — see `docs/phase0.md` §0.2.5).

## What v0.3 enforces (P6 verifier + Phase 1)

Strict version check (v3 only — v1/v2 rejected at parse), canonical
parsing (no trailing bytes, coefficients `< q`), transcript binding of
*all* public inputs including the frozen `(D, Q, β, B)` params block and
proof `version`, Ajtai-digest + response openings (v8: no packing
openings exist), challenge
recomputation. Canonical deployment matrix `nums_matrix()` (NUMS,
Phase 1.5). Hedged context-bound prover entry points ONLY in production
(WS3/D18 — the salt-mask legacy API is feature-gated for the
differential, never deployed). Official BLAKE3 seek-mode XOF (O5 closed, KAT-pinned).

## Assumptions (explicit, not proven here)

- Unique-SVP hardness of the concrete `(D=64, N/M=9/10, q≈2^30)`
  instances at gaps `2^10.3` (binding) / `2^11.3` (hiding)
  (`docs/lattice-margin.md`); Sage `lattice-estimator` confirmation is
  the Phase 1 gate input, not yet in hand.
- BLAKE3-32 core + XOF seek mode spec-exact (11 KATs + 2 official
  extended-output vectors, re-run in an independent Python model).
- Accepted responses are exactly uniform on `[-B,B]^640` (χ²-exhibited);
  rejection events never leave the prover (abort locality); the
  unconditional `(t1, u)` signal is answered computationally (mask leg).
- Soundness grinding bound `≈2^-85` at TAU=1 is ROM (v4 cutover, was
  `2^-170`); QROM reduction is heuristic (`docs/qrom.md`).
- No external audit; no formal methods; NTT/sampling timing discipline is
  documented-effort only (microarch oracles accepted).
- Single fixed relation: no VM, no recursion, no gadget composition beyond
  what compiles to `R*`.

## Accepted risks (do not file as bugs)

- No external audit; no lab side-channel evaluation.
- Deterministic builds/`no_std` are best-effort (SBOM stub, no CVE process).
- `R_chain` (balance/ownership/nullifier/membership) does not exist yet:
  `R*` MUST NOT be used for money/identity/consensus (Phase 0 gate open).

## Misuse (DON'T)

- DON'T use for production, money, identity, or consensus.
- DON'T change `(D, Q, N, M, β, B, S, S', w_c, TAU)` or the mask/challenge
  bounds without re-running KATs + adversarial suite + `param_search.py` +
  updating `params-rationale.md`.
- DON'T strip `version` or truncate proofs (`7361 B` exact, v3 only).
- DON'T deploy the legacy (context-free) `prove`/`verify` — use
  `prove_ctx*`/`verify_ctx` with a unique chain context.
- DON'T reuse salts without per-proof OS entropy (use `prove_hedged`).
