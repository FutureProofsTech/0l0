# Supply Chain (Phase 2.6)

## Toolchain pin

`rust-toolchain.toml` pins stable `1.99.0` for every developer and CI job
(MSRV floor `1.97` stays in `Cargo.toml` as the compatibility promise).
Rationale: lattice code + `deny(warnings)` + new rustc lints interact —
an unpinned toolchain turns a compiler upgrade into a silent behavior or
lint-baseline change. Verify with `rustc --version` (must print `1.99.0`).

## Signed tags (process rule)

- Every release tag (`vX.Y.Z`) MUST be GPG/SSH-signed by a maintainer
  (`git tag -s`). CI rejects unsigned tags on the release path.
- Commits: signed commits preferred; required for consensus-code paths
  (`src/prover.rs`, `src/verifier.rs`, `src/proof.rs`, `src/hash.rs`).
- Key management (owners, public keys, rotation) is an owner-side duty,
  recorded here so the rule is auditable, not tribal.

## Reproducible builds

- Release profile is fixed (`opt-level=3, lto, codegen-units=1,
  panic=abort` — see `Cargo.toml`); no build scripts, no env-dependent
  codegen in-tree.
- Exhibited: two consecutive `cargo build --release` runs produce
  byte-identical `libsq_pq.rlib` (re-verified 2026-10-10).
- Vendoring: `cargo vendor` output must build offline before any release.

## Dependencies

- Runtime: ZERO third-party dependencies (`[dependencies]` empty —
  enforced by `cargo audit` + `cargo deny` in CI and by review).
- Dev-only: `libfuzzer-sys` (fuzz crate), `b3sum` + `python3` (test gates),
  `cargo-mutants`/`kani-verifier` (verification tooling, never shipped).
- `cargo audit`: 0 vulnerabilities required (1 crate). `Cargo.lock` is
  committed for both crates.

## SBOM

- `tools/sbom.py` regenerates `sbom.json` (CycloneDX-lite, 0 third-party).
  CI regenerates and diffs — a dirty SBOM fails the build.
- `sq-chain` ships its own SBOM entry when it publishes (currently
  path-dependency only; no registry release).
