# Formal and tooling artifacts

| Directory | Tool | Status |
|---|---|---|
| `creusot/` | Creusot 0.15 | scalar ring/unit contracts proved; nonlinear quadratic split to SMT |
| `aorai/` | Frama-C AORAI + WP | range call-order proof + negative control |
| `smt/` | Z3 | both Path-A quadratic cases `unsat` |
| `sympy/` | SymPy | exact expansion, unit square, amount sum, random modular trials |
| `sage/` | Sage | certification script; Sage not installed here |
| `ferrocene/` | Ferrocene | `criticalup.toml`; paid/auth toolchain not installed |

Run `tools/formal_v9.sh` for all available gates. See
`docs/code-standard.md` and `docs/path-a-review.md`.
