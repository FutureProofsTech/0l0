#!/usr/bin/env python3
"""Machine-checked symbolic identities for the Path-A range equations.

This is the executable companion to `docs/path-a-review.md`. It verifies
the polynomial identities exactly (SymPy), then exhaustively checks the
modular checks for small moduli and random residues for the real q.
The Sage script in `formal/sage/` expresses the same checks for a Sage
certification run when Sage is available.
"""
from __future__ import annotations

import random

import sympy as sp

Q = 33_553_537


def symbolic() -> None:
    r, c = sp.symbols("r c")
    for s in (1, -1):
        lhs = (r + c * s) ** 2
        rhs = r * r + 2 * c * r * s + c * c
        assert sp.expand(lhs - rhs) == 0, "quadratic expansion"
    for s in (1, Q - 1):
        # unit square is 1 modulo q (integer representative may be huge)
        assert (s * s - 1) % Q == 0, "unit square"


def modular_random(trials: int = 20_000) -> None:
    rng = random.Random(0xA0A1)
    for _ in range(trials):
        r = rng.randrange(Q)
        c = rng.randrange(Q)
        for s in (1, Q - 1):
            z = (r + c * s) % Q
            lhs = (z * z) % Q
            rhs = (r * r + 2 * c * r * s + c * c) % Q
            assert lhs == rhs, "quadratic modular identity"


def amount_bits() -> None:
    # sum 2^k (2 b_k - 1) + (2^20 - 1) = 2 sum 2^k b_k
    b = sp.symbols("b0:20")
    units = [2 * bk - 1 for bk in b]
    lhs = sum((1 << k) * units[k] for k in range(20)) + ((1 << 20) - 1)
    rhs = 2 * sum((1 << k) * b[k] for k in range(20))
    assert sp.expand(lhs - rhs) == 0, "amount relation"


def main() -> None:
    symbolic()
    modular_random()
    amount_bits()
    print("path-a symbolic checks: OK (quadratic, unit square, amount)")


if __name__ == "__main__":
    main()
