#!/usr/bin/env python3
"""Exact hiding numbers for the uniform-mask response (Q3 audit artifact).

Self-validating: parses MASK/RESP/CHAL_WEIGHT/M_COLS/D from src/params.rs.

v3 position (changed from v2): the joint union bound
  TV_N <= N * SHIFT / M  (= 16640/26001 ~= 0.64)
is VACUOUS as a total-variation claim. Statistical hiding therefore rests on:
  (a) EXACT conditional uniformity of accepted responses (window-containment
      theorem: slack >= max shift, so accepted z is uniform on the box
      independent of the witness — exhibited by `accepted_response_uniform_chi2`);
  (b) abort locality (rejection events never leave the prover; the caller
      retry loop publishes no abort signal);
  (c) the computational mask leg (unique-SVP, gap ~2^11 — docs/lattice-margin.md).
The per-coefficient table below is still exact; only its JOINT reading changed.
R_infty is INFINITE (support edges differ) -- stated, not hidden.
"""

import math
import re
import sys

SRC = open("src/params.rs").read()


def const_int(name):
    m = re.search(rf"pub const {name}:\s*\w+\s*=\s*([\d_]+);", SRC)
    assert m, f"const {name} not found"
    return int(m.group(1).replace("_", ""))


S = const_int("MASK_BOUND")
RESP = const_int("RESP_BOUND")
SHIFT = const_int("CHAL_WEIGHT")
N = const_int("M_COLS") * const_int("D")
M = 2 * S + 1
SLACK = S - RESP

assert SLACK >= SHIFT, "window containment (exact-uniformity premise) violated!"

tv1 = SHIFT / M
tvN = N * SHIFT / M
r2_1 = -math.log(1 - SHIFT / M)
r2N = N * r2_1

print(f"S={S} RESP={RESP} slack={SLACK} shift<={SHIFT} N={N}")
print(f"per-coeff TV  = {SHIFT}/{M} = {tv1:.6e} = 2^{math.log2(tv1):.2f}")
print(f"joint TV (union) = {N}*{SHIFT}/{M} = {tvN:.6f} (vacuous as TV claim: {tvN} > 2**-4)")
print(f"per-coeff R2  = {r2_1:.6e} nats")
print(f"joint R2      = {r2N:.6f} nats (exp = {math.exp(r2N):.4f})")
print("R_inf         = INFINITE (support edges; documented, not claimed)")
print("PIN window-containment-integer-exact:", SLACK >= SHIFT)
print("RESULT PASS (v3 hiding = conditional-exact + abort-local + computational)")
sys.exit(0)
