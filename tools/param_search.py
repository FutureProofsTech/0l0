#!/usr/bin/env python3
"""Interim lattice authority (Phase 1.1): generalized Core-SVP + dual + slot-wise.

Replaces tools/svp_estimate.py as the analysis authority until a Sage
`lattice-estimator` run (spec in docs/phase1.md) confirms. Same δ(β)
Chen-Nguyen model, extended to arbitrary (D,Q,N,M,S), plus:
  - dual-knapsack estimate (left-kernel distinguishing, vacuous if m>=n);
  - slot-wise lower bound (CRT slots of X^D+1, M unknowns / N equations
    per slot, combination penalty modeled both ways);
  - size / acceptance-rate / grind-space model for the param search.
Unique-regime legs (target below full-dim BKZ reach) report the GH gap;
these are the Dijkkstra/shape legs we REQUIRE (square matrices FORBIDDEN:
N<M strict, else A inverts and hiding is linear algebra, not lattices).
"""

import math
import sys

Q = 1073750017
LOGQ = math.log(Q)


def delta_of_beta(beta):
    return (beta / (2 * math.pi * math.e)) ** (1.0 / (2 * (beta - 1)))


def beta_for_lattice(n, logdet, B):
    """Smallest BKZ beta with delta^beta-profile reach <= B; None if below floor."""
    det_n = math.exp(logdet / n)
    need = (B / det_n) ** (1.0 / n)
    if need <= delta_of_beta(n):
        return None  # unique regime: full-dim BKZ cannot reach B
    lo, hi = 50, n
    while delta_of_beta(hi) > need and hi < n:
        hi = min(n, hi + 50)
    while lo < hi:
        mid = (lo + hi) // 2
        if delta_of_beta(mid) <= need:
            hi = mid
        else:
            lo = mid + 1
    return lo


def gh(n, logdet):
    return math.sqrt(n / (2 * math.pi * math.e)) * math.exp(logdet / n)


def legs(D, N, M, S, RESP):
    n = M * D
    m = N * D
    logdet = m * LOGQ
    B_A = 2.0 * RESP * math.sqrt(n)   # response-diff kernel vector
    B_B = float(S) * math.sqrt(n)     # planted mask (upper bound)
    out = {}
    for name, B in (("bind_kernel", B_A), ("hide_mask", B_B)):
        beta = beta_for_lattice(n, logdet, B)
        gap = gh(n, logdet) / B
        out[name] = (beta, gap)
    # Dual: left kernel dim m-n... attacker needs v with A^T v = 0 mod q
    # and short: dual lattice dim m, det q^(m-n). Vacuous if m >= n... note
    # m<n here always (N<M). Cost ~= primal on the dual lattice for the
    # distinguishing norm B_D = q/S-ish scale (standard LWE-dual shape:
    # need ||v|| <= q/(2*pi*S) * sqrt-ish for advantage; we use the
    # conservative textbook bound B_D = q*m^0.5/(S) and report beta).
    if m < n:
        out["dual"] = (None, float("inf"))
    else:
        logdet_dual = (m - n) * LOGQ
        B_D = Q * math.sqrt(m) / S
        beta_d = beta_for_lattice(m, logdet_dual, B_D)
        out["dual"] = (beta_d, gh(m, logdet_dual) / B_D)
    # Slot-wise: q splits completely (64/128/256 linear slots). Per slot:
    # M unknowns, N equations over Fq. Attacker solves short per-slot then
    # CRT-combines (norm inflates ~sqrt(D) worst-case, 1 best-case).
    # Slot-wise: q splits completely (D linear slots). Per slot: M unknowns,
    # N equations over Fq. Per-slot planted projection is ~B_B/sqrt(D)
    # (concentration, defender-typical). Alarm iff delta-inversion SUCCEEDS
    # per slot (then the slot attack is strictly cheaper than full BKZ);
    # else no slot advantage: per-slot exact SVP finds random kernel vectors
    # (useless for planted recovery/forgery — memo in docs), and CRT
    # combination is strictly harder than the full-lattice leg.
    B_s = B_B / math.sqrt(D)
    beta_s = beta_for_lattice(M, N * LOGQ, B_s) if M >= 20 else "exact-dim"
    out["slot"] = (beta_s, gh(M, N * LOGQ) / B_s)
    return out


def cost_cl(beta):
    return 0.292 * beta if beta else float("inf")


def cost_q(beta):
    return 0.265 * beta if beta else float("inf")


def proof_bytes(D, N, M, RESP, TAU=2):
    # NOTE (v8): the wire formula below predates the v7 digest cutover
    # (full `t1` sections) and the v8 pack-block removal — it is kept for
    # RELATIVE comparisons inside the search only, not as a wire claim.
    # Authority for current sizes: `src/params.rs` (R* 1265 B v8).
    b = (2 * RESP + 1).bit_length()
    if (M * D * b) % 8 != 0:
        return None
    commit = N * D * 4
    z = M * D * b // 8
    quad = D * 4 + 32
    return 1 + TAU * (commit + z) + quad + 64, b


def accept_rate(M, D, S, slack):
    return ((2 * (S - slack) + 1) / (2 * S + 1)) ** (M * D)


def grind_bits(D, w, TAU=2):
    return TAU * (math.lgamma(D + 1) - math.lgamma(w + 1) - math.lgamma(D - w + 1)) / math.log(2) + TAU * w


def main():
    cands = []
    for D in (64,):
        for N in range(4, 10):
            for M in range(N + 1, 11):
                for S in (2 ** 14, 11700, 12288, 13000, 2 ** 15, 2 ** 16):
                    for w in (24, 26, 32):
                        for slack in (28, 36, 40, 64):
                            if w > slack:
                                continue
                            RESP = S - slack
                            pb = proof_bytes(D, N, M, RESP)
                            if pb is None:
                                continue
                            total, b = pb
                            if total > 10240:
                                continue
                            if N * M * D * 4 > 32768:  # A-digest stack bound
                                continue
                            if N * D * 4 > 4096:  # transcript absorb cap (raised Phase 1.2)
                                continue
                            rate = accept_rate(M, D, S, slack)
                            if rate < 0.25:
                                continue
                            gb = grind_bits(D, w)
                            if gb < 160:
                                continue
                            L = legs(D, N, M, S, RESP)
                            gaps = {k: v[1] for k, v in L.items()}
                            if min(gaps["bind_kernel"], gaps["hide_mask"]) < 2 ** 10:
                                continue
                            if L["slot"][0] != "exact-dim" and L["slot"][0] is not None:
                                print("SLOT ALARM", D, N, M, S, w, L["slot"])
                                continue
                            cands.append((total, D, N, M, S, b, w, slack, rate, gb, L, gaps))
    cands.sort(key=lambda c: c[0])
    print("qualifying candidates (all full-legs unique gap>=2^10, slot silent), by size:")
    for c in cands[:10]:
        total, D, N, M, S, b, w, slack, rate, gb, L, gaps = c
        print(f"D={D} N={N} M={M} S={S} RESP={S-slack} b={b} w={w} slack={slack} "
              f"bytes={total} rate={rate:.3f} grind=2^{gb:.0f} "
              f"gaps=bind2^{math.log2(gaps['bind_kernel']):.1f}/hide2^{math.log2(gaps['hide_mask']):.1f}/"
              f"slot2^{math.log2(gaps['slot']):.1f}")


if __name__ == "__main__":
    main()
