#!/usr/bin/env python3
"""Tiny-model R_mixed consistency mirror + running extractor.

Miniature of the extraction-closed amount design (`0l0_chain/rmixed.md`):
witness bits b in {0,1}^2 with value a = b[0]+2*b[1], amount element
ab = [a,0,0,0] riding every commitment row, statement y1 = A1.r + ab.

Parameters: q'=17 (prime), d'=4, ring Z_17[X]/(X^4+1), one 1x2 Ajtai row,
ternary randomness, weight-2 challenges (24 total), masks in [-4, 4].

Transcript hash is hashlib.sha256 -- a MODEL substitution (the model tests
protocol logic; the hash itself is covered by BLAKE3 KATs + the byte-identical
Build-D model `tools/diff_mixed.py`).

Exhibit scope (2026-10-10): this demonstrates the EXTRACTOR on HONEST
transcripts (extraction-completeness) — NOT that acceptance implies range
(soundness). See docs/extraction.md section 7: non-linear properties do
not close through extraction.

Outputs one line: RESULT invert=A/B extracted=C/D grind=E/F meaning:
  A/B  challenge pairs with invertible difference (rewind-usable),
  C/D  of those, pairs whose extracted (b*, ab*, r*) satisfies y1 = A1.r*+ab*
       AND ab*[0] = b*[0]+2*b*[1] (amount consistency) AND the packing scalar
       AND shortness (must equal C/D with C == D),
  E/F  direct-grind accepts over F random (t1,z) trials. Each trial must
       satisfy d = 4 equations over Z_17, so per-trial accept is 17^-4 and the
       measured count must be 0.
"""

import hashlib
import itertools
import json
import sys

Q = 17
D = 4
MASK_S = 4
RESP_B = 6   # 4 + max|c*b| = 4 + 2*1
RESP_A = 7   # 4 + max value 3
RESP_R = 6   # 4 + 2*1


def centered(v):
    v %= Q
    return v - Q if v > Q // 2 else v


def add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def negacyc_mul(a, b):
    acc = [0] * D
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            k = i + j
            if k < D:
                acc[k] = (acc[k] + x * y) % Q
            else:
                acc[k - D] = (acc[k - D] - x * y) % Q
    return acc


def inner(aa, bb):
    s = 0
    for pa, pb in zip(aa, bb):
        for x, y in zip(pa, pb):
            s += centered(x) * centered(y)
    return s % Q


def all_challenges():
    out = []
    for pos in itertools.combinations(range(D), 2):
        for s0 in (1, Q - 1):
            for s1 in (1, Q - 1):
                c = [0] * D
                c[pos[0]] = s0
                c[pos[1]] = s1
                out.append(c)
    return out


CHALS = all_challenges()
assert len(CHALS) == 24, len(CHALS)

_INV_MEMO = {}


def invert_bruteforce(d):
    """Return d^{-1} mod (X^4+1, 17) by exhaustive search, or None (memoized)."""
    key = tuple(d)
    if key in _INV_MEMO:
        return _INV_MEMO[key]
    res = None
    for coeffs in itertools.product(range(Q), repeat=D):
        if negacyc_mul(d, list(coeffs)) == [1, 0, 0, 0]:
            res = list(coeffs)
            break
    _INV_MEMO[key] = res
    return res


def lcg(state):
    state[0] = (state[0] * 6364136223846793005 + 1442695040888963407) % 2**64
    return state[0]


def rand_poly(state, bound):
    return [((lcg(state) % (2 * bound + 1)) - bound) % Q for _ in range(D)]


def tdigest(*parts):
    h = hashlib.sha256(b"tiny-mixed/v0.1|")
    for p in parts:
        h.update(repr(p).encode())
    return h.digest()


def amount_of(b):
    return (b[0] + 2 * b[1]) % Q


def main():
    state = [0x0E01]
    # Fixed witness: bits (1,1) -> value 3, amount element [3,0,0,0].
    b = [1, 1, 0, 0]
    a = amount_of(b)
    ab = [a, 0, 0, 0]
    A1 = [[lcg(state) % Q for _ in range(D)] for _ in range(2)]
    r = [[[0, 1, Q - 1][lcg(state) % 3] for _ in range(D)] for _ in range(2)]
    # Statement row: y1 = A1.r + ab.
    y1 = [0] * D
    for x, p in zip(A1, r):
        y1 = add(y1, negacyc_mul(x, p))
    y1 = add(y1, ab)
    t = inner([b, ab] + r, [b, ab] + r)

    rb = rand_poly(state, MASK_S)
    ra = rand_poly(state, MASK_S)
    rr = [rand_poly(state, MASK_S) for _ in range(2)]
    t1 = [0] * D
    for x, p in zip(A1, rr):
        t1 = add(t1, negacyc_mul(x, p))
    t1 = add(t1, ra)
    u = inner([rb, ra] + rr, [rb, ra] + rr)

    resps = {}
    for ci, c in enumerate(CHALS):
        zb = add(rb, negacyc_mul(c, b))
        za = add(ra, negacyc_mul(c, ab))
        zr = [add(rp, negacyc_mul(c, wp)) for rp, wp in zip(rr, r)]
        assert all(abs(centered(x)) <= RESP_B for x in zb), "tiny slack b"
        assert all(abs(centered(x)) <= RESP_A for x in za), "tiny slack a"
        assert all(abs(centered(x)) <= RESP_R for p in zr for x in p), "tiny slack r"
        resps[ci] = (zb, za, zr)

    inv = 0
    ext = 0
    total = 0
    for i, j in itertools.permutations(range(len(CHALS)), 2):
        total += 1
        d = sub(CHALS[i], CHALS[j])
        dinv = invert_bruteforce(d)
        if dinv is None:
            continue
        inv += 1
        dzb = sub(resps[i][0], resps[j][0])
        dza = sub(resps[i][1], resps[j][1])
        dzr = [sub(a, b_) for a, b_ in zip(resps[i][2], resps[j][2])]
        bs = negacyc_mul(dinv, dzb)
        a_s = negacyc_mul(dinv, dza)
        rs = [negacyc_mul(dinv, p) for p in dzr]
        # Linear claim: y1 == A1.rs + a_s.
        ystar = [0] * D
        for x, p in zip(A1, rs):
            ystar = add(ystar, negacyc_mul(x, p))
        ystar = add(ystar, a_s)
        ok_lin = ystar == y1
        # Extraction-closed consistency: SAME pair's blocks agree.
        ok_cons = a_s == [amount_of(bs), 0, 0, 0] and bs[2:] == [0, 0]
        ok_pack = inner([bs, a_s] + rs, [bs, a_s] + rs) == t
        ok_norm = all(abs(centered(x)) <= 1 for p in ([bs] + rs) for x in p) \
            and all(abs(centered(x)) <= 3 for x in a_s)
        if ok_lin and ok_cons and ok_pack and ok_norm:
            ext += 1
        if total % 100 == 0:
            print(f"... mixed extractor pair {total}/552", file=sys.stderr)

    trials = 2000
    acc = 0
    for _ in range(trials):
        rt1 = [lcg(state) % Q for _ in range(D)]
        rzb = [lcg(state) % Q for _ in range(D)]
        rza = [lcg(state) % Q for _ in range(D)]
        rzr = [[lcg(state) % Q for _ in range(D)] for _ in range(2)]
        ci = int.from_bytes(tdigest(A1, y1, t, rt1, u)[:2], "little") % len(CHALS)
        c = CHALS[ci]
        lhs = [0] * D
        for x, p in zip(A1, rzr):
            lhs = add(lhs, negacyc_mul(x, p))
        lhs = add(lhs, rza)
        rhs = add(rt1, negacyc_mul(c, y1))
        if lhs == rhs \
                and rza == [amount_of(rzb), 0, 0, 0] \
                and all(abs(centered(x)) <= RESP_B for x in rzb) \
                and all(abs(centered(x)) <= RESP_A for x in rza) \
                and all(abs(centered(x)) <= RESP_R for p in rzr for x in p):
            acc += 1

    print(f"RESULT invert={inv}/{total} extracted={ext}/{inv} grind={acc}/{trials}")
    print(json.dumps({
        "pairs": total, "invertible": inv, "extracted": ext,
        "grind_trials": trials, "grind_accepts": acc,
        "q": Q, "d": D, "n_challenges": len(CHALS),
    }))


if __name__ == "__main__":
    main()
