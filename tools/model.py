#!/usr/bin/env python3
"""Independent full-protocol model of 0l0 (Q5 audit artifact).

Reimplements from the spec (docs/spec.md): BLAKE3 compression + tree hash,
official seek-mode XOF, ring arithmetic (naive AND NTT, cross-checked), matrix
expansion, transcript, commit, prove, verify. Produces BYTE-IDENTICAL proofs
to the Rust implementation for the same inputs -- see tools/diff_vectors.py.

No third-party packages (stdlib only). Blake3 here is written from the
algorithm spec and verified against the official KATs at import test time
(run tools/diff_vectors.py --kat-only for the fast check).
"""

import struct
import sys

# ---------------------------------------------------------------- parameters
D = 64
Q = 1073750017
NROWS, MCOLS = 9, 10
BETA, B_NORM = 1, 64
MASK_S, RESP = 13000, 12972
CHAL_W = 26
TAU = 1
RETRIES = 8
COMMIT_N, Z_N = 2304, 1200
ROUND_N = COMMIT_N + Z_N
PACK_BASE = TAU * ROUND_N
CHAL_BASE = PACK_BASE + 8
PROOF_BYTES = 1 + TAU * (COMMIT_N + Z_N) + 8 + 32
assert PROOF_BYTES == 3545, PROOF_BYTES
PROOF_VERSION = 4
PACK_BITS, PACK_OFF_V = 15, 16384
Z_MIN, Z_MAX = PACK_OFF_V - RESP, PACK_OFF_V + RESP

IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
      0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
SCHED = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
]
M32 = 0xFFFFFFFF


def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def g(st, a, b, c, d, mx, my):
    st[a] = (st[a] + st[b] + mx) & M32
    st[d] = rotr(st[d] ^ st[a], 16)
    st[c] = (st[c] + st[d]) & M32
    st[b] = rotr(st[b] ^ st[c], 12)
    st[a] = (st[a] + st[b] + my) & M32
    st[d] = rotr(st[d] ^ st[a], 8)
    st[c] = (st[c] + st[d]) & M32
    st[b] = rotr(st[b] ^ st[c], 7)


def compress(cv, block, counter, blen, flags):
    m = list(struct.unpack("<16I", bytes(block)))
    st = list(cv) + IV[:4] + [counter & M32, (counter >> 32) & M32, blen, flags]
    for r in range(7):
        s = SCHED[r]
        g(st, 0, 4, 8, 12, m[s[0]], m[s[1]])
        g(st, 1, 5, 9, 13, m[s[2]], m[s[3]])
        g(st, 2, 6, 10, 14, m[s[4]], m[s[5]])
        g(st, 3, 7, 11, 15, m[s[6]], m[s[7]])
        g(st, 0, 5, 10, 15, m[s[8]], m[s[9]])
        g(st, 1, 6, 11, 12, m[s[10]], m[s[11]])
        g(st, 2, 7, 8, 13, m[s[12]], m[s[13]])
        g(st, 3, 4, 9, 14, m[s[14]], m[s[15]])
    return st


def cv_words(block, cv, counter, blen, flags):
    st = compress(cv, block, counter, blen, flags)
    return [(st[i] ^ st[i + 8]) & M32 for i in range(8)]


def cv_bytes(block, cv, counter, blen, flags):
    return b"".join(struct.pack("<I", w) for w in cv_words(block, cv, counter, blen, flags))


def blake3(data: bytes) -> bytes:
    # No length cap (matches streaming Rust root; collapse loop carries).
    if len(data) <= 1024:
        return _single_chunk(data)
    n = (len(data) + 1023) // 1024
    cvs = [_chunk_cv(data[i * 1024:(i + 1) * 1024], i) for i in range(n)]
    while len(cvs) > 1:
        nxt = []
        i = 0
        while i < len(cvs):
            if i + 1 < len(cvs):
                root = (len(cvs) == 2 and len(nxt) == 0)
                nxt.append(_parent(cvs[i], cvs[i + 1], root))
                i += 2
            else:
                nxt.append(cvs[i])
                i += 1
        cvs = nxt
    return cvs[0]


def _chunk_cv(chunk: bytes, ctr: int) -> bytes:
    cv = list(IV)
    nb = (len(chunk) + 63) // 64
    for i in range(nb):
        blk = chunk[i * 64:(i + 1) * 64]
        fl = 0
        if i == 0:
            fl |= 1
        if i == nb - 1:
            fl |= 2
        blk = blk + b"\x00" * (64 - len(blk))
        cv = cv_words(blk, cv, ctr, len(chunk[i * 64:(i + 1) * 64]), fl)
    return struct.pack("<8I", *cv)


def _single_chunk(chunk: bytes) -> bytes:
    if not chunk:
        return cv_bytes(bytes(64), IV, 0, 0, 1 | 2 | 8)
    cv = list(IV)
    nb = (len(chunk) + 63) // 64
    for i in range(nb):
        part = chunk[i * 64:(i + 1) * 64]
        blk = part + b"\x00" * (64 - len(part))
        fl = 0
        if i == 0:
            fl |= 1
        if i == nb - 1:
            fl |= 2 | 8
        cv = cv_words(blk, cv, 0, len(part), fl)
    return struct.pack("<8I", *cv)


def _parent(l: bytes, r: bytes, root: bool) -> bytes:
    fl = 4 | (8 if root else 0)
    return cv_bytes(l + r, IV, 0, 64, fl)


def _root_out_single(pre: bytes):
    # Tail Output for a short preimage (all model preimages fit one chunk).
    assert len(pre) <= 1024
    nblocks = max(1, (len(pre) + 63) // 64)
    cv = list(IV)
    for i in range(nblocks - 1):
        blk = pre[i * 64:(i + 1) * 64]
        fl = 1 if i == 0 else 0
        cv = cv_words(blk, cv, 0, 64, fl)
    tail = pre[(nblocks - 1) * 64:]
    blk = tail + bytes(64 - len(tail))
    fl = (1 if nblocks == 1 else 0) | 2
    return cv, struct.unpack("<16I", blk), len(tail), fl


def _root_block(roi, counter: int) -> bytes:
    cv, bw, blen, fl = roi
    st = compress(cv, struct.pack("<16I", *bw), counter, blen, fl | 8)
    first = [(st[i] ^ st[i + 8]) & M32 for i in range(8)]
    second = [(st[i + 8] ^ cv[i]) & M32 for i in range(8)]
    return struct.pack("<16I", *(first + second))


def xof(data: bytes, tag: int, n: int) -> bytes:
    # Official seek-mode XOF over the tag-prefixed preimage (mirrors Rust).
    assert n <= 2048
    pre = bytes([tag]) + data
    assert len(pre) <= 512
    roi = _root_out_single(pre)
    out, ctr = b"", 0
    while len(out) < n:
        out += _root_block(roi, ctr)
        ctr += 1
    return out[:n]


# ---------------------------------------------------------------- ring
def centered(v):
    v %= Q
    return v - Q if v > Q // 2 else v


def padd(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def pmul_naive(a, b):
    acc = [0] * D
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            k = i + j
            if k < D:
                acc[k] = (acc[k] + x * y) % Q
            else:
                acc[k - D] = (acc[k - D] - x * y) % Q
    return acc


W64 = 817737403
PSI = 187094501
NINV = pow(64, Q - 2, Q)
PSI_POW = [1]
for _ in range(D - 1):
    PSI_POW.append(PSI_POW[-1] * PSI % Q)


def _bitrev(x):
    r = 0
    for _ in range(6):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


def _ntt(a, root):
    t = [a[_bitrev(i)] for i in range(D)]
    ln = 1
    while ln < D:
        wl = pow(root, D // (2 * ln), Q)
        i = 0
        while i < D:
            w = 1
            for j in range(ln):
                u = t[i + j]
                v = t[i + j + ln] * w % Q
                t[i + j] = (u + v) % Q
                t[i + j + ln] = (u - v) % Q
                w = w * wl % Q
            i += 2 * ln
        ln *= 2
    return t


def pmul_nwc(a, b):
    ap = [x * p % Q for x, p in zip(a, PSI_POW)]
    bp = [x * p % Q for x, p in zip(b, PSI_POW)]
    cp = _ntt(ap, W64)
    dp = _ntt(bp, W64)
    ep = [x * y % Q for x, y in zip(cp, dp)]
    fp = [(x * NINV) % Q for x in _ntt(ep, pow(W64, 63, Q))]
    pinv, cur = [1], 1
    psi_inv = pow(PSI, 127, Q)
    for _ in range(D - 1):
        cur = cur * psi_inv % Q
        pinv.append(cur)
    return [(x * p) % Q for x, p in zip(fp, pinv)]


def inner(aa, bb):
    return sum(centered(x) * centered(y) for pa, pb in zip(aa, bb)
               for x, y in zip(pa, pb)) % Q


def matvec(A, w):
    out = []
    for row in A:
        acc = [0] * D
        for a, p in zip(row, w):
            acc = padd(acc, pmul_nwc(a, p))
        out.append(acc)
    return out


# ---------------------------------------------------------------- transcript
class T:
    def __init__(self, domain: bytes):
        self.s = blake3(domain)

    def absorb(self, label: bytes, data: bytes):
        assert len(label) <= 64 and len(data) <= 4096
        if len(data) <= 1024:
            self.s = blake3(self.s + label + struct.pack("<H", len(data)) + data)
        else:
            self.s = blake3(self.s + label + struct.pack("<H", len(data)) + blake3(data))

    def chal(self, tag: int) -> bytes:
        return xof(self.s, tag, 32)


# ---------------------------------------------------------------- protocol
def expand_matrix(seed: bytes):
    A = []
    for r in range(NROWS):
        row = []
        for c in range(MCOLS):
            vals = None
            for attempt in range(8):
                stream = xof(seed + bytes([0x41, r, c, attempt]), 0x41, 2048)
                # NOTE: mirrors Rust retry loop byte-for-byte (same domains).
                vals, pos = [], 0
                while len(vals) < D and pos + 4 <= len(stream):
                    v = struct.unpack("<I", stream[pos:pos + 4])[0]
                    pos += 4
                    if v < Q:
                        vals.append(v)
                if len(vals) >= D:
                    break
            if vals is None or len(vals) < D:
                raise RuntimeError("matrix shortfall")
            row.append(vals[:D])
        A.append(row)
    return A


def sample_binary(A, seed: bytes):
    stream = xof(seed, 0x77, 1024)
    b, pos = [], 0
    for _ in range(MCOLS):
        p = []
        for _ in range(D):
            p.append(stream[pos] % 2)
            pos += 1
        b.append(p)
    return b, matvec(A, b)


def check_relation_bin(A, b, y) -> bool:
    if matvec(A, b) != y:
        return False
    for p in b:
        for c in p:
            v = centered(c)
            if v < -1 or v > 1:
                return False
    neg2 = sum(v * (v - 1) for p in b for v in (centered(c) for c in p))
    if neg2 != 0:
        return False
    return sum(centered(c) ** 2 for p in b for c in p) <= B_NORM * B_NORM


def bin_challenge(A, y, salt: bytes, j: int, t1, u, ctx=None) -> bytes:
    tr = T(b"sq-pq/v0.3/R*-bin-ctx" if ctx is not None else b"sq-pq/v0.3/R*-bin")
    pbytes = D.to_bytes(8, "little") + Q.to_bytes(4, "little") \
        + BETA.to_bytes(4, "little") + B_NORM.to_bytes(4, "little") \
        + RESP.to_bytes(4, "little") + bytes([TAU, PROOF_VERSION]) + b"\x00" * 6
    tr.absorb(b"params", pbytes)
    tr.absorb(b"rel", b"R-bin")
    tr.absorb(b"A", blake3(flat_mat(A)))
    tr.absorb(b"y", flat_polys(y))
    if ctx is not None:
        tr.absorb(b"ctx", ctx)
    tr.absorb(b"salt", salt)
    tr.absorb(b"round", bytes([j]))
    tr.absorb(b"t1", flat_polys(t1))
    tr.absorb(b"u", struct.pack("<I", u))
    return tr.chal(0x50)


def prove_bin(A, b, y, salt: bytes, ctx=None) -> bytes:
    assert len(salt) == 32
    assert check_relation_bin(A, b, y)
    body = bytearray(PROOF_BYTES - 1)
    uvs = []
    for j in range(TAU):
        for attempt in range(RETRIES):
            seed = blake3(salt + bytes([j, attempt]))
            r = sample_mask(seed)
            t1 = matvec(A, r)
            u = inner(r, r)
            c = expand_chal(bin_challenge(A, y, salt, j, t1, u, ctx))
            cw = [pmul_nwc(c, p) for p in b]
            z = [padd(rp, cp) for rp, cp in zip(r, cw)]
            v = 0
            if all(abs(centered(x)) <= RESP for p in z for x in p):
                break
        else:
            raise RuntimeError("sampling exhausted")
        off = j * ROUND_N
        body[off:off + COMMIT_N] = flat_polys(t1)
        body[off + COMMIT_N:off + ROUND_N] = pack_z(z)
        uvs += [u, v]
    for i, v in enumerate(uvs):
        body[PACK_BASE + i * 4:PACK_BASE + (i + 1) * 4] = struct.pack("<I", v)
    body[CHAL_BASE:CHAL_BASE + 32] = salt
    return bytes([PROOF_VERSION]) + bytes(body)


def verify_bin(A, y, proof: bytes, ctx=None) -> bool:
    if len(proof) != PROOF_BYTES or proof[0] != PROOF_VERSION:
        return False
    body = proof[1:]
    if any(body[PACK_BASE + 4:PACK_BASE + 8]):
        return False
    salt = body[CHAL_BASE:CHAL_BASE + 32]
    for i in range(2 * TAU):
        if struct.unpack("<I", body[PACK_BASE + i * 4:PACK_BASE + (i + 1) * 4])[0] >= Q:
            return False
    for j in range(TAU):
        base = j * ROUND_N
        t1 = [list(struct.unpack("<64I", body[base + r * 256:base + (r + 1) * 256]))
              for r in range(NROWS)]
        if any(c >= Q for p in t1 for c in p):
            return False
        zb = base + COMMIT_N
        z = unpack_z(bytes(body[zb:zb + Z_N]))
        u = struct.unpack("<I", body[PACK_BASE + 2 * j * 4:PACK_BASE + (2 * j + 1) * 4])[0]
        c = expand_chal(bin_challenge(A, y, salt, j, t1, u, ctx))
        for r in range(NROWS):
            lhs = [0] * D
            for arow, zp in zip(A[r], z):
                lhs = padd(lhs, pmul_nwc(arow, zp))
            rhs = padd(t1[r], pmul_nwc(c, y[r]))
            if lhs != rhs:
                return False
        if any(abs(centered(x)) > RESP for p in z for x in p):
            return False
    return True


def sample_witness(A, seed: bytes):
    stream = xof(seed, 0x77, 1024)
    w, pos = [], 0
    for _ in range(MCOLS):
        p = []
        for _ in range(D):
            p.append([0, 1, Q - 1][stream[pos] % 3])
            pos += 1
        w.append(p)
    return w, matvec(A, w), inner(w, w)


def sample_mask(seed: bytes, S=None):
    S = MASK_S if S is None else S
    R = 2 * S + 1
    bound = (2**32 // R) * R
    out = []
    for c in range(MCOLS):
        stream = xof(seed + bytes([0x6D, c]), 0x42, 512)
        vals, pos = [], 0
        while len(vals) < D:
            v = struct.unpack("<I", stream[pos:pos + 4])[0]
            pos += 4
            if v < bound:
                vals.append((v % R) - S)
            if pos + 4 > len(stream):
                raise RuntimeError("mask shortfall")
        out.append([v % Q for v in vals])
    return out


def expand_chal(seed: bytes):
    stream = xof(seed, 0x50, 128)
    used, out, placed = [False] * D, [0] * D, 0
    for b in stream[:96]:
        if placed >= CHAL_W:
            break
        p = b % D
        if not used[p]:
            used[p] = True
            out[p] = 1 if (stream[96 + placed] & 1) == 0 else Q - 1
            placed += 1
    p = 0
    while placed < CHAL_W and p < D:
        if not used[p]:
            used[p] = True
            out[p] = 1
            placed += 1
        p += 1
    return out


def prove(A, w, y, t, salt: bytes) -> bytes:
    assert len(salt) == 32
    body = bytearray(PROOF_BYTES - 1)
    uvs = []
    for j in range(TAU):
        for attempt in range(RETRIES):
            seed = blake3(salt + bytes([j, attempt]))
            r = sample_mask(seed)
            t1 = matvec(A, r)
            u = inner(r, r)
            tr = T(b"sq-pq/v0.3/R*")
            pbytes = D.to_bytes(8, "little") + Q.to_bytes(4, "little") \
                + BETA.to_bytes(4, "little") + B_NORM.to_bytes(4, "little") \
                + RESP.to_bytes(4, "little") + bytes([TAU, PROOF_VERSION]) + b"\x00" * 6
            tr.absorb(b"params", pbytes)
            tr.absorb(b"A", blake3(flat_mat(A)))
            tr.absorb(b"y", flat_polys(y))
            tr.absorb(b"t", struct.pack("<I", t))
            tr.absorb(b"salt", salt)
            tr.absorb(b"round", bytes([j]))
            tr.absorb(b"t1", flat_polys(t1))
            tr.absorb(b"u", struct.pack("<I", u))
            c = expand_chal(tr.chal(0x50))
            cw = [pmul_nwc(c, p) for p in w]
            z = [padd(rp, cp) for rp, cp in zip(r, cw)]
            # Packing scalar REMOVED (audit finding): its variance encodes
            # ||cw||2 (w = 0 forces v == 0), a witness distinguisher through
            # the only non-response wire value. Slots stay zero (as in Rust).
            v = 0
            if all(abs(centered(x)) <= RESP for p in z for x in p):
                break
        else:
            raise RuntimeError("sampling exhausted")
        off = j * ROUND_N
        body[off:off + COMMIT_N] = flat_polys(t1)
        body[off + COMMIT_N:off + ROUND_N] = pack_z(z)
        uvs += [u, v]
    for i, v in enumerate(uvs):
        body[PACK_BASE + i * 4:PACK_BASE + (i + 1) * 4] = struct.pack("<I", v)
    body[CHAL_BASE:CHAL_BASE + 32] = salt
    return bytes([PROOF_VERSION]) + bytes(body)


def flat_polys(polys):
    b = b""
    for p in polys:
        for c in p:
            b += struct.pack("<I", c)
    return b


def pack_z(z):
    # 15-bit LSB-first offset-binary, coeff-major; mirrors encode_z_packed.
    out = bytearray(Z_N)
    acc = bits = pos = 0
    for p in z:
        for c in p:
            v = c if c <= RESP else c - Q
            assert -RESP <= v <= RESP, "model encodes valid z only"
            e = v + PACK_OFF_V
            acc |= e << bits
            bits += PACK_BITS
            while bits >= 8:
                out[pos] = acc & 0xFF
                acc >>= 8
                bits -= 8
                pos += 1
    assert pos == Z_N and bits == 0
    return bytes(out)


def unpack_z(raw):
    assert len(raw) == Z_N
    out, acc, bits, pos = [], 0, 0, 0
    cur = []
    for _ in range(MCOLS * D):
        while bits < PACK_BITS:
            acc |= raw[pos] << bits
            bits += 8
            pos += 1
        w = acc & 0x7FFF
        acc >>= PACK_BITS
        bits -= PACK_BITS
        assert Z_MIN <= w <= Z_MAX, f"non-canonical word {w}"
        v = w - PACK_OFF_V
        cur.append(v % Q)
        if len(cur) == 64:
            out.append(cur)
            cur = []
    return out


def verify(A, y, t, proof: bytes) -> bool:
    if len(proof) != PROOF_BYTES or proof[0] != PROOF_VERSION:
        return False
    body = proof[1:]
    # Pack v slot canonically zero (F24 malleability fix, mirrors Rust).
    # No reserved tails (trimmed cutover).
    if any(body[PACK_BASE + 4:PACK_BASE + 8]):
        return False
    salt = body[CHAL_BASE:CHAL_BASE + 32]
    for i in range(2 * TAU):
        if struct.unpack("<I", body[PACK_BASE + i * 4:PACK_BASE + (i + 1) * 4])[0] >= Q:
            return False
    for j in range(TAU):
        base = j * ROUND_N
        t1 = [list(struct.unpack("<64I", body[base + r * 256:base + (r + 1) * 256]))
              for r in range(NROWS)]
        if any(c >= Q for p in t1 for c in p):
            return False
        zb = base + COMMIT_N
        z = unpack_z(bytes(body[zb:zb + Z_N]))
        u = struct.unpack("<I", body[PACK_BASE + 2 * j * 4:PACK_BASE + (2 * j + 1) * 4])[0]
        tr = T(b"sq-pq/v0.3/R*")
        pbytes = D.to_bytes(8, "little") + Q.to_bytes(4, "little") \
            + BETA.to_bytes(4, "little") + B_NORM.to_bytes(4, "little") \
            + RESP.to_bytes(4, "little") + bytes([TAU, PROOF_VERSION]) + b"\x00" * 6
        tr.absorb(b"params", pbytes)
        tr.absorb(b"A", blake3(flat_mat(A)))
        tr.absorb(b"y", flat_polys(y))
        tr.absorb(b"t", struct.pack("<I", t))
        tr.absorb(b"salt", salt)
        tr.absorb(b"round", bytes([j]))
        tr.absorb(b"t1", flat_polys(t1))
        tr.absorb(b"u", struct.pack("<I", u))
        c = expand_chal(tr.chal(0x50))
        for r in range(NROWS):
            lhs = [0] * D
            for arow, zp in zip(A[r], z):
                lhs = padd(lhs, pmul_nwc(arow, zp))
            rhs = padd(t1[r], pmul_nwc(c, y[r]))
            if lhs != rhs:
                return False
        if any(abs(centered(x)) > RESP for p in z for x in p):
            return False
    return True


def flat_mat(A):
    b = b""
    for row in A:
        for p in row:
            for c in p:
                b += struct.pack("<I", c)
    return b


# ---------------------------------------------------------------- mixed (R_mixed v1)
M_MASK, M_RESP = 16384, 16356
M_MASK_A, M_RESP_A = 1 << 26, (1 << 26) - (1 << 20)
M_OFF, M_MIN, M_MAX, M_BITS = 16384, 28, 32740, 15
M_OFF_A, M_MIN_A, M_MAX_A, M_BITS_A = 1 << 26, 28, (1 << 26) + ((1 << 26) - (1 << 20)), 27
M_VER = 6
M_ROUND_IN, M_ROUND_OUT = 9360, 7344
M_PACK_IN = TAU * M_ROUND_IN
M_CHAL_IN = M_PACK_IN + 8
M_PACK_OUT = TAU * M_ROUND_OUT
M_CHAL_OUT = M_PACK_OUT + 8
M_IN_BYTES = 1 + TAU * M_ROUND_IN + 8 + 32
M_OUT_BYTES = 1 + TAU * M_ROUND_OUT + 8 + 32
assert M_IN_BYTES == 9401 and M_OUT_BYTES == 7385
M_RETRIES = 16


def amount_scalar(b):
    return sum((1 << k) * centered(c) for k, c in enumerate(b[:20])) % Q


def check_bits(b):
    if any(abs(centered(c)) > 1 for c in b):
        return False
    if sum(v * (v - 1) for v in (centered(c) for c in b)) != 0:
        return False
    return all(c == 0 for c in b[20:])


def check_amount_block(a):
    return a[0] < (1 << 20) and all(c == 0 for c in a[1:])


def matvec_small(A, x):
    out = []
    for row in A:
        acc = [0] * D
        for p, q in zip(row, x):
            acc = padd(acc, pmul_naive(p, q))
        out.append(acc)
    return out


def check_mixed_in(Av, Am, Apk, Ap, An, w, cv, cm, pk, n):
    b, ab, sk, rv, rm = w
    if not check_bits(b) or not check_amount_block(ab):
        return False
    if any(abs(centered(c)) > 1 for blk in (sk, rv, rm) for p in blk for c in p):
        return False
    if amount_scalar(b) != ab[0]:
        return False
    if [padd(p, ab) for p in matvec(Av, rv)] != cv:
        return False
    pkpad = pk + [[0] * D] * (MCOLS - len(pk))
    if [padd(padd(p, ab), q) for p, q in zip(matvec(Am, rm), matvec(Apk, pkpad))] != cm:
        return False
    if matvec_small(Ap, sk) != pk:
        return False
    if matvec_small(An, sk) != n:
        return False
    return True


def check_mixed_out(Av, Am, Apk, w, cv, cm, recipient):
    b, ab, rv, rm = w
    if not check_bits(b) or not check_amount_block(ab):
        return False
    if any(abs(centered(c)) > 1 for blk in (rv, rm) for p in blk for c in p):
        return False
    if amount_scalar(b) != ab[0]:
        return False
    if [padd(p, ab) for p in matvec(Av, rv)] != cv:
        return False
    pkpad = recipient + [[0] * D] * (MCOLS - len(recipient))
    if [padd(padd(p, ab), q) for p, q in zip(matvec(Am, rm), matvec(Apk, pkpad))] != cm:
        return False
    return True


def pack_mixed(blocks, resp, off, mn, mx, bits, outlen):
    out = bytearray(outlen)
    acc = bo = pos = 0
    for blk in blocks:
        for p in blk:
            for c in p:
                v = c if c <= resp else c - Q
                assert -resp <= v <= resp, "model encodes valid z only"
                e = v + off
                assert mn <= e <= mx, "model encodes valid z only"
                acc |= e << bo
                bo += bits
                while bo >= 8:
                    out[pos] = acc & 0xFF
                    acc >>= 8
                    bo -= 8
                    pos += 1
    assert pos == outlen and bo == 0
    return bytes(out)


def unpack_mixed(raw, npolys, off, mn, mx, bits):
    assert len(raw) == (npolys * D * bits) // 8
    out, acc, bo, pos, cur = [], 0, 0, 0, []
    for _ in range(npolys * D):
        while bo < bits:
            acc |= raw[pos] << bo
            bo += 8
            pos += 1
        w = acc & ((1 << bits) - 1)
        acc >>= bits
        bo -= bits
        assert mn <= w <= mx, f"non-canonical word {w}"
        cur.append((w - off) % Q)
        if len(cur) == D:
            out.append(cur)
            cur = []
    return out


def sample_masks_mixed(salt: bytes, rnd: int, att: int):
    seed = blake3(salt + bytes([rnd, att]))
    out = {}
    for tag, key, n in ((0xB0, "b", 1), (0xB4, "a", 1), (0xB1, "sk", 4),
                        (0xB2, "rv", MCOLS), (0xB3, "rm", MCOLS)):
        S = M_MASK_A if key == "a" else M_MASK
        polys = []
        for c in range(n):
            stream = xof(blake3(seed + bytes([tag])) + bytes([0x6D, c]), 0x42, 512)
            R = 2 * S + 1
            bound = (2**32 // R) * R
            vals, pos = [], 0
            while len(vals) < D:
                v = struct.unpack("<I", stream[pos:pos + 4])[0]
                pos += 4
                if v < bound:
                    vals.append((v % R) - S)
            polys.append([v % Q for v in vals])
        out[key] = polys
    return out


def mixed_challenge(pubs, salt: bytes, j: int, t1s, u: int, ctx, is_in: bool):
    tr = T(b"sq-pq/v0.4/R*-mixed-ctx" if ctx is not None else b"sq-pq/v0.4/R*-mixed")
    pbytes = D.to_bytes(8, "little") + Q.to_bytes(4, "little") \
        + BETA.to_bytes(4, "little") + B_NORM.to_bytes(4, "little") \
        + M_RESP.to_bytes(4, "little") + bytes([TAU, M_VER]) + b"\x00" * 6
    tr.absorb(b"params", pbytes)
    tr.absorb(b"rel", b"R-mixed-in" if is_in else b"R-mixed-out")
    for tag, d in pubs["digests"]:
        tr.absorb(tag, d)
    for tag, y in pubs["ys"]:
        tr.absorb(tag, y)
    if ctx is not None:
        tr.absorb(b"ctx", ctx)
    tr.absorb(b"salt", salt)
    tr.absorb(b"round", bytes([j]))
    for tag, t1 in t1s:
        tr.absorb(tag, t1)
    tr.absorb(b"u", struct.pack("<I", u))
    return tr.chal(0x50)


def sample_mixed_in(Amats, seed: bytes):
    Av, Am, Apk, Ap, An = Amats
    stream = xof(seed, 0x79, 2048)
    pos = 0

    def nxt():
        nonlocal pos
        v = stream[pos] % 3
        pos += 1
        return v

    b = [0] * D
    for k in range(20):
        b[k] = stream[pos] % 2
        pos += 1
    sk = []
    for _ in range(4):
        p = []
        for _ in range(D):
            p.append([0, 1, Q - 1][nxt()])
        sk.append(p)
    rv = []
    for _ in range(MCOLS):
        p = []
        for _ in range(D):
            p.append([0, 1, Q - 1][nxt()])
        rv.append(p)
    rm = []
    for _ in range(MCOLS):
        p = []
        for _ in range(D):
            p.append([0, 1, Q - 1][nxt()])
        rm.append(p)
    a = sum((1 << k) * b[k] for k in range(20))
    ab = [a] + [0] * (D - 1)
    cv = [padd(p, ab) for p in matvec(Av, rv)]
    pk = matvec_small(Ap, sk)
    pkpad = pk + [[0] * D] * (MCOLS - len(pk))
    cm = [padd(padd(p, ab), q) for p, q in zip(matvec(Am, rm), matvec(Apk, pkpad))]
    n = matvec_small(An, sk)
    w = (b, ab, sk, rv, rm)
    assert check_mixed_in(Av, Am, Apk, Ap, An, w, cv, cm, pk, n)
    return w, (cv, cm, pk, n)


def sample_mixed_out(Amats, recipient, seed: bytes):
    Av, Am, Apk = Amats
    stream = xof(seed, 0x79, 2048)
    pos = 0

    def nxt():
        nonlocal pos
        v = stream[pos] % 3
        pos += 1
        return v

    b = [0] * D
    for k in range(20):
        b[k] = stream[pos] % 2
        pos += 1
    rv = []
    for _ in range(MCOLS):
        p = []
        for _ in range(D):
            p.append([0, 1, Q - 1][nxt()])
        rv.append(p)
    rm = []
    for _ in range(MCOLS):
        p = []
        for _ in range(D):
            p.append([0, 1, Q - 1][nxt()])
        rm.append(p)
    a = sum((1 << k) * b[k] for k in range(20))
    ab = [a] + [0] * (D - 1)
    cv = [padd(p, ab) for p in matvec(Av, rv)]
    pkpad = recipient + [[0] * D] * (MCOLS - len(recipient))
    cm = [padd(padd(p, ab), q) for p, q in zip(matvec(Am, rm), matvec(Apk, pkpad))]
    w = (b, ab, rv, rm)
    assert check_mixed_out(Av, Am, Apk, w, cv, cm, recipient)
    return w, (cv, cm, recipient)


def prove_mixed(Amats, w, stmt, salt: bytes, ctx, is_in: bool) -> bytes:
    assert len(salt) == 32
    if is_in:
        Av, Am, Apk, Ap, An = Amats
        cv, cm, pk, n = stmt
        pubs = {
            "digests": [(b"Adv", blake3(flat_mat(Av))), (b"Adm", blake3(flat_mat(Am))),
                        (b"Apk", blake3(flat_mat(Apk))), (b"Ap", blake3(flat_mat(Ap))),
                        (b"An", blake3(flat_mat(An)))],
            "ys": [(b"ycv", flat_polys(cv)), (b"ycm", flat_polys(cm)),
                   (b"ypk", flat_polys(pk)), (b"yn", flat_polys(n))],
        }
        body = bytearray(M_IN_BYTES - 1)
        zlen, off = M_ROUND_IN, M_PACK_IN
    else:
        Av, Am, Apk = Amats
        cv, cm, recipient = stmt
        pubs = {
            "digests": [(b"Adv", blake3(flat_mat(Av))), (b"Adm", blake3(flat_mat(Am))),
                        (b"Apk", blake3(flat_mat(Apk)))],
            "ys": [(b"ycv", flat_polys(cv)), (b"ycm", flat_polys(cm)),
                   (b"yrc", flat_polys(recipient))],
        }
        body = bytearray(M_OUT_BYTES - 1)
        zlen, off = M_ROUND_OUT, M_PACK_OUT
    uvs = []
    for j in range(TAU):
        for attempt in range(16):
            seed = blake3(salt + bytes([j, attempt]))
            masks = sample_masks_mixed(salt, j, attempt)
            t1 = {}
            t1["cv"] = [padd(p, masks["a"][0]) for p in matvec(Av, masks["rv"])]
            t1["cm"] = [padd(p, masks["a"][0]) for p in matvec(Am, masks["rm"])]
            if is_in:
                t1["pk"] = matvec_small(Ap, masks["sk"])
                t1["n"] = matvec_small(An, masks["sk"])
            keys = ("b", "a", "sk", "rv", "rm") if is_in else ("b", "a", "rv", "rm")
            u = sum(inner([r], [r]) for k in keys for r in masks[k]) % Q
            t1list = [(b"t1cv", flat_polys(t1["cv"])), (b"t1cm", flat_polys(t1["cm"]))]
            if is_in:
                t1list += [(b"t1pk", flat_polys(t1["pk"])), (b"t1n", flat_polys(t1["n"]))]
            c = expand_chal(mixed_challenge(pubs, salt, j, t1list, u, ctx, is_in))
            # responses per block
            z = {}
            ok = True
            wb = wblocks(w, is_in)
            for key in wb:
                zb = []
                for rp, wp in zip(masks[key], wb[key]):
                    zp = padd(rp, pmul_nwc(c, wp))
                    zb.append(zp)
                z[key] = zb
                B = M_RESP_A if key == "a" else M_RESP
                if any(abs(centered(x)) > B for p in zb for x in p):
                    ok = False
                    break
            if not ok:
                continue
            # store round
            base = j * zlen
            body[base:base + len(flat_polys(t1["cv"]))] = bytes(flat_polys(t1["cv"]))
            o = base + len(flat_polys(t1["cv"]))
            body[o:o + len(flat_polys(t1["cm"]))] = bytes(flat_polys(t1["cm"]))
            o += len(flat_polys(t1["cm"]))
            if is_in:
                body[o:o + 768] = bytes(flat_polys(t1["pk"]))
                o += 768
                body[o:o + 768] = bytes(flat_polys(t1["n"]))
                o += 768
            if is_in:
                order = [z["b"], z["sk"], z["rv"], z["rm"]]
            else:
                order = [z["b"], z["rv"], z["rm"]]
            zb0 = base + (6144 if is_in else 4608)
            packed = pack_mixed(order, M_RESP, M_OFF, M_MIN, M_MAX, M_BITS,
                                3000 if is_in else 2520)
            body[zb0:zb0 + len(packed)] = packed
            packed_a = pack_mixed([z["a"]], M_RESP_A, M_OFF_A, M_MIN_A, M_MAX_A,
                                  M_BITS_A, 216)
            body[zb0 + len(packed):zb0 + len(packed) + 216] = packed_a
            uvs += [u, 0]
            break
        else:
            raise RuntimeError("sampling exhausted")
    for i, v in enumerate(uvs):
        body[off + i * 4:off + (i + 1) * 4] = struct.pack("<I", v)
    body[off + 8:off + 40] = salt
    return bytes([M_VER]) + bytes(body)


def wblocks(w, is_in):
    if is_in:
        b, ab, sk, rv, rm = w
        return {"b": [b], "a": [ab], "sk": sk, "rv": rv, "rm": rm}
    b, ab, rv, rm = w
    return {"b": [b], "a": [ab], "rv": rv, "rm": rm}


def verify_mixed(Amats, stmt, proof: bytes, ctx, is_in: bool) -> bool:
    exp_len = M_IN_BYTES if is_in else M_OUT_BYTES
    if len(proof) != exp_len or proof[0] != M_VER:
        return False
    body = proof[1:]
    off = M_PACK_IN if is_in else M_PACK_OUT
    chal = M_CHAL_IN if is_in else M_CHAL_OUT
    if any(body[off + 4:off + 8]):
        return False
    salt = body[chal:chal + 32]
    if is_in:
        Av, Am, Apk, Ap, An = Amats
        cv, cm, pk, n = stmt
        pubs = {
            "digests": [(b"Adv", blake3(flat_mat(Av))), (b"Adm", blake3(flat_mat(Am))),
                        (b"Apk", blake3(flat_mat(Apk))), (b"Ap", blake3(flat_mat(Ap))),
                        (b"An", blake3(flat_mat(An)))],
            "ys": [(b"ycv", flat_polys(cv)), (b"ycm", flat_polys(cm)),
                   (b"ypk", flat_polys(pk)), (b"yn", flat_polys(n))],
        }
        zlen = M_ROUND_IN
        pkpad = pk + [[0] * D] * (MCOLS - len(pk))
        link = matvec(Apk, pkpad)
    else:
        Av, Am, Apk = Amats
        cv, cm, recipient = stmt
        pubs = {
            "digests": [(b"Adv", blake3(flat_mat(Av))), (b"Adm", blake3(flat_mat(Am))),
                        (b"Apk", blake3(flat_mat(Apk)))],
            "ys": [(b"ycv", flat_polys(cv)), (b"ycm", flat_polys(cm)),
                   (b"yrc", flat_polys(recipient))],
        }
        zlen = M_ROUND_OUT
        pkpad = recipient + [[0] * D] * (MCOLS - len(recipient))
        link = matvec(Apk, pkpad)
    for j in range(TAU):
        base = j * zlen
        t1cv = [list(struct.unpack("<64I", body[base + r * 256:base + (r + 1) * 256]))
                for r in range(NROWS)]
        if any(c >= Q for p in t1cv for c in p):
            return False
        o = base + len(flat_polys(t1cv))
        t1cm = [list(struct.unpack("<64I", body[o + r * 256:o + (r + 1) * 256]))
                for r in range(NROWS)]
        if any(c >= Q for p in t1cm for c in p):
            return False
        o += len(flat_polys(t1cm))
        t1 = {"cv": t1cv, "cm": t1cm}
        if is_in:
            t1["pk"] = [list(struct.unpack("<64I", body[o + r * 256:o + (r + 1) * 256]))
                        for r in range(3)]
            if any(c >= Q for p in t1["pk"] for c in p):
                return False
            o += 768
            t1["n"] = [list(struct.unpack("<64I", body[o + r * 256:o + (r + 1) * 256]))
                       for r in range(3)]
            if any(c >= Q for p in t1["n"] for c in p):
                return False
            o += 768
            zb = o
            zmain = unpack_mixed(bytes(body[zb:zb + 3000]), 25, M_OFF, M_MIN, M_MAX, M_BITS)
            zam = unpack_mixed(bytes(body[zb + 3000:zb + 3216]), 1, M_OFF_A, M_MIN_A,
                               M_MAX_A, M_BITS_A)
            z = {"b": zmain[0:1], "a": zam, "sk": zmain[1:5], "rv": zmain[5:15],
                 "rm": zmain[15:25]}
        else:
            zb = o
            zmain = unpack_mixed(bytes(body[zb:zb + 2520]), 21, M_OFF, M_MIN, M_MAX, M_BITS)
            zam = unpack_mixed(bytes(body[zb + 2520:zb + 2736]), 1, M_OFF_A, M_MIN_A,
                               M_MAX_A, M_BITS_A)
            z = {"b": zmain[0:1], "a": zam, "rv": zmain[1:11], "rm": zmain[11:21]}
        u = struct.unpack("<I", body[off + 2 * j * 4:off + (2 * j + 1) * 4])[0]
        t1list = [(b"t1cv", flat_polys(t1["cv"])), (b"t1cm", flat_polys(t1["cm"]))]
        if is_in:
            t1list += [(b"t1pk", flat_polys(t1["pk"])), (b"t1n", flat_polys(t1["n"]))]
        c = expand_chal(mixed_challenge(pubs, salt, j, t1list, u, ctx, is_in))
        # cv equation: A*rv + za == t1cv + c*cv
        az = matvec(Av, z["rv"])
        for r in range(NROWS):
            lhs = padd(az[r], z["a"][0])
            rhs = padd(t1["cv"][r], pmul_nwc(c, cv[r]))
            if lhs != rhs:
                return False
        # cm equation: + c*link on the left
        azm = matvec(Am, z["rm"])
        for r in range(NROWS):
            lhs = padd(padd(azm[r], z["a"][0]), pmul_nwc(c, link[r]))
            rhs = padd(t1["cm"][r], pmul_nwc(c, cm[r]))
            if lhs != rhs:
                return False
        if is_in:
            for tkey, mat, y in (("pk", Ap, pk), ("n", An, n)):
                azs = matvec_small(mat, z["sk"])
                for r in range(3):
                    if azs[r] != padd(t1[tkey][r], pmul_nwc(c, y[r])):
                        return False
        Bm, Ba = M_RESP, M_RESP_A
        for key in z:
            B = Ba if key == "a" else Bm
            if any(abs(centered(x)) > B for p in z[key] for x in p):
                return False
    return True
