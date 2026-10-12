#!/usr/bin/env python3
"""Byte-identical differential for R_mixed: Rust `vectors_mixed` vs model."""

import struct
import subprocess
import sys

sys.path.insert(0, "tools")
import model


def unflat9(h):
    b = bytes.fromhex(h)
    return [list(struct.unpack("<64I", b[r * 256:(r + 1) * 256])) for r in range(9)]


def unflat3(h):
    b = bytes.fromhex(h)
    return [list(struct.unpack("<64I", b[r * 256:(r + 1) * 256])) for r in range(3)]


def main():
    out = subprocess.run(
        ["cargo", "run", "--release", "--features", "legacy", "--example", "vectors_mixed"],
        capture_output=True, text=True, check=True,
    ).stdout.strip().split("\n")
    vals = {}
    for line in out:
        k, v = line.split("=", 1)
        vals.setdefault(k, []).append(v)
    A = model.expand_matrix(bytes([11] * 32))
    Am = model.expand_matrix(bytes([12] * 32))
    Apk = model.expand_matrix(bytes([13] * 32))
    Ap = [row[:4] for row in model.expand_matrix(bytes([14] * 32))[:3]]
    An = [row[:4] for row in model.expand_matrix(bytes([15] * 32))[:3]]
    Amats = (A, Am, Apk, Ap, An)
    w, stmt = model.sample_mixed_in(Amats, bytes([0xD1] * 32))
    cv, cm, pk, n = stmt
    assert model.flat_polys(cv).hex() == vals["MYCV"][0], "ycv mismatch"
    assert model.flat_polys(cm).hex() == vals["MYCM"][0], "ycm mismatch"
    assert model.flat_polys(pk).hex() == vals["MYPK"][0], "ypk mismatch"
    assert model.flat_polys(n).hex() == vals["MYN"][0], "yn mismatch"
    mine = model.prove_mixed(Amats, w, stmt, bytes([0] * 32), None, True).hex()
    assert mine == vals["PROOFMI"][0], "mixed-in proof mismatch"
    assert model.verify_mixed(Amats, stmt, bytes.fromhex(vals["PROOFMI"][0]), None, True)
    print("mixed-in differential: 1/1 byte-identical")
    w2, stmt2 = model.sample_mixed_out((A, Am, Apk), pk, bytes([0xD2] * 32))
    cv2, cm2, rc2 = stmt2
    assert model.flat_polys(cv2).hex() == vals["MOCV"][0], "out ycv mismatch"
    assert model.flat_polys(cm2).hex() == vals["MOCM"][0], "out ycm mismatch"
    mine2 = model.prove_mixed((A, Am, Apk), w2, stmt2, bytes([0] * 32), None, False).hex()
    assert mine2 == vals["PROOFMO"][0], "mixed-out proof mismatch"
    assert model.verify_mixed((A, Am, Apk), stmt2, bytes.fromhex(vals["PROOFMO"][0]), None, False)
    print("mixed-out differential: 1/1 byte-identical")
    base = bytes.fromhex(vals["PROOFMI"][0])
    muts = 0
    # v7 layout (in 3385 B): ver 0, digests 1/33/65/97, z 129/500/3128,
    # za 3129/3344, pack 3345, salt 3353/3384.
    # (zb amount-BIT region 129-248 deliberately excluded: O-RANGE, in-bound
    # flips survive — see rmixed::mixed_zb_unconstrained_range_gap.)
    # v6 trim layout (in 9401 B): ver 0, t1cv 1, t1cm 2500, t1pk 5000,
    # zrv 7500, za 9200, salt 9390.
    for pos in (0, 1, 33, 65, 500, 1500, 3128, 3345, 3353, 3384):
        bad = bytearray(base)
        bad[pos] ^= 0x01
        assert not model.verify_mixed(Amats, stmt, bytes(bad), None, True), f"mutant at {pos}"
        muts += 1
    print(f"mixed adversarial agreement: {muts}/{muts} mutants rejected by model")


if __name__ == "__main__":
    main()
