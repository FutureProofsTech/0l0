#!/usr/bin/env python3
"""Byte-identical differential for R_bin: Rust `vectors_bin` vs model.prove_bin."""

import subprocess
import sys

sys.path.insert(0, "tools")
import model


def main():
    out = subprocess.run(
        ["cargo", "run", "--release", "--example", "vectors_bin"],
        capture_output=True, text=True, check=True,
    ).stdout.strip().split("\n")
    vals = {}
    for line in out:
        k, v = line.split("=", 1)
        vals.setdefault(k, []).append(v)
    A = model.expand_matrix(bytes([11] * 32))
    b, y = model.sample_binary(A, bytes([0x2B] * 32))
    assert model.flat_polys(y).hex() == vals["YB"][0], "y mismatch"
    assert model.verify_bin(A, y, bytes.fromhex(vals["PROOFB"][0])), "rust bin proof must verify in model"
    mine = model.prove_bin(A, b, y, bytes([0] * 32)).hex()
    assert mine == vals["PROOFB"][0], "bin proof mismatch"
    print("bin differential: 1/1 byte-identical")
    base = bytes.fromhex(vals["PROOFB"][0])
    muts = 0
    # TAU=1 v4 layout (3857 B): ver 0, t1 1, z 2305/3000, quads 3600, salt 3800.
    # TAU=1 trim layout (3545 B): ver 0, t1 1, z 2305/3000, quads 3508, salt 3520.
    for pos in (0, 1, 2305, 3000, 3508, 3520):
        bad = bytearray(base)
        bad[pos] ^= 0x01
        assert not model.verify_bin(A, y, bytes(bad)), f"mutant accepted at {pos}"
        muts += 1
    print(f"bin adversarial agreement: {muts}/{muts} mutants rejected by model")


if __name__ == "__main__":
    main()
