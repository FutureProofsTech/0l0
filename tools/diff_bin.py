#!/usr/bin/env python3
"""Byte-identical differential for R_bin: Rust `vectors_bin` vs model.prove_bin."""

import subprocess
import sys

sys.path.insert(0, "tools")
import model


def main():
    out = subprocess.run(
        ["cargo", "run", "--release", "--features", "legacy", "--example", "vectors_bin"],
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
    # v7 layout (1273 B, same wire as R*): ver 0, digest 1/32, z 33/600/1232,
    # pack 1233/1237, salt 1241/1272.
    for pos in (0, 1, 32, 33, 600, 1232, 1237, 1272):
        bad = bytearray(base)
        bad[pos] ^= 0x01
        assert not model.verify_bin(A, y, bytes(bad)), f"mutant accepted at {pos}"
        muts += 1
    print(f"bin adversarial agreement: {muts}/{muts} mutants rejected by model")


if __name__ == "__main__":
    main()
