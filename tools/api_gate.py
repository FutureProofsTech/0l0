#!/usr/bin/env python3
"""WS0.9/WS3.1 API gate (D18): no unhedged prover reachable by default.

Asserts every top-level `pub fn prove*` / `pub fn verify*` whose name
lacks `hedged` is either:
  - gated by `#[cfg(feature = "legacy")]` directly above its doc
    comment (canonical shape: attribute, docs, item), or
  - an allowlisted dual-use item: `verify_ctx`, `verify_bin_ctx` (the
    deployment verifiers) and `verify_mixed_in` / `verify_mixed_out`
    (which take `Option<ctx>` and verify both domains; verifiers hold
    no secrets — SR-1 is about mask derivation, i.e. provers only,
    and the chain always passes `Some(ctx)`).

Exits nonzero on any violation.
"""

import re
import sys

ALLOW = {"verify_ctx", "verify_bin_ctx", "verify_mixed_in", "verify_mixed_out"}
FILES = ["src/prover.rs", "src/verifier.rs", "src/mixed.rs"]
CFG = '#[cfg(feature = "legacy")]'


def check(path):
    bad = []
    lines = open(path).read().split("\n")
    for i, line in enumerate(lines):
        m = re.match(r"pub fn (prove\w*|verify\w*)\(", line)
        if not m:
            continue
        name = m.group(1)
        if "hedged" in name or name in ALLOW:
            continue
        j = i - 1
        while j >= 0 and (lines[j].strip() == "" or lines[j].strip().startswith("///")):
            j -= 1
        if j < 0 or lines[j].strip() != CFG:
            bad.append(f"{path}:{i + 1}: ungated public {name}")
    return bad


def main():
    bad = []
    for f in FILES:
        bad.extend(check(f))
    if bad:
        print("API gate violations (D18):")
        for b in bad:
            print("  " + b)
        sys.exit(1)
    print(f"API gate: all non-hedged provers legacy-gated ({', '.join(FILES)})")


if __name__ == "__main__":
    main()
