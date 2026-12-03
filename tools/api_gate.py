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

ALLOW = {
    "verify_ctx", "verify_bin_ctx", "verify_mixed_in", "verify_mixed_out",
    # Prepared verifiers are the same dual-use verifiers with cached public
    # matrix material (no secrets; SR-1 concerns mask derivation only).
    "verify_ctx_prepared", "verify_bin_ctx_prepared",
    "verify_mixed_in_prepared", "verify_mixed_out_prepared",
    "verify_ctx_batch", "verify_ctx_batch_prepared",
}
FILES = ["src/prover.rs", "src/verifier.rs", "src/mixed.rs"]
CFG = '#[cfg(feature = "legacy")]'

# Secret-bearing types that must NOT derive Debug (WS3.6 self-audit:
# witnesses, openings, and key-holding wallets must never reach logs).
# Every one requires a hand-redacting impl instead (both crates deny
# missing_debug_implementations, so the gate forces derived-away AND
# redacting-present — the only compliant combination).
NO_DEBUG = [
    ("src/mixed.rs", "MixedWitnessIn", "MixedWitnessIn(<redacted>)"),
    ("src/mixed.rs", "MixedWitnessOut", "MixedWitnessOut(<redacted>)"),
    ("sq-chain/src/proof.rs", "InputRandomness", "InputRandomness(<redacted>)"),
    ("sq-chain/src/proof.rs", "OutputRandomness", "OutputRandomness(<redacted>)"),
    ("sq-chain/src/wallet.rs", "Wallet", "Wallet(<redacted>)"),
]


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


def check_no_debug(path, typ, marker):
    try:
        text = open(path).read()
    except FileNotFoundError:
        return [f"{path}: unreadable for secret-Debug gate"]
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if re.match(rf"(pub\s+)?struct\s+{typ}\b", line.strip()):
            attrs = []
            j = i - 1
            while j >= 0 and lines[j].strip().startswith("#["):
                attrs.append(lines[j].strip())
                j -= 1
            if any("Debug" in a for a in attrs):
                return [f"{path}:{i + 1}: secret type {typ} derives Debug"]
            if marker is not None and marker not in text:
                return [f"{path}: secret type {typ} lacks redacting Debug impl"]
            return []
    return [f"{path}: struct {typ} not found for secret-Debug gate"]


def main():
    bad = []
    for f in FILES:
        bad.extend(check(f))
    for path, typ, marker in NO_DEBUG:
        bad.extend(check_no_debug(path, typ, marker))
    if bad:
        print("API gate violations (D18/WS3.6):")
        for b in bad:
            print("  " + b)
        sys.exit(1)
    print(f"API gate: all non-hedged provers legacy-gated ({', '.join(FILES)}); "
          f"no Debug on {len(NO_DEBUG)} secret types")


if __name__ == "__main__":
    main()
