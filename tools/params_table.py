#!/usr/bin/env python3
"""WS0.8: auto-generate docs/params-table.md from the frozen consts.

Parses `pub const` lines out of src/params.rs, src/mixed.rs and
sq-chain/src/lib.rs (no build needed) and renders the current parameter
table, so prose can never drift from code again. Pure-literal and
const-arithmetic values are evaluated with a whitelisted AST pass;
anything else is shown verbatim.

Usage: tools/params_table.py [--check]
  default : write docs/params-table.md
  --check : exit 1 if docs/params-table.md differs (CI freshness gate).
"""

import ast
import re
import sys

SECTIONS = [
    ("R* (src/params.rs)", "src/params.rs", [
        "D", "Q", "N_ROWS", "M_COLS", "BETA", "B_NORM",
        "MASK_BOUND", "RESP_BOUND", "CHAL_WEIGHT", "SAMPLING_RETRIES",
        "TAU", "PROOF_VERSION", "PACK_BITS", "Z_PACKED_BYTES",
        "QUAD_OPEN_BYTES", "CHALLENGE_BYTES", "T1_DIGEST_BYTES",
        "PROOF_BYTES",
    ]),
    ("R_mixed (src/mixed.rs)", "src/mixed.rs", [
        "MIXED_VERSION", "M_MASK_BOUND", "M_RESP_BOUND", "M_MASK_A",
        "M_RESP_A", "M_AMOUNT_BITS", "M_SAMPLING_RETRIES",
        "M_IN_BYTES", "M_OUT_BYTES",
    ]),
    ("Chain (sq-chain/src/lib.rs)", "sq-chain/src/lib.rs", [
        "MAX_AMOUNT", "MAX_IN", "MAX_OUT", "MAX_FEE", "TREE_DEPTH",
        "PRUNE_DEPTH", "CHAIN_PROTO_VER",
    ]),
]

CONST_RE = re.compile(r"^pub const\s+(\w+)\s*:\s*(.+?)\s*=\s*(.+);$")


def parse_consts(path):
    env = {}
    buf = ""
    for line in open(path).read().split("\n"):
        s = line.strip()
        if not buf and not s.startswith("pub const"):
            continue
        buf += (" " if buf else "") + s
        if not buf.rstrip().endswith(";"):
            continue
        m = CONST_RE.match(buf)
        buf = ""
        if m:
            env[m.group(1)] = (m.group(2), m.group(3))
    return env


def safe_eval(expr, env):
    node = ast.parse(expr, mode="eval").body

    def go(n):
        if isinstance(n, ast.Constant) and isinstance(n.value, int):
            return n.value
        if isinstance(n, ast.Name):
            if n.id not in env:
                raise ValueError(f"unknown const {n.id}")
            return go(ast.parse(env[n.id], mode="eval").body)
        if isinstance(n, ast.BinOp) and isinstance(
            n.op, (ast.Add, ast.Sub, ast.Mult, ast.LShift, ast.RShift)
        ):
            l, r = go(n.left), go(n.right)
            if isinstance(n.op, ast.Add):
                return l + r
            if isinstance(n.op, ast.Sub):
                return l - r
            if isinstance(n.op, ast.Mult):
                return l * r
            if isinstance(n.op, ast.LShift):
                return l << r
            return l >> r
        raise ValueError(f"unevaluable {expr!r}")

    return go(node)


def render():
    out = [
        "# Current Parameters (GENERATED — do not edit)",
        "",
        "> Produced by `tools/params_table.py` from the frozen `pub const` "
        "lines. Prose must cite this table, never hardcode numbers. "
        "Freshness enforced in CI (`--check`).",
        "",
    ]
    base = {}
    try:
        base = parse_consts("src/params.rs")
    except FileNotFoundError:
        pass
    for title, path, names in SECTIONS:
        try:
            env = parse_consts(path)
        except FileNotFoundError:
            out += [f"## {title}", "", f"(missing: {path})", ""]
            continue
        scope = dict(base)
        scope.update(env)
        out += [f"## {title}", "", "| Const | Type | Value |", "|---|---|---|"]
        for name in names:
            if name not in env:
                out.append(f"| `{name}` | ? | MISSING FROM {path} |")
                continue
            typ, raw = env[name]
            raw = raw.strip()
            if raw.startswith("b\"") or raw.startswith("["):
                val = f"`{raw}`"
            else:
                # Re-parse with sibling consts in scope for arithmetic
                # (Python parses `16_384`-style literals natively — never
                # strip underscores: that mangles identifiers).
                try:
                    v = safe_eval(
                        raw,
                        {k: vv for k, (_, vv) in scope.items()},
                    )
                    val = str(v)
                except (ValueError, RecursionError):
                    val = f"`{raw}`"
            out.append(f"| `{name}` | `{typ}` | {val} |")
        out.append("")
    return "\n".join(out)


def main():
    text = render()
    if "--check" in sys.argv:
        cur = open("docs/params-table.md").read()
        if cur != text + "\n":
            print("params-table.md stale: run tools/params_table.py")
            sys.exit(1)
        print("params-table.md fresh")
    else:
        open("docs/params-table.md", "w").write(text + "\n")
        print("wrote docs/params-table.md")


if __name__ == "__main__":
    main()
