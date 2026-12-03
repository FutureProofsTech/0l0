#!/usr/bin/env bash
# Emit the assembly for v9 core probes via cargo-show-asm.
set -eu
for f in asm_add_mod asm_mul_mod asm_expand asm_sparse; do
  out=$(cargo asm --manifest-path sq-pq-core/Cargo.toml --example asm_probe "$f")
  echo "$out"
  echo "$out" | grep -q "asm_probe::$f:"
done
