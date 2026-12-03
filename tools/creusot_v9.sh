#!/usr/bin/env bash
# Creusot proofs for the v9 scalar ring and unit-rule models.
set -eu
if ! command -v cargo-creusot >/dev/null 2>&1; then
  echo "SKIP creusot: cargo-creusot not installed"
  exit 2
fi
SRC=/tmp/opencode/creusot
if [ ! -d "$SRC/creusot-std" ]; then
  git clone --depth 1 --branch v0.15.0 https://github.com/creusot-rs/creusot.git "$SRC"
  sed -i 's/^version = "0.15.0"/version = "0.15.0"/' "$SRC/Cargo.toml"
  sed -i 's/^version.workspace = true/version = "0.15.0-dev"/' "$SRC/creusot-std/Cargo.toml"
fi
mkdir -p formal/creusot/.cargo
cat > formal/creusot/.cargo/config.toml <<CONFIG
[patch.crates-io]
creusot-std = { path = "$SRC/creusot-std" }
CONFIG
cd formal/creusot
cargo creusot
cargo test --quiet
