#!/usr/bin/env bash
# Strict v9 clippy baseline (facade + no_std core); exits non-zero while
# the gap remains.
set -u
status=0
cargo clippy --lib --locked --message-format=short -- \
  -D clippy::unwrap_used -D clippy::expect_used \
  -D clippy::indexing_slicing -D clippy::panic -D clippy::todo \
  -D clippy::unimplemented -D clippy::unreachable -D clippy::as_conversions \
  -D clippy::cast_lossless -D clippy::cast_possible_truncation \
  -D clippy::cast_possible_wrap -D clippy::float_arithmetic \
  -D clippy::missing_inline_in_public_items -D clippy::exhaustive_structs \
  -D clippy::std_instead_of_core -D clippy::std_instead_of_alloc \
  -D clippy::alloc_instead_of_core || status=$?
cargo clippy --manifest-path sq-pq-core/Cargo.toml --lib --locked --message-format=short -- \
  -D clippy::unwrap_used -D clippy::expect_used \
  -D clippy::indexing_slicing -D clippy::panic -D clippy::todo \
  -D clippy::unimplemented -D clippy::unreachable -D clippy::as_conversions \
  -D clippy::cast_lossless -D clippy::cast_possible_truncation \
  -D clippy::cast_possible_wrap -D clippy::float_arithmetic \
  -D clippy::missing_inline_in_public_items -D clippy::exhaustive_structs \
  -D clippy::std_instead_of_core -D clippy::std_instead_of_alloc \
  -D clippy::alloc_instead_of_core || status=$?
exit "$status"
