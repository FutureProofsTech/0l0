#!/usr/bin/env bash
# Short v9 fuzz smoke: live tx codec + transfer verifier.
set -eu
cd fuzz
cargo +nightly fuzz run tx_deserialize -- -max_total_time="${1:-10}" -rss_limit_mb=4096
cargo +nightly fuzz run v9_transfer_verify -- -max_total_time="${2:-5}" -rss_limit_mb=4096
