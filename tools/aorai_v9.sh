#!/usr/bin/env bash
# AORAI call-order gate for the Path-A range verifier model.
# The positive model must prove; the negative control must be rejected by
# AORAI (its warning becomes a hard failure here).
set -eu
cd formal/aorai

good=$(frama-c range_monitor.c -aorai-automata range_monitor.ya -then -wp -wp-rte 2>&1)
echo "$good" | grep -q "Proved goals:   12 / 12"
if echo "$good" | grep -q "not conforming\|does not follow automaton"; then
  echo "AORAI rejected the positive model" >&2
  exit 1
fi

bad=$(frama-c range_monitor_bad2.c -aorai-automata range_monitor.ya -then -wp -wp-rte 2>&1 || true)
if ! echo "$bad" | grep -q "not conforming\|does not follow automaton"; then
  echo "AORAI failed to reject the negative control" >&2
  exit 1
fi
echo "AORAI range call-order: positive proved; negative rejected"
