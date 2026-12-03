# sq-pq-fence

Optional deployment hardening. It is not used by the proof core because
the verifier has no secret-indexed memory accesses; see
`docs/constant-time.md`. Enable it only if your platform threat model
requires an explicit `LFENCE`.
