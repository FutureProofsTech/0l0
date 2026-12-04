# Rollup L1 architecture (v9)

Date: 2026-12-04. This is the on-chain settlement design for turning v9
from a ~99 KB-per-transfer L1 into a rollup-style L1.

## Decision

Use an **optimistic rollup**:

- L1 stores **compact state diffs** and a data-availability commitment.
- Full v9 note bodies, witnesses and transfer proofs stay off-chain.
- A v9 transfer proof is the **fraud proof**: a challenger can force the
  sequencer to reveal the full batch data and prove/refute a state
  transition.
- The L1 does not verify a v9 proof for every transfer.

A validity rollup would need a recursive proof of the v9 verifier. That is
a separate cryptography project and is not required for the first
settlement layer.

## On-chain batch format

`sq-chain/src/rollup.rs` implements the settlement skeleton:

```text
BatchHeader:
  version       1 B
  prev_root    32 B
  post_root    32 B
  da_root      32 B
  tx_count      4 B
  fee           8 B
  sequencer    32 B

StateDiff:
  spent_count   4 B
  spent[i]     32 B each   (serial ids)
  created_count 4 B
  created[i]   32 B each   (note ids)
```

State root = `H(note_merkle_root ‖ spent_merkle_root)` over two
append-only Merkle trees. The header commits to the full off-chain batch
through `da_root = H(StateDiff)`; the DA layer separately commits to the
full note/proof data.

A 1-in-2-out transaction has one spent serial and two created note ids:

```text
96 B of state diff + amortized header
```

With a 10 MB block and batches of ~10,000 transfers:

```text
10,000,000 B / ~100 B/tx ≈ 100,000 tx per block
100,000 / 10 s           ≈ 10,000 TPS
```

The on-chain block is no longer proof-bound; the 10 MB block is filled
with compact diffs. Wire/DA capacity for the off-chain blobs is separate.

At ~10k TPS the off-chain DA layer must carry roughly 30 KB/tx of note
bodies (two outputs) plus witnesses/proofs on demand — on the order of
**300 MB/s of note data / ~1.7 GB/s including proofs**. If all of that data must also be posted on L1, the 10 MB
block cap returns and throughput collapses to the full-proof numbers in
`docs/tps.md`. The rollup only reaches ~10k TPS with an off-chain or
blob-based DA layer that actually sustains that bandwidth.

## Why this works

The current L1 carries ~99 KB per 1×2 transaction: full commitments,
serial, path and a 60+ KB proof. The rollup keeps only:

- 32 B per spent serial;
- 32 B per created note;
- 32 B per batch DA root.

The expensive v9 objects stay in the DA layer/wallet. Fraud proofs can
reconstruct the full transaction and run `V9Tx::validate_consensus`
against the committed roots.

## Remaining work before production

This module is the **settlement state machine**, not a complete rollup:

1. **DA layer** — on-chain calldata/blob or a DA committee. Without
   available full data, fraud proofs are impossible.
2. **Sequencer + bond** — batch production, bond/slashing, forced
   inclusion, censorship resistance.
3. **Challenge game** — challenge window, data retrieval, v9 fraud-proof
   verification, winner settlement.
4. **Bridge** — deposits, withdrawals, exit queue and finality.
5. **Persistent state** — the prototype holds the trees in memory; a
   production node needs checkpointing/pruning and a transactional
   (overlay) Merkle update instead of cloning the whole tree.
6. **Security review** — optimistic assumptions (honest challenger, DA,
   liveness) need an explicit threat model and audit.

## TPS envelope

| L1 block / 10 s | State diffs (≈100 B/tx) | TPS |
|---:|---:|---:|
| 1 MB | ~10,000 tx | **1,000** |
| 10 MB | ~100,000 tx | **10,000** |
| 100 MB | ~1,000,000 tx | **100,000** |

These are **settlement-layer** numbers; the off-chain prover/DA throughput
must keep up. The 8-core CPU cost is no longer 1.5 ms proof verification
per transfer; it is Merkle/state processing (`RollupState::apply`), which
is much cheaper and parallelizable by batch.

Storage budgets and the archive/DA tier are in `docs/storage.md`.
The prototype currently clones the Merkle trees for atomic application;
that is O(state size) per batch. A production implementation must use a
transactional overlay or persistent tree before claiming the table above.
