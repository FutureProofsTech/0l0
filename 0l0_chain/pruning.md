# 0l0 pruning: keep consensus state, drop everything else

Status: DESIGN → P1a in progress. Date: 2026-10-11.
Decisions: nullifiers perpetual-on-disk (owner, 2026-10-11); no full-history
archive (by design); zero new dependencies (hand-rolled files, `FileLedger` style).

## Why (measured problem, not projection)

`FileLedger` holds the live note map (~5.5 KB/entry), the spent set, and
all tree nodes **in RAM**. At 100 TPS (+200 notes/s, +200 spends/s, +6400
tree nodes/s) that is ~95 GB/day (notes) + ~44 GB/day (tree) + ~1.7 GB/day
(spent) of RAM growth — a 16 GB validator OOMs in hours. Proofs and tx
bodies are never stored (nothing to prune there). This plan fixes RAM
first (P1), disk second (P2): after full implementation, steady-state
validator RAM is mempool + ~10 MB of caches, independent of chain height.

## Retention policy (normative)

`K` = confirmation depth for pruning (default 100 blocks ≈ 1000 s);
becomes finality-gated when BFT lands (prune at finalization — same code
path, `K` replaced by finality signal, no rework).

| Data | Lifetime | Size class (per 100 TPS) |
|---|---|---|
| Proofs | drop after verify (never stored) | 0 |
| Tx/block bodies | drop after execution; keep 116 B block header (root, cid, tx-hash list) | headers only |
| Spent note bodies (5,408 B) | drop K blocks after the spending block confirms | transient |
| Unspent note bodies | keep (leaf-ref validation needs them) | ~95 GB/day gross, see below |
| Nullifier ids (32 B) | forever, disk-indexed | ~553 MB/day, ~200 GB/year |
| Leaves (32 B) | DROPPED in P1a (recoverable from `notes.dat` via `cm`; tree no longer needs a leaf log) | 0 (was ~553 MB/day) |
| Tree interior nodes | per-level files, forever (~2 nodes/leaf, ~1.1 GB/day per 100 TPS) | ~1.1 GB/day |
| Roots (32 B + count/height) | root journal, forever | 3.2 KB/day, negligible |

Net steady state per 100 TPS after P2: live-set churn (bounded by
unspent count, not history) + ~1.7 GB/day append-only (nullifiers ~0.55
+ tree nodes ~1.1) + headers. Full-history column in `tps-estimate.md` stays
as the do-nothing baseline; the pruned column becomes this policy.

## P1a — file-backed tree (this commit): RAM → zero, `leaves.dat` dropped

`MerkleTree` (RAM, `HashMap<(level,index)>`) stays for tests/mocks.
Validators use `LevelStore` (`sq-chain/src/ledger.rs`):

- `levels/00.dat … levels/31.dat`: flat per-level node files. Indices
  fill sequentially per level, so slot `i` lives at byte `i*32` — O(1),
  no index structure, zero RAM. Reads past EOF return the level default
  (exact `MerkleTree::node` semantics, including default-sibling paths
  on odd counts). `roots.dat`: append-only `(root, leaf-count)` 40 B
  commit records — the WAL commit point.
- Insert: 32 level-appends + root-record append; `fsync` all, root last.
  Zero reads via the **right-edge cache** (32 hashes in RAM, constant):
  sequential appends only ever need the previous edge per level, updated
  per insert — exact, no heuristic.
- Path queries: 32 file reads + small LRU (4096 entries ≈ 300 KB,
  heuristic for spend-soon-after-create locality; correctness never
  depends on it).
- Open: read last root record; **truncate every level file to its
  deterministic length** (`ceil(count/2^l)` slots) — crash mid-insert
  self-repairs instead of failing closed (lengths not a multiple of 32
  still fail closed: garbage, not torn tails). Empty store ⇒ genesis
  root, bit-identical to `MerkleTree::new().root()`.
- API preserved: `insert_leaf → idx`, `path`, `root`, `leaf_count`.
  `FileLedger` drops the replayed `MerkleTree` + `leaves.dat`.
- Differential evidence (required): randomized mem-vs-file insert/root/
  path agreement incl. powers-of-two edges (1,2,3,5,8,9,17,100,1000),
  reopen persistence, torn-level repair, genesis equality.

## P1b — disk-backed spent/notes indexes (next commit)

- `spent/`: 256 hash-partitioned sorted 32 B-id files + one globally
  bounded tail `HashSet` (100k entries ≈ 8 MB RAM, merged
  per-partition when full). `contains_serial` = tail hit else one file
  binary search (~2 SSD seeks; no Bloom — seeks are cheap, complexity
  is not free). Uniform ids ⇒ partitions stay balanced; per-partition
  merges stay small forever.
- `notes/`: `notes.dat` journal kept (offsets stable); partitioned
  sorted `leaf → u64 offset` index + bounded tail map (100k × 40 B) +
  512-body LRU (~3 MB). `get_note` = tail → offset → pread, else index
  binary search → pread. RAM bounded ~10 MB at any chain height.
- `LedgerView` signatures UNCHANGED (`get_note`, `contains_serial`,
  `root`) — P1b is backend-only; validator + test call sites untouched.

## P2 — confirmation pruning (after P1b)

- Block-application hook records spend height per note (in-memory map,
  pruned with the bodies). Finalizer (every block): delete spent bodies
  with spend-height ≤ H−K (notes index tombstones + journal sweep
  compaction or free-list — P2 design detail, file layout ready for it:
  offsets already indirect through the index).
- Ordering already correct: membership → lookup → freshness → balance →
  proofs. Spent-then-pruned notes resolve through the spent set
  (`DoubleSpend`), never reach lookup; never-indexed leaves hit
  `UnknownNote`. Tests pin both.
- Migration note (testnet-only): pre-index history has leaves without
  bodies — backfill by rescanning committed block headers' note outputs
  (bodies are in output statements); no mainnet history exists, so this
  is a paragraph, not a project.

## P3 — headers-only chain + snapshots (after P2)

- Block header struct: `(height, root, cid, tx-hash list)` ≈ 116 B.
  New-node sync = trusted checkpoint + live set + nullifier set + leaf
  count. No history needed (ZK property — validity never re-checked).
- Snapshot authenticity: config-hash checkpoint now; validator
  signatures when BFT lands (stated, not built).

## P4 — wallet: no work

Nothing persisted today. Documented rule: wallets keep unspent received
notes + own spend receipts only (applies when wallet persistence lands).

## P5 — docs + numbers (with P2)

- `tps-estimate.md`: pruned column becomes this policy (~2 GB/day per
  100 TPS all-in: live churn + nullifiers + tree + headers); RAM column
  fixed (state no longer RAM-resident — mempool + ~10 MB caches).
- `consensus.md` + `relation.md`: retention section; `K` default 100.
- Test spine per phase: index unit tests (torn/reopen), prune lifecycle,
  ordering pins, `tx_deserialize` fuzz re-run, full dev+release green,
  clippy/fmt/doc.

## Explicit non-goals

Epoch nullifier expiry, accumulator crypto, BFT/finality voting,
full-history archive, new dependencies, wallet persistence format,
group-commit batching (noted: 33 fsyncs/insert caps single-threaded
inserts ~200–500/s — enough for 100 TPS tiers; revisit with 1000 TPS
sustained if profiling says so, not before).
