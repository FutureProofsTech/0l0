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
unspent count, not history) + ~2.4 GB/day append-only (nullifiers ~0.55
+ tree nodes ~1.1 + roots ~0.7; bodies and heights net-zero via
free-list reuse and journal compaction). Full-history column in
`tps-estimate.md` stays as the do-nothing baseline; the pruned column
is this policy, implemented and measured.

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

## P1b — disk-backed spent/notes indexes (shipped)

- `spent/`: 256 hash-partitioned sorted base files (32 B ids) +
  journaled per-partition tails (`tail_XX.dat`, ≤16384 ids each) +
  per-partition Blooms (20 KB each — RAM ~5 MB constant) + open file
  handles (~40 per ledger: levels + journals + stdio; partition files
  open on demand per lookup/merge — the pre-fix design held ~550 and
  EMFILEd under parallel tests on the 1024 default; pinned by
  `open_file_handles_bounded`).
- `notes/`: `notes.dat` journal (offsets stable forever) +
  partitioned sorted `leaf → u64 offset` index (40 B records) +
  per-partition tail journals + Blooms + 512-body LRU (~3 MB).
  Tail-first ordering: tail record `fsync`ed BEFORE its body, so
  orphan bodies are unreachable by construction (open never scans —
  only the one-time v1 backfill does); dangling tail entries drop by
  bound check; reads verify the decoded leaf (fail-closed to `None`).
- Merge (per partition, at 16384 tail entries): sort-merge with dedup →
  tmp → `fsync` → atomic rename → reopen handle → truncate tail →
  clear Bloom. Crash anywhere: duplicates possible, losses impossible.
  Merge functions are isolated per partition for the LSM retrofit.
- Sustained rewrite ≈ S×R/B, B = 256×16384 (≈10 MB/s at a 200 GB set —
  multi-year horizon at 100 TPS; single-level merging cliffs when
  rewrite approaches disk budget — THAT is the documented LSM trigger,
  not a surprise). Single-level was chosen deliberately: correct,
  RAM-bounded, and sufficient for testnet + early mainnet; a full LSM
  now would be premature optimization with real audit-surface cost.
- `LedgerView` signatures UNCHANGED (backend-only swap); I/O failure
  inside `contains_serial` (which returns `bool`) fails closed toward
  spent/reject — documented on the struct. Upgrading the trait to
  `Result` (explicit `LedgerFault` vs `DoubleSpend`) is recorded
  follow-up, not this commit.
- Migrations (upgrade survival): v1 `spent.dat` imports through the
  tail path then renames aside (idempotent, torn-legacy fails closed);
  v1 `notes.dat` bodies backfill through the tail path iff index AND
  tails are empty (pure-v1 state); `leaves.dat` ignored (operator may
  delete; bodies recoverable from `notes.dat`).
- Evidence: per-store HashSet/HashMap differentials, real-threshold
  merge tests (16k inserts fire genuine merges), Bloom FP pin (<5%),
  orphan/dangling/backfill invariant tests, legacy import/rename/torn
  tests, full suites green.
- Measured lookup costs (release, reference box, 2k-note store):
  LRU-hit `get_note` 0.1 µs, tail-path 6 µs, merged-index 12 µs;
  `contains_serial` Bloom-miss 0.2 µs, tail-hit 1.4 µs. Per-tx DB share
  ≈ 1–30 µs (<2% of the 1.83 ms verify) — the capacity tables count it.

## P2 — confirmation pruning (shipped)

- `mark_spent(id, leaf)` records `(leaf, tip)` in `spend_heights.dat`
  (tip from `meta.dat` via `set_height`; default 0 delays pruning only).
  `finalize()` prunes bodies with `Hs + PRUNE_DEPTH ≤ tip`
  (`saturating_add` — no wraparound pruning), rewrites the heights
  journal compacted iff anything pruned, returns the count. Idempotent.
- Tombstones + free-list as designed, plus as-built refinements:
  tail scans are latest-first everywhere (insert-after-prune resolves
  to the new body); merges fold last-wins and drop tombstoned leaves;
  both merges stream their bases in 4096-record chunks (never fully
  resident — the full-load merge would OOM validators at scale);
  prune invalidates the LRU and Bloom-inserts the tombstone (both
  load-bearing: caught live by re-mutation).
- Validate reordered: freshness BEFORE lookup, so pruned spends report
  `DoubleSpend` and `UnknownNote` means strictly never-indexed —
  pruning invisible to verdicts (pinned by `pruned_spend_still_reports_
  double_spend`; the swapped-back mutant flips it to `UnknownNote`).
- Evidence: prune lifecycle + boundary (H+K−1 vs H+K), free-slot reuse
  (exact journal-length pin), re-insert latest-wins, indexed-prune
  regression, tip persist/torn-meta, mutation round 5 (order-swap,
  never-ripe bound, tombstone-drop — all executed live).
- Follow-ups recorded (not this commit): `LedgerView`→`Result` with
  explicit `LedgerFault` (contains_serial IO failure currently fails
  closed to spent); streaming heights rewrite is already bounded
  (window-sized); group-commit batching if profiling demands.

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
