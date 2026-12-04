# Storage requirements (v9 rollup / L1)

Date: 2026-12-04. This is the storage side of `docs/rollup.md`.

## Data classes

| Class | Size | Who stores it |
|---|---:|---|
| Compact L1 state diff | **96 B / 1×2 tx** | every L1 validator |
| Full note body | **15,392 B / note** | DA/archive + recipient wallet |
| Full v9 transfer wire/proof | **98,819 B / 1×2 tx** | DA/archive; fraud proofs |
| Full data (wire + note bodies) | **~166.6 KB / 1×2 tx** | archive/DA, not every L1 node |

A 1-in-2-out transaction creates two notes, so its note-body cost is
`2 × 15,392 = 30,784 B`.

## Daily storage

| TPS | Compact diffs | Note bodies | Full data |
|---:|---:|---:|---:|
| 10 | 83 MB/day | 26.6 GB/day | **144 GB/day** |
| 100 | 829 MB/day | 266 GB/day | **1.44 TB/day** |
| 1,000 | 8.3 GB/day | 2.66 TB/day | **14.4 TB/day** |
| 10,000 | 82.9 GB/day | 26.6 TB/day | **144 TB/day** |

Yearly full-data retention:

| TPS | Full data / year |
|---:|---:|
| 10 | ~53 TB |
| 100 | ~526 TB |
| 1,000 | ~5.3 PB |
| 10,000 | ~53 PB |

This is why “store all data on every node” cannot coexist with high TPS.

## Recommended tiers

1. **L1 consensus nodes** — compact batch headers + state diffs only
   (~83 MB/day at 10k TPS), plus the current state roots.
2. **DA layer** — full note bodies/proofs for the challenge window
   (e.g. 7–30 days), erasure-coded and replicated. At 1k TPS this is
   ~78–335 TB hot data for 7–30 days.
3. **Archive nodes** — full historical blobs on cold storage; content
   addressed so any node can verify and serve a fraud proof.
4. **Wallets** — own note bodies and keys; users can recover from the
   archive by note id/DA root.

## Local implementation

`sq-chain/src/archive.rs` provides `ArchiveStore`:

- content-addressed blobs (`BLAKE3` id)
- append-only `rollup_blobs.dat`
- `put` / `get` / `contains` / `total_bytes`
- fsync per put, torn-record fail-closed, reopen index rebuild

It is a **single-writer local store**, not a distributed DA layer. For
production it needs sharding, compression, replication/erasure coding,
retention policies and a retrieval protocol.

## Rule of thumb

- If you must put **full data on L1**, the 10 MB block cap returns:
  ~7 TPS for 1×2 and ~144 GB/day of full data.
- If you want **rollup TPS**, keep only compact diffs on L1 and put full
  data in a dedicated DA/archive tier.
- Do not size storage from TPS alone; size from **TPS × retention ×
  replication factor**.
