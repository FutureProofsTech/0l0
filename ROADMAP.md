# Roadmap to mainnet — `0l0`

Status: 2026-12-04. Project release `v1.0.0`: engine `sq-pq` 1.0.0
(v9 active), statement layer `sq-chain` 1.0.0, rollup settlement
prototype. License: GPL-3.0-or-later (`LICENSE`).

Rule for this file: every shipped item links its evidence; every future
item has an exit gate (measurable, no adjectives). Gates, not dates —
no calendar promises from a prototype team. Phases run roughly in order;
B/C/D can overlap once A lands.

## Where we are (shipped, all evidenced)

- **Proof engine** (`sq-pq`): `R*`/`R_bin`/`R_mixed` sharing one
  Lyubashevsky core over `R_q = Z_q[X]/(X^64+1)`; v7 digest cutover
  (1265/3385/2841 B proofs, recompute-`t1` binding analysis in
  `0l0_chain/v7-digests.md`); 130/130 tests green dev+release;
  byte-identical Python second implementation (`tools/model.py`);
  Kani 11/11 harnesses (`docs/formal-bounds.md`); re-mutation rounds
  1–5, 28/28 kills (`docs/mutation.md`); 144M+ fuzz runs, 0 crashes;
  Miri green incl. mixed roundtrip; 3 measured O-RANGE forgeries fenced
  (`tests/forge_range.rs`). Papers with sources (`paper/`).
- **Transfer layer** (`sq-chain`): notes/nullifiers/Merkle/depth-32 tree,
  leaf-ref inputs, cheap-first validate
  (shape→membership→freshness→lookup→balance→proofs), norm-checked
  balance (inflation dead up to SIS), real `R_mixed` proofs end-to-end;
  53/53 tests green dev+release.
- **Storage** (`sq-chain/src/ledger.rs`): file-backed levels (zero-RAM
  tree), partitioned spent/note indexes with Blooms, confirmation
  pruning (`PRUNE_DEPTH = 100`) with tombstones + free-list slot reuse,
  crash tiers (repair vs fail-closed) all pinned; design + retention
  policy in `0l0_chain/pruning.md`.
- **Capacity** (measured, i5-14400F): 1.83 ms/tx verify (~550/core),
  29.5 KB wire, 10 s blocks; 100 TPS on 8c/16 GB/1 Gb/s writing
  2.4 GB/day pruned; gossip slot-fit computed to 300 validators
  (`0l0_chain/tps-estimate.md`).

## Phase A — Consensus & networking design (specs first, no code)

- **Goal:** every protocol decision recorded before implementation.
- **Deliverables:** `0l0_chain/consensus.md` extended with BFT choice
  (HotStuff-class recommended — linear messages, fits the 10 s slot),
  fork-choice rule, finality definition (replaces `PRUNE_DEPTH`
  counting), validator set + staking/slashing sketch, light-client
  story; `0l0_chain/network.md` (new): gossip (fanout-8 push, 7 s
  budget), mempool policy (DoS limits, eviction, fee ordering),
  block propagation format, peer discovery + Sybil resistance.
- **Exit gate:** specs reviewed line-by-line against the capacity
  numbers (block sizes × validator counts fit the slot math); open
  questions moved to the decisions register, none left implicit.
- **Depends on:** nothing (starts now). **Decisions needed:** D1, D2.

## Phase B — Node implementation

- **Goal:** a validator that syncs, produces, validates, and finalizes blocks.
- **Deliverables:** block assembly/application/validation pipeline;
  P2P stack (gossip + mempool + block sync); block store (headers-only
  per pruning P3-design, bodies to the prune horizon); RPC surface for
  wallets/exchanges; metrics + structured logs; Dockerfile + compose
  single-node and local 4-node testnet; `chaos` knobs (partition,
  delay, byzantine-peer simulator).
- **Exit gate:** 4-node local net runs 24 h at 100 TPS sustained, zero
  consensus failures, zero unplanned halts; mempool + prune behavior
  matches the specs; RPC covered by integration tests.
- **Depends on:** A. **Decisions needed:** D3.

## Phase C — Wallet & UX

- **Goal:** humans can hold, send, and verify without trusting operators.
- **Deliverables:** wallet persistence (unspent notes + spend receipts
  only, encrypted at rest); chain sync from checkpoints;
  `verify_note_opening`-style receipt verification in the CLI;
  fee estimation; key backup/restore flow; documented address
  management (no diversification yet — stated limit).
- **Exit gate:** scripted user journeys (fund → spend → verify receipt
  → restore from backup → resync) pass on the Phase-B testnet;
  lost-note / wrong-amount cases produce the documented errors.
- **Depends on:** B for integration tests (design starts with A).

## Phase D — Pruning P3 + snapshots

- **Goal:** new nodes join without history; disk stays bounded forever.
- **Deliverables:** block-header struct + header chain; state snapshot
  format (root + live set + nullifier set + leaf count); snapshot
  import/export with hash verification; checkpoint authenticity story
  (config hash now, validator signatures with BFT); `tps-estimate.md`
  pruned column re-verified against a long-running node.
- **Exit gate:** fresh node syncs from snapshot + headers only, reaches
  the tip, validates new blocks; archive node vs pruned node agree on
  every validation verdict over a 7-day run.
- **Depends on:** B.

## Phase E — Cryptography hardening decisions

- **Goal:** close or formally accept every open soundness item.
- **Deliverables:** O-RANGE verdict — either v2 range machinery
  (Stern-grade, scoped as its own project with extractor + trips) or a
  signed acceptance memo (containment via norm-checked balance +
  tripwires + forgeries, residual = wallet mislabeling); QROM bar
  decision (heuristic accepted with rationale, or reduction program);
  `2^-85.1` ROM re-confirmation under the v7 transcript; Sage
  `lattice-estimator` confirmation (open since Phase 1);
  module-lattice (slot-wise `q`) review from the lattice memo.
- **Exit gate:** each item has a verdict document; anything still open
  is labeled with owner + review date, never silently open.
- **Decisions needed:** D4, D5, D6.

## Phase F — Public testnet

- **Goal:** adversarial, boring operation before value exists.
- **Deliverables:** public testnet (faucet, block explorer or RPC docs,
  checkpoint feed); chaos schedule (partitions, validator churn,
  version-skew nodes); upgrade drill (wire-version bump on a live net);
  spam/DoS campaigns against mempool + RPC; published weekly
  reliability reports (uptime, finality latency, prune lag, disk
  growth vs the tables).
- **Exit gate:** 30 consecutive days ≥99.5% finality liveness;
  disk growth within 20% of the pruned column; one successful
  coordinated upgrade; no consensus splits.
- **Depends on:** B, C, D.

## Phase G — External audits + findings closure

- **Goal:** independent eyes on everything, findings closed in-tree.
- **Deliverables:** two independent audits minimum (scope: proof
  engine + chain + node + P2P; fuzzing/verification evidence handed
  over, not redone); findings tracked publicly with fix + regression
  test per item (same standard as `docs/mutation.md`); re-audit of
  every delta after fixes; lab side-channel evaluation (EM/power)
  or a scoped waiver with rationale.
- **Exit gate:** zero open high/critical findings; auditors' final
  letters published; scope gaps listed, none hidden.
- **Depends on:** code freeze of audited components (B, C + engine).

## Phase H — Economics & governance

- **Goal:** the chain's money and upgrade rules exist on paper first.
- **Deliverables:** supply schedule (issuance vs fee-only, with the
  overflow-safety proof `16·2^20 < q` extended to issuance);
  fee market design (spam pricing vs the measured verify costs);
  staking/slashing economics; upgrade process (version coordination,
  hard-fork criteria, emergency procedures); governance memo (who
  decides what, how this file changes).
- **Exit gate:** economics reviewed against at least two comparable
  launches; upgrade process dry-run on testnet (Phase F drill counts
  if scoped).
- **Decisions needed:** D7, D8.

## Phase I — Mainnet launch checklist

- **Goal:** a go/no-go decision with evidence, not courage.
- **Launch gates (ALL required):** Phase F liveness gate met;
  Phase G zero-open-highs; economics memo signed (H); genesis plan
  published (chain id, genesis block, initial distribution, checkpoint);
  node ops runbooks (monitoring, alerting, snapshot restore, incident
  response) drilled; CVE + disclosure process live; MSRV/platform
  matrix published; this file's every phase marked complete with links.
- **Explicitly:** no launch on open highs, no launch without a drilled
  upgrade path, no launch with placeholder economics.

## Open owner decisions register

- **D1 — BFT choice.** Recommendation: HotStuff-class (fits slot math,
  linear messages). Alternatives with tradeoffs to be weighed in Phase A.
- **D2 — P2P stack: build vs adopt.** Recommendation: adopt a libp2p
  foundation, custom gossipsub params — writing a network stack from
  scratch repeats the last decade's bugs.
- **D3 — Mempool DoS policy.** Spam pricing must cover worst-case
  verify cost per byte; exact constants in Phase A.
- **D4 — O-RANGE: v2 machinery vs signed acceptance.** Blocker either
  way until a verdict document exists.
- **D5 — QROM bar.** Heuristic-with-rationale vs reduction program.
- **D6 — ROM `2^-85.1`.** Re-confirm or raise (raising costs rounds/
  bytes — priced in Phase E).
- **D7 — Supply schedule.** Issuance vs fee-only; overflow-safety proof
  extended.
- **D8 — Governance model.** Off-chain rough consensus vs on-chain
  votes; upgrade-key custody.

## Explicitly out of scope (never planned)

General circuits/VM, recursion, proof aggregation, sub-900 B proofs,
post-quantum reduction proofs from new assumptions, formal methods
beyond the Kani harness suite, `no_std` hardware targets beyond
build-checks, light-client protocols (until Phase A says otherwise),
exchange integrations (their scope, our RPC docs). Rationale for each
is in `docs/negative-results.md`.
