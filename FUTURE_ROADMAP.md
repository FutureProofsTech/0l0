# Future Roadmap — `0l0`: from private money to programmable privacy infrastructure

Status: 2026-10-11. Companion to [`ROADMAP.md`](ROADMAP.md) (the L1
mainnet program, phases A–I — a gating dependency for everything
below: nothing here starts on mainnet before the Phase I launch gates
pass, except research spikes explicitly marked `[SPIKE]`).
License: GPL-3.0-or-later (`LICENSE`).

Strategy, owner-decided: **money first for traction, platform second,
infrastructure always.** Five tracks, fifteen projects, every project
with a gate. Kill criteria are part of the plan, not an afterthought —
dead ideas get dated memos, never silent rot.

## 0. Where we stand (grounded, not projected)

- **Proof engine** (`sq-pq` v0.5.1): `R*`/`R_bin`/`R_mixed` on one
  Lyubashevsky core over `R_q = Z_q[X]/(X^64+1)`; v7 digest cutover
  (1265/3385/2841 B proofs — analysis in `0l0_chain/v7-digests.md`);
  130/130 tests green dev+release; byte-identical Python second
  implementation (`tools/model.py`); Kani 11/11 harnesses
  (`docs/formal-bounds.md`); re-mutation rounds 1–5, 28/28 kills
  (`docs/mutation.md`); 144M+ fuzz runs, 0 crashes; Miri green incl.
  mixed roundtrip; 3 measured O-RANGE forgeries fenced
  (`tests/forge_range.rs`). Papers with sources (`paper/`).
- **Transfer layer** (`sq-chain` v0.1.0): notes, nullifiers, depth-32
  Merkle tree, leaf-ref inputs, cheap-first validate
  (shape→membership→freshness→lookup→balance→proofs), norm-checked
  balance (inflation dead up to SIS), genuine `R_mixed` proofs
  end-to-end; 53/53 tests green dev+release.
- **Storage** (`sq-chain/src/ledger.rs`): file-backed Merkle levels
  (zero-RAM tree), partitioned spent/note indexes with Bloom filters,
  confirmation pruning (`PRUNE_DEPTH = 100`) with tombstones + free-list
  slot reuse, crash tiers (deterministic repair vs fail-closed) all
  pinned; retention policy + measured lookup costs
  (`0l0_chain/pruning.md`: LRU 0.1 µs, tail 6 µs, merged-index 12 µs).
- **Capacity** (measured, i5-14400F): 1.83 ms/tx verify (~550/core),
  29.5 KB wire, 10 s blocks recommended; 100 TPS on 8c/16 GB/1 Gb/s
  writing 2.4 GB/day pruned; gossip slot-fit computed to 300 validators
  (`0l0_chain/tps-estimate.md`).
- **What does not exist yet:** consensus/BFT, P2P networking, wallet
  persistence, external audit, testnet — all owned by `ROADMAP.md`
  phases A–I. This document assumes they land; where a project needs
  one specifically, the dependency is stated.

## Track T1 — Private money (traction funds everything)

Thesis: the fastest path to users and revenue is being the best private
payments rail, not the most general platform. Every item below earns
either users, revenue, or distribution.

### P1.1 Mobile shielded wallet

- **Why:** desktop proving (~15–20 ms wallet-side) means nothing until
  a mid-range phone does it without burning battery. Mobile is the
  entire money thesis.
- **Deliverables:** ARM proving bench (per-device p50/p99 tables, same
  honesty standard as `docs/results.md`); streaming prover under
  thermal budgets; background checkpoint sync from P3 snapshots
  (kilobytes, never history); spend/receive/verify-receipt UX;
  encrypted-at-rest note store (unspent + spend receipts only).
- **Gate:** mid-range reference phone proves 2-in-2-out <3 s, syncs
  from genesis <60 s on 4G, overnight battery drain unmeasurable.
- **Depends on:** L1 mainnet + P3 snapshots (design starts now).

### P1.2 Stable asset

- **Why:** volatile private money is a speculation vehicle; stable
  private money is payroll, remittances, and merchants. The amount
  element is already asset-generic — issuance and audit rules are the
  work, not new crypto.
- **Deliverables:** second asset type in `R_mixed`; issuance/audit
  rules with selective-disclosure tax receipts; 1:1 redeemability
  proofs; reserve attestation format.
- **Gate:** 30 days of 1:1 redemptions on testnet, audit rules
  independently reviewed, reserve reports published.
- **Depends on:** L1 mainnet.

### P1.3 Payments surface

- **Why:** distribution is a product problem. QR/address standard,
  0-confirmation policy for sub-$50 (documented doublespend-risk
  acceptance, merchant-side configurable), POS + WooCommerce/Shopify
  plugins, creator tipping widgets, NFC/Bluetooth offline handoff
  (notes don't need the recipient online — already true by design).
- **Gate:** 10k daily active wallets, median send-to-confirm <30 s,
  support load dominated by UX questions, not consensus failures.
- **Depends on:** P1.1, P1.2.

### P1.4 Fiat corridors

- **Why:** one corridor fully owned beats ten announced. Pick a single
  remittance pair + one exchange with shielded withdrawals; do the
  compliance paperwork once, properly.
- **Gate:** corridor live with real volume, off-ramp settlement <24 h,
  credentials story (P3.2) satisfying the travel rule without
  breaking unlinkability.
- **Depends on:** P1.2, P3.2.

## Track T2 — Rails (scale without bloating L1)

Thesis: L1 stays lean (29.5 KB/tx is already heavy — the wire never
grows again without a cutover-grade justification). Scale moves to
layers that inherit L1 security.

### P2.1 Payment channels

- **Why:** unlimited off-chain TPS with L1 as court. Smallest new
  crypto surface of any scaling option: open/update/close as
  `R_mixed` notes, disputes resolved by latest-state nullifier.
- **Deliverables:** channel open/update/close protocol; force-close
  and dispute game; watchtower protocol for offline parties;
  wallet integration.
- **Gate:** channels open, transact, cooperatively and forcefully
  close on testnet; dispute game audited; funds never lock beyond
  the documented timeout in any tested scenario.
- **Depends on:** L1 mainnet, P1.1.

### P2.2 Validium kit

- **Why:** app-chains post roots + validity sketches to L1 and inherit
  settlement (~550/core verify makes L1 a cheap court); data stays
  off-L1 with operator liability stated honestly, never implied away.
- **Deliverables:** operator node software, state-root + validity
  sketch format, exit-via-`R_mixed`-note protocol, DA liability
  documentation, one reference app-chain.
- **Gate:** one app-chain in production settling to L1 with working
  user exits under operator outage (tested, not assumed).
- **Depends on:** L1 mainnet.

### P2.3 Recursion bet `[SPIKE — 6 weeks, then verdict]`

- **Why:** today's proofs don't recurse (no cycle, no aggregation —
  deliberately out of scope). If a folding scheme over `R_q` or a
  STARK wrapper batches 1,000 transfers into one ~100 KB envelope,
  settlement economics change 10×. If not, we stop talking about it.
- **Deliverables:** prototype verifying end-to-end OR a dated kill
  memo with the measured blocker. No drift, no third option.
- **Gate:** batch verifies on testnet vectors, or kill memo published.
- **Depends on:** nothing (starts now, blocks nothing).

## Track T3 — Apps (revenue-grade privacy)

Thesis: generic programmability is out of scope forever (see
`docs/negative-results.md`); *specific* private applications with
bounded relation extensions are the program. Each app is a project
with its own extractor, trips, and audit delta.

### P3.1 Covenants (multisig, timelocks)

- **Why:** the smallest step from money to programmability: spend
  conditions as note constraints, same extractor architecture, no new
  trusted setup, no new hardness assumption.
- **Deliverables:** timelock + m-of-n covenant relations, wallet
  flows, audit delta with mutation round in the `docs/mutation.md`
  tradition.
- **Gate:** audited, live, used by the reference wallet for savings
  vaults and team treasuries.
- **Depends on:** L1 mainnet.

### P3.2 Credentials hub

- **Why:** KYC-pass/age/residency notes with nullifier-per-service
  unlinkability. This is simultaneously a product, the exchange-
  delisting shield, and the travel-rule answer — build it early for
  all three reasons.
- **Deliverables:** issuance protocol, show protocol, verifier SDK,
  one real issuer + one real verifier in production, revocation
  story that doesn't create a linkability oracle.
- **Gate:** credentials verify in <2 s, revocation checked without
  phoning home per-show, unlinkability argued and tested.
- **Depends on:** L1 mainnet.

### P3.3 Dark-pool DEX

- **Why:** lit markets leak alpha; a shielded order book where sizes
  and prices hide until match is something account-based chains
  structurally cannot do well. If one private primitive prints
  money, it is this one.
- **Deliverables:** hidden-size order notes, ZK match proofs
  (MEV-resistant by construction — nothing to frontrun),
  settlement via `R_mixed`, market-maker onboarding.
- **Gate:** adversarial testnet trading for 30 days (frontrunning
  attempts, stale-order games, partial fills) with correct settlement
  throughout; audit delta closed.
- **Depends on:** P3.1, O-RANGE v2 verdict (`ROADMAP.md` D4).

### P3.4 Lending, FX, and beyond

- **Why:** collateral health proofs on hidden balances, multi-currency
  shielded notes with internal FX proofs — same machinery as P3.3
  with harder parameters.
- **Gate:** after P3.3 ships; each primitive gets its own audit delta.
- **Depends on:** P3.3.

## Track T4 — Platform (others build horizons for you)

Thesis: core-team bandwidth is the binding constraint on everything
above; the only way to scale output is other people's teams. Platform
work is leverage, measured in external builders.

### P4.1 SDKs + devnet

- **Why:** nobody builds on what they can't run locally in an
  afternoon.
- **Deliverables:** Rust + TypeScript SDKs (semver-stable),
  mobile proving libraries, local devnet-in-a-box (extends the
  4-node testnet), indexer + explorer APIs, faucet service,
  documentation with runnable examples.
- **Gate:** an external developer ships a demo app without core-team
  help (measured by actually watching one do it).
- **Depends on:** L1 mainnet (design starts with Phase B).

### P4.2 Grants + treasury

- **Why:** fee-funded building without permission.
- **Deliverables:** grant program with milestone payouts and kill
  criteria per grant (same standard as internal projects: gates or
  dated kill memos); treasury transparency reports.
- **Gate:** 10 funded builds, 3 shipped to real users.
- **Depends on:** fee revenue (H economics) + P4.1.

### P4.3 Infrastructure products

- **Why:** revenue before users, twice over.
- **Deliverables:** timestamping/notary service (hash-anchoring into
  blocks — every enterprise needs it); snapshot CDN (validators
  already serve state — productize it); PQ-migration consultancy
  for other chains (our audit scars + engine + playbooks, sold as
  expertise); Tor-native P2P transport (a privacy coin on
  clearnet-default transport is a contradiction).
- **Gate:** two products with paying users (internal users count if
  documented and metered).
- **Depends on:** L1 mainnet (consultancy starts now).

### P4.4 AI-agent payments (the bet on nonexistent markets)

- **Why:** agents paying each other for API calls, compute, and data
  need zero-click money with hidden strategies — 1.8 ms verify,
  ~550/core, hidden amounts, kilobyte sync. No human wallet required.
- **Deliverables:** headless wallet SDK, per-agent budgets and
  allow-lists, channel micropayments integration, sandbox with
  scripted agent economies.
- **Gate:** machine-to-machine transactions on testnet with policy
  enforcement measured (rogue-agent spend attempts rejected).
- **Depends on:** P4.1, P2.1. Small team, no other dependencies.

## Track T5 — Research (dated verdicts, never drift)

- **Recursion verdict** (from P2.3) → **FHE+ZK hybrids** (compute on
  encrypted state with correctness proofs — 5+ year bet, medical-data
  markets first) → **threshold custody product** (MPC + lattice
  multisig for treasuries and bridges) → **yearly Q-day agility
  drill** (rotate parameters under a live testnet; the day ECDSA
  breaks we are the audited lifeboat with mainnet history) →
  **hardware provers** (FPGA/GPU NTT pipelines — only if proving,
  not verifying, becomes the bottleneck; verify is already cheap) →
  **full-node formal verification** (Kani covers math kernels today;
  the consensus state machine is the next frontier, multi-year).
- Each item: 6–12 week time-box, proceed/kill memo, no silent
  continuation. Research spikes never gate releases.

## Economic flywheel (binds the horizons)

Fees priced over measured verify costs → treasury from day one →
grants fund Tracks 2–4 builders → usage grows the fee base →
staking yields from real revenue, not emissions. Token utility
expands per horizon (fees → channel bonds → app-chain settlement →
governance). No step prints its way out. Full design owned by
`ROADMAP.md` Phase H.

## What kills this (risk register, honest)

- **Tech:** recursion bet fails (mitigation: channels + validiums
  don't need it); quantum surprise before an agility drill
  (mitigation: yearly rehearsal starting now); soundness bug in new
  code (mitigation: the audit-everything rule and mutation standard
  extend to every track).
- **Market:** privacy-asset delistings (mitigation: credentials in
  P3.2 — selective disclosure is the travel-rule answer, built
  early); faster competitor (mitigation: PQ-native plus
  measured-honest positioning — an audit trail competitors can't buy).
- **Execution:** bandwidth across five tracks (mitigation: sequencing
  is the strategy — Horizon 1 funds the rest; grants buy parallel
  arms; kill memos stop losers fast).

## Non-goals (carried from `ROADMAP.md`, still true)

EVM-compat (we are not another EVM chain — privacy DSL or nothing),
sub-900 B proofs as a target, recursion promises before the prototype,
exchange integrations beyond RPC docs, formal methods beyond the Kani
harness suite, light-client protocols until Phase A decides otherwise.
