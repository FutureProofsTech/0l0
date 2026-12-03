// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE (in sq-pq).

//! `sq-chain`: statement layer implementing the `0l0_chain` specification
//! (`../0l0_chain/`).
//!
//! Contents: spending keys / LWE addresses ([`keys`]), value + note
//! commitments ([`commitments`]), nullifier serials ([`nullifier`]),
//! membership Merkle tree ([`merkle`]), transfer transactions with the full
//! validator pipeline ([`tx`]), wallet helpers ([`wallet`]), the proof
//! interface ([`proof`]), its real `R_mixed` implementation ([`real`]), and
//! the staged v9 note model ([`v9`], not wired into validation).
//!
//! Status: the statement layer, validation logic, and serialization are
//! production code (tested). ZERO-KNOWLEDGE PROOFS ARE REAL: [`real`] wires
//! the `R_mixed` protocol (`sq_pq::mixed`) into the [`proof`] traits, and
//! `tests/real_prover.rs` runs the full transfer pipeline on genuine
//! proofs. `tests/pipeline.rs` keeps the naive oracle (statement wiring
//! only) as a second, independent pipeline check. The `R_bin` base
//! protocol already exists in `sq-pq` as the first building block;
//! see `../0l0_chain/gadgets.md`.
//!
//! Owner decisions (made 2026-10-10, recorded in `../0l0_chain/`):
//! crate `sq-chain` (Cargo forbids the leading digit of `0l0_chain`),
//! `MAX_AMOUNT = 2^20`, transparent public fees, ~64 KB/tx envelope
//! accepted, fresh-keys-per-note (no address diversification yet).

pub mod commitments;
pub mod keys;
pub mod ledger;
pub mod merkle;
pub mod nullifier;
pub mod proof;
pub mod real;
pub mod tx;
pub mod v9;
pub mod wallet;

/// Max transferable amount per note (base units). Balance overflow safety
/// needs `(MAX_IN + MAX_OUT) * MAX_AMOUNT < q`; `16 * 2^20 = 2^24 << 2^30`.
pub const MAX_AMOUNT: u32 = 1 << 20;
/// Max input notes per transfer.
pub const MAX_IN: usize = 8;
/// Max output notes per transfer.
pub const MAX_OUT: usize = 8;
/// Max transparent fee (base units). Fee is public; the balance equation is
/// `Σin = Σout + fee`.
pub const MAX_FEE: u32 = 1 << 24;
/// Merkle tree depth (up to 2^32 notes).
pub const TREE_DEPTH: usize = 32;
/// Confirmation depth for spent-body pruning.
///
/// Bodies spent at height `Hs` are deleted once the tip reaches
/// `Hs + PRUNE_DEPTH` (default 100 blocks ≈ 1000 s at 10 s blocks).
/// Becomes finality-gated when BFT lands (same code path, finality
/// signal replaces the depth parameter).
pub const PRUNE_DEPTH: u64 = 100;
/// Protocol version bound into every proof context.
pub const CHAIN_PROTO_VER: u32 = 0;
