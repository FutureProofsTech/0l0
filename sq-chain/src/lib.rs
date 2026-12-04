// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! `sq-chain`: statement layer implementing the `0l0_chain` specification
//! (`../0l0_chain/`).
//!
//! Contents: the live v9 transfer pipeline ([`tx`]), persistent v9 ledger
//! ([`ledger`]), v9 wallet ([`wallet`]), compact rollup settlement
//! ([`rollup`]) with a local blob archive ([`archive`]), the v9
//! key/note/statement model ([`v9`]), and the shared Merkle tree
//! ([`merkle`]). Frozen v8 support
//! modules remain under [`commitments`], [`keys`], [`nullifier`],
//! [`proof`], [`real`], [`v8_tx`], [`v8_ledger`] and [`v8_wallet`].
//!
//! Status (2026-12-04): **v9 is the live protocol**. [`tx`], [`ledger`]
//! and [`wallet`] are v9-native. The v8 modules remain as frozen
//! historical/differential code under [`v8_tx`], [`v8_ledger`],
//! [`v8_wallet`], [`commitments`], [`keys`], [`nullifier`], [`proof`] and
//! [`real`]; they receive no new work.
//!
//! Owner decisions (made 2026-10-10, recorded in `../0l0_chain/`):
//! crate `sq-chain` (Cargo forbids the leading digit of `0l0_chain`),
//! `MAX_AMOUNT = 2^20`, transparent public fees, ~64 KB/tx envelope
//! accepted, fresh-keys-per-note (no address diversification yet).

#![cfg_attr(kani, allow(unstable_features, warnings))]

pub mod archive;
pub mod commitments;
pub mod keys;
#[path = "ledger_v9.rs"]
pub mod ledger;
pub mod merkle;
pub mod nullifier;
pub mod proof;
pub mod real;
pub mod rollup;
#[path = "tx_v9.rs"]
pub mod tx;
#[path = "ledger.rs"]
pub mod v8_ledger;
#[path = "tx.rs"]
pub mod v8_tx;
#[path = "wallet.rs"]
pub mod v8_wallet;
pub mod v9;
#[path = "wallet_v9.rs"]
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
