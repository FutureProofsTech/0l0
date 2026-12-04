// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! v9 wallet helpers: fresh-key rotation and receipt verification.
//!
//! This is the live `wallet`; frozen v8 helpers are under
//! [`crate::v8_wallet`].

#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(clippy::nursery)]
#![deny(clippy::cargo)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::panic)]
#![deny(clippy::todo)]
#![deny(clippy::unimplemented)]
#![deny(clippy::unreachable)]
#![deny(clippy::as_conversions)]
#![deny(clippy::cast_lossless)]
#![deny(clippy::cast_possible_truncation)]
#![deny(clippy::cast_possible_wrap)]
#![deny(clippy::float_arithmetic)]
#![deny(clippy::missing_inline_in_public_items)]
#![deny(clippy::exhaustive_structs)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::as_conversions,
        clippy::cast_lossless,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::many_single_char_names
    )
)]

use sq_pq::v9::commit::Commitment;

use crate::v9::{
    address_of, commit_note, commit_value, generate_key, serial_of, V9Address, V9Serial, V9SpendKey,
};

/// In-memory v9 wallet (keys are redacted in `Debug`).
#[derive(Default)]
pub struct Wallet {
    keys: Vec<(V9SpendKey, V9Address, bool)>,
}

impl core::fmt::Debug for Wallet {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Wallet(<redacted>)")
    }
}

/// v9 wallet failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletError {
    /// Unknown key index.
    UnknownKey,
    /// Key already spent (rotate).
    AlreadySpent,
    /// Key/address derivation failed.
    BadKey,
    /// Receipt opening does not recompute.
    OpeningMismatch,
}

impl core::fmt::Display for WalletError {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownKey => f.write_str("unknown key index"),
            Self::AlreadySpent => f.write_str("key already spent; rotate"),
            Self::BadKey => f.write_str("key failed validation"),
            Self::OpeningMismatch => f.write_str("note opening does not recompute"),
        }
    }
}

/// Derive a fresh v9 key/address pair.
///
/// # Errors
/// * [`WalletError::BadKey`] if address derivation fails (unreachable for
///   generated keys).
#[inline]
pub fn fresh_key(seed: &[u8; 32]) -> Result<(V9SpendKey, V9Address), WalletError> {
    let sk = generate_key(seed);
    let pk = address_of(&sk).map_err(|_| WalletError::BadKey)?;
    Ok((sk, pk))
}

/// Verify a received v9 note opening before crediting.
///
/// # Errors
/// * [`WalletError::OpeningMismatch`] on any recomputation mismatch.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn verify_note_opening(
    amount: u32,
    rv: &[sq_pq::v9::ring::Poly; 20],
    rm: &[sq_pq::v9::ring::Poly; 20],
    ev: &[sq_pq::v9::ring::Poly; 20],
    em: &[sq_pq::v9::ring::Poly; 20],
    pk: &V9Address,
    cv: &Commitment,
    cm: &Commitment,
) -> Result<(), WalletError> {
    let cv2 = commit_value(amount, rv, ev).map_err(|_| WalletError::OpeningMismatch)?;
    let cm2 = commit_note(amount, pk, rm, em).map_err(|_| WalletError::OpeningMismatch)?;
    if cv2 != *cv || cm2 != *cm {
        return Err(WalletError::OpeningMismatch);
    }
    Ok(())
}

impl Wallet {
    /// Empty wallet.
    #[must_use]
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a fresh receiving key; returns its index.
    ///
    /// # Errors
    /// * [`WalletError::BadKey`] on derivation failure.
    #[inline]
    pub fn receive(&mut self, seed: &[u8; 32]) -> Result<usize, WalletError> {
        let (sk, pk) = fresh_key(seed)?;
        self.keys.push((sk, pk, false));
        Ok(self.keys.len() - 1)
    }

    /// Address for key `idx`.
    ///
    /// # Errors
    /// * [`WalletError::UnknownKey`] if out of range.
    #[inline]
    pub fn address(&self, idx: usize) -> Result<V9Address, WalletError> {
        self.keys
            .get(idx)
            .map(|(_, pk, _)| *pk)
            .ok_or(WalletError::UnknownKey)
    }

    /// Chain-bound serial for key `idx`.
    ///
    /// # Errors
    /// * [`WalletError::UnknownKey`] if out of range.
    /// * [`WalletError::BadKey`] on serial-matrix failure.
    #[inline]
    pub fn serial(&self, idx: usize, chain_id: &[u8]) -> Result<V9Serial, WalletError> {
        let (sk, _, _) = self.keys.get(idx).ok_or(WalletError::UnknownKey)?;
        serial_of(sk, chain_id).map_err(|_| WalletError::BadKey)
    }

    /// Check out the spending key once.
    ///
    /// # Errors
    /// * [`WalletError::UnknownKey`] if out of range.
    /// * [`WalletError::AlreadySpent`] on reuse.
    #[inline]
    pub fn spend_key(&mut self, idx: usize) -> Result<V9SpendKey, WalletError> {
        let slot = self.keys.get_mut(idx).ok_or(WalletError::UnknownKey)?;
        if slot.2 {
            return Err(WalletError::AlreadySpent);
        }
        slot.2 = true;
        Ok(slot.0)
    }
}

/// Error alias used by wallet helper callers.
pub type WalletResult<T> = core::result::Result<T, WalletError>;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn rotation_enforced() {
        let mut w = Wallet::new();
        let i = w.receive(&[1; 32]).expect("receive");
        let (sk, pk) = fresh_key(&[1; 32]).expect("fresh");
        assert_eq!(w.address(i).expect("addr"), pk);
        assert_eq!(w.spend_key(i).expect("spend"), sk);
        assert!(w.spend_key(i).is_err());
        assert!(w.address(99).is_err());
        assert!(format!("{w:?}").contains("redacted"));
    }

    #[test]
    fn serial_is_chain_bound() {
        let mut w = Wallet::new();
        let i = w.receive(&[7; 32]).expect("receive");
        let a = w.serial(i, b"chain-A").expect("A");
        let b = w.serial(i, b"chain-B").expect("B");
        assert_ne!(a, b);
    }

    #[test]
    fn receipt_rejects_noise_tamper() {
        let (_, pk) = fresh_key(&[8; 32]).expect("key");
        let note = crate::v9::build_note(100, &[8; 32], &[9; 32], b"chain").expect("note");
        let mut ev = note.ev;
        ev[0][0] = u32::from(ev[0][0] == 0);
        assert_eq!(
            verify_note_opening(
                note.amount,
                &note.rv,
                &note.rm,
                &ev,
                &note.em,
                &pk,
                &note.cv,
                &note.cm
            ),
            Err(WalletError::OpeningMismatch)
        );
    }

    #[test]
    fn receipt_verification_refuses_lies() {
        let (sk, pk) = fresh_key(&[5; 32]).expect("key");
        let note = crate::v9::build_note(100, &[5; 32], &[6; 32], b"chain").expect("note");
        assert_eq!(sk.0, note.sk.0);
        verify_note_opening(
            note.amount,
            &note.rv,
            &note.rm,
            &note.ev,
            &note.em,
            &pk,
            &note.cv,
            &note.cm,
        )
        .expect("honest");
        assert_eq!(
            verify_note_opening(
                70, &note.rv, &note.rm, &note.ev, &note.em, &pk, &note.cv, &note.cm
            ),
            Err(WalletError::OpeningMismatch)
        );
    }
}
