// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! Wallet helpers: key lifecycle enforcing one-key-one-spend.
//!
//! Because nullifiers are deterministic per key (`relation.md` §4), a key
//! MUST be retired after its note is spent. These helpers make rotation the
//! default: [`Wallet::receive`] always generates a fresh address, and
//! [`Wallet::spend_key`] hands out each key at most once.

use crate::commitments::{commit_note, commit_value};
use crate::keys::{address_of, generate_key, Address, SpendKey};
use sq_pq::params::M_COLS;
use sq_pq::ring::Poly;

/// In-memory wallet: owned keys with spent flags.
///
/// `Debug` is implemented by hand and redacts (holds [`SpendKey`]s — a
/// derived dump would leak secrets; nothing in-tree prints wallets).
#[derive(Default)]
pub struct Wallet {
    keys: Vec<(SpendKey, Address, bool)>,
}

impl core::fmt::Debug for Wallet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Wallet(<redacted>)")
    }
}

/// Wallet errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletError {
    /// Unknown key index.
    UnknownKey,
    /// Key already spent (rotation required — generate a fresh one).
    AlreadySpent,
    /// Key failed validation (unreachable for generated keys).
    BadKey,
    /// Note opening does not recompute (mislabeled or foreign note —
    /// do NOT credit; O-RANGE griefing class).
    OpeningMismatch,
}

impl core::fmt::Display for WalletError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownKey => write!(f, "unknown key index"),
            Self::AlreadySpent => write!(f, "key already spent; rotate"),
            Self::BadKey => write!(f, "key failed validation"),
            Self::OpeningMismatch => write!(f, "note opening does not recompute"),
        }
    }
}

/// Verify a received note opening BEFORE crediting.
///
/// Recomputes `cv`/`cm` from the sender-transmitted openings against your
/// address and requires exact match. A mismatch means the label lies
/// about the true committed amount (or the note is not yours) — crediting
/// it would book phantom value (O-RANGE griefing class: consensus
/// conserves true value exactly, so this only ever harms the
/// recipient's books).
///
/// # Errors
/// * [`WalletError::OpeningMismatch`] on any recomputation mismatch
///   (including over-range amounts, which fail inside the recompute).
pub fn verify_note_opening(
    amount: u32,
    rcv: &[Poly; M_COLS],
    rhom: &[Poly; M_COLS],
    pk: &Address,
    cv: &sq_pq::commit::Commitment,
    cm: &sq_pq::commit::Commitment,
) -> Result<(), WalletError> {
    let cv2 = commit_value(amount, rcv).map_err(|_| WalletError::OpeningMismatch)?;
    let cm2 = commit_note(amount, pk, rhom).map_err(|_| WalletError::OpeningMismatch)?;
    if cv2 != *cv || cm2 != *cm {
        return Err(WalletError::OpeningMismatch);
    }
    Ok(())
}

/// Receive: generate a FRESH key/address pair for a new note. `seed` MUST
/// be 32 OS-random bytes per call in production (fixed seeds are for tests).
///
/// # Panics
/// Panics if key derivation fails (unreachable for generated keys).
#[must_use]
pub fn fresh_key(seed: &[u8; 32]) -> (SpendKey, Address) {
    let sk: SpendKey = generate_key(seed);
    let pk: Address = address_of(&sk).expect("generated keys validate");
    (sk, pk)
}

impl Wallet {
    /// Empty wallet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a fresh receiving key from `seed`; returns its index.
    pub fn receive(&mut self, seed: &[u8; 32]) -> usize {
        let (sk, pk): (SpendKey, Address) = fresh_key(seed);
        self.keys.push((sk, pk, false));
        self.keys.len() - 1
    }

    /// Address for key `idx`.
    ///
    /// # Errors
    /// * [`WalletError::UnknownKey`] if out of range.
    pub fn address(&self, idx: usize) -> Result<Address, WalletError> {
        self.keys
            .get(idx)
            .map(|(_, pk, _)| *pk)
            .ok_or(WalletError::UnknownKey)
    }

    /// Check out the spending key for `idx`, marking it spent.
    ///
    /// # Errors
    /// * [`WalletError::UnknownKey`] if out of range.
    /// * [`WalletError::AlreadySpent`] if reused (rotation required).
    pub fn spend_key(&mut self, idx: usize) -> Result<SpendKey, WalletError> {
        let slot: &mut (SpendKey, Address, bool) =
            self.keys.get_mut(idx).ok_or(WalletError::UnknownKey)?;
        if slot.2 {
            return Err(WalletError::AlreadySpent);
        }
        slot.2 = true;
        Ok(slot.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{fresh_key, Wallet};
    #[test]
    fn rotation_enforced() {
        let mut w: Wallet = Wallet::new();
        let i: usize = w.receive(&[1; 32]);
        let (sk, pk) = fresh_key(&[1; 32]);
        assert_eq!(w.address(i).expect("addr"), pk);
        let s1 = w.spend_key(i).expect("first spend");
        assert_eq!(s1, sk);
        assert!(w.spend_key(i).is_err());
        assert!(w.address(99).is_err());
    }

    /// WS3.6: the wallet `Debug` impl redacts (it holds spending keys).
    #[test]
    fn wallet_debug_redacts() {
        let mut w: Wallet = Wallet::new();
        let _ = w.receive(&[1; 32]);
        assert_eq!(format!("{w:?}"), "Wallet(<redacted>)");
    }
}

#[cfg(test)]
mod opening_tests {
    use super::{verify_note_opening, WalletError};
    use crate::commitments::{commit_note, commit_value, sample_note_rand};
    use crate::keys::{address_of, generate_key};

    #[test]
    fn receipt_verification_accepts_honest_and_refuses_lies() {
        let sk = generate_key(&[5; 32]);
        let pk = address_of(&sk).expect("addr");
        let rcv = sample_note_rand(&[6; 32]);
        let rhom = sample_note_rand(&[7; 32]);
        let cv = commit_value(100, &rcv).expect("cv");
        let cm = commit_note(100, &pk, &rhom).expect("cm");
        verify_note_opening(100, &rcv, &rhom, &pk, &cv, &cm).expect("honest receipt");
        // Wrong label, wrong randomness, foreign address: all refuse.
        assert_eq!(
            verify_note_opening(70, &rcv, &rhom, &pk, &cv, &cm),
            Err(WalletError::OpeningMismatch)
        );
        let other = sample_note_rand(&[8; 32]);
        assert_eq!(
            verify_note_opening(100, &other, &rhom, &pk, &cv, &cm),
            Err(WalletError::OpeningMismatch)
        );
        let pk2 = address_of(&generate_key(&[9; 32])).expect("addr");
        assert_eq!(
            verify_note_opening(100, &rcv, &rhom, &pk2, &cv, &cm),
            Err(WalletError::OpeningMismatch)
        );
    }
}
