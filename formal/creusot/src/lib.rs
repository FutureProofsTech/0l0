//! Creusot models for the v9 scalar ring and Path-A range identities.
//!
//! The functions mirror `sq-pq-core/src/v9/ring.rs` and the scalar
//! equations in `sq-pq/src/v9/transfer.rs`. `cargo creusot` discharges
//! the contracts; the models are cross-checked against the real crate by
//! `formal/creusot/tests/model_agreement.rs`.

use creusot_std::prelude::*;

/// v9 modulus.
pub const Q: u32 = 33_553_537;

/// Modular addition.
#[requires(a@ < Q@ && b@ < Q@)]
#[ensures(result@ < Q@)]
#[ensures(result@ == (a@ + b@) % Q@)]
pub fn add_mod(a: u32, b: u32) -> u32 {
    let s: u32 = a + b;
    if s >= Q {
        s - Q
    } else {
        s
    }
}

/// Modular subtraction.
#[requires(a@ < Q@ && b@ < Q@)]
#[ensures(result@ < Q@)]
#[ensures(result@ == (a@ - b@ + Q@) % Q@)]
pub fn sub_mod(a: u32, b: u32) -> u32 {
    if a >= b {
        a - b
    } else {
        a + Q - b
    }
}

/// Modular multiplication (`u64` intermediate).
#[requires(a@ < Q@ && b@ < Q@)]
#[ensures(result@ < Q@)]
#[ensures(result@ == (a@ * b@) % Q@)]
pub fn mul_mod(a: u32, b: u32) -> u32 {
    let product: u64 = (a as u64) * (b as u64);
    (product % (Q as u64)) as u32
}

/// Unit-encoded bit: `s = 2b - 1 ∈ {-1, 1}`.
#[requires(b@ <= 1)]
#[ensures(result@ == 1 || result@ == Q@ - 1)]
#[ensures(b@ == 1 ==> result@ == 1)]
#[ensures(b@ != 1 ==> result@ == Q@ - 1)]
pub fn unit(b: u32) -> u32 {
    if b == 1 { 1 } else { Q - 1 }
}


/// Unit encoding agrees with `2b - 1` modulo `q`.
#[requires(b@ <= 1)]
#[ensures(result@ == (2 * b@ + Q@ - 1) % Q@)]
pub fn unit_relation(b: u32) -> u32 {
    proof_assert!(Q@ > 0);
    unit(b)
}

/// The unit encoding squares to one modulo `q`.
#[requires(b@ <= 1)]
#[ensures(result@ == 1)]
pub fn unit_square(b: u32) -> u32 {
    let s: u32 = unit(b);
    if b == 1 {
        mul_mod(s, s)
    } else {
        proof_assert!((Q@ - 1) * (Q@ - 1) - 1 == Q@ * (Q@ - 2));
        mul_mod(s, s)
    }
}
