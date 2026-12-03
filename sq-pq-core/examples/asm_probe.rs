//! Assembly probe for `cargo asm` on the v9 proof core.
//!
//! Wrappers are `inline(never)` so the optimizer keeps a named boundary;
//! the inlined core body still appears inside the wrapper.

use sq_pq_core::v9::ring::{add_mod, expand_challenge, mul_mod, poly_mul_sparse, Poly, Q};

/// Assembly probe: modular addition.
#[inline(never)]
#[must_use]
#[allow(clippy::missing_const_for_fn)]
pub fn asm_add_mod(a: u32, b: u32) -> u32 {
    add_mod(a, b)
}

/// Assembly probe: modular multiplication.
#[inline(never)]
#[must_use]
#[allow(clippy::missing_const_for_fn)]
pub fn asm_mul_mod(a: u32, b: u32) -> u32 {
    mul_mod(a, b)
}

/// Assembly probe: challenge expansion.
#[inline(never)]
#[must_use]
#[allow(clippy::missing_const_for_fn)]
pub fn asm_expand(seed: &[u8; 32]) -> Poly {
    expand_challenge(seed)
}

/// Assembly probe: sparse polynomial product.
#[inline(never)]
#[must_use]
#[allow(clippy::missing_const_for_fn)]
pub fn asm_sparse(c: &Poly, x: &Poly) -> Poly {
    poly_mul_sparse(c, x)
}

fn main() {
    let a = core::hint::black_box(123);
    let b = core::hint::black_box(456);
    let seed = core::hint::black_box([7u8; 32]);
    let p = [core::hint::black_box(Q - 1); 64];
    core::hint::black_box(asm_add_mod(a, b));
    core::hint::black_box(asm_mul_mod(a, b));
    core::hint::black_box(asm_expand(&seed));
    core::hint::black_box(asm_sparse(&p, &p));
}
