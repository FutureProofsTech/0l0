//! Optional speculative-execution fence for x86-64 deployments.
//!
//! The v9 proof core performs no secret-indexed table lookups or
//! secret-dependent memory addressing; its verifier is constant-address
//! by construction (see `docs/constant-time.md`). This crate exists for
//! deployments that still want an explicit `LFENCE` on x86-64 and for
//! platforms where a compiler fence is the available fallback.
//!
//! It is deliberately **not** a dependency of `sq-pq-core` or `sq-pq`.
//! The proof crates keep `#![forbid(unsafe_code)]`; this crate has one
//! audited intrinsic behind `#[allow(unsafe_code)]`.

#![no_std]
#![deny(unsafe_code)]
#![deny(warnings)]
#![deny(missing_docs)]

/// Issue a serializing load fence on x86-64, or a compiler fence on
/// other targets.
#[inline]
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
pub fn lfence() {
    // SAFETY: `_mm_lfence` is a defined x86-64 intrinsic with no memory
    // operands; it neither reads nor writes Rust memory.
    unsafe {
        core::arch::x86_64::_mm_lfence();
    }
}

/// Issue a compiler fence on non-x86-64 targets.
#[inline]
#[cfg(not(target_arch = "x86_64"))]
pub fn lfence() {
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
