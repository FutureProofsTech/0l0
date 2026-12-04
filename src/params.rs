// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! Frozen v8 parameters for `R*` (Phase 1.2 hardening + WS3 + v8 `u`-removal).
//!
//! Relation: short `w ∈ R_q^m` with `A·w = y`, `‖w‖_∞ ≤ BETA`,
//! `‖w‖_2 ≤ B_NORM`, and one quadratic packing check `⟨w,w⟩ = T`.
//! v3 changes from v2 (`docs/phase1.md` §1.2): `N_ROWS 4→9`, `M_COLS 8→10`
//! (unique-SVP regime on both lattice legs), `MASK/RESP_BOUND → 13000/12972`
//! (15-bit packing), `CHAL_WEIGHT 16→26` (grind `≈2^-170` ROM).
//! v8 changes from v7 (SR-2/D16): the packing scalar `u = ⟨r,r⟩` is OFF
//! the wire and out of the transcript (it leaked an exact witness equation
//! per proof — OLS recovered 640/640 coordinates from 1000 proofs).
//! See `docs/params-rationale.md` for why each value was chosen.

/// Ring degree: `R_q = Z_q[X]/(X^D + 1)`, power of two for NTT.
pub const D: usize = 64;
/// Modulus `q = 107_375_0017 = 2^30 + 2^13 + 1` (prime, `q ≡ 1 mod 128`,
/// so 64-th roots of unity exist for a from-scratch NTT of size 64).
/// Fits in `u32`; products of two `< q` values fit in `u64`.
pub const Q: u32 = 1_073_750_017;
/// Commitment matrix rows over `R_q`.
pub const N_ROWS: usize = 9;
/// Witness width (ring elements).
pub const M_COLS: usize = 10;
/// Infinity-norm bound for honest witnesses.
pub const BETA: u32 = 1;
/// Euclidean-norm bound (`‖w‖_2 ≤ B_NORM` over all `M_COLS*D` coefficients).
/// Ternary coeffs give `‖w‖_2 ≤ sqrt(640) ≈ 25.3`; bound leaves margin.
pub const B_NORM: u32 = 64;
/// Mask half-width `S`: masks uniform in `[-S, S]` (centered mod `Q`).
/// Phase 1.2: `S = 13000` puts mask recovery deep in the unique-SVP regime
/// (gap `2^11.3` over GH at `N/M = 9/10`) — see `docs/lattice-margin.md`.
pub const MASK_BOUND: u32 = 13_000;
/// Response acceptance bound: accept iff `‖z‖_∞ ≤ RESP_BOUND`.
/// Slack `MASK_BOUND − RESP_BOUND = 28` covers `‖c⋆w‖_∞ ≤ 26` (challenge
/// weight 26 × ternary witness) with margin 2 (a theorem, not heuristic).
pub const RESP_BOUND: u32 = 12_972;
/// Challenge weight: number of nonzero `±1` coefficients per round.
/// Phase 1.2: weight 26 gives `C(64,26)·2^26 ≈ 2^85` per round;
/// v4 cutover (TAU=1): `≈2^-85` grind-resistance (ROM).
pub const CHAL_WEIGHT: usize = 26;
/// Fixed rejection-sampling retry budget for the prover (deterministic salt
/// derivation; verifier never retries).
pub const SAMPLING_RETRIES: u8 = 8;
/// Soundness repetitions (independent mask/challenge draws per round).
///
/// 1, not 2 (v4 cutover): one round at 2^-85 challenge space halves all
/// proof wires. Forgery needs ~2^85 grind work per proof — infeasible —
/// but this deliberately steps down from the 2^-170 bar (owner decision,
/// 2026-10-10; see `docs/extraction.md` section 4).
pub const TAU: usize = 1;

/// Proof-size budget (bytes, wire, versioned). Target: `≤ 10 KB` envelope.
///
/// Body layout per round: mask-commitment digest ([`T1_DIGEST_BYTES`]) +
/// response `z` ([`Z_PACKED_BYTES`]); then the challenge block
/// ([`CHALLENGE_BYTES`]: master salt; challenge seeds re-derive
/// from the transcript). v8: NO packing block (SR-2/D16 — the `u/v`
/// scalars are off the wire entirely, not zeroed).
pub const PROOF_VERSION: u8 = 8;
/// Ajtai commitment opening (`N_ROWS` ring elements).
pub const COMMIT_BYTES: usize = N_ROWS * D * 4;
/// Response block per repetition, v1 unpacked (`M_COLS` ring elements).
/// Superseded by [`Z_PACKED_BYTES`] in v2; kept for the version history.
pub const Z_BYTES: usize = M_COLS * D * 4;
/// Packing bit-width: offset-binary words for `|centered| ≤ RESP_BOUND`.
/// `2·RESP_BOUND+1 = 25945 < 2^15`: 15 bits exactly.
pub const PACK_BITS: u32 = 15;
/// Offset base `2^(PACK_BITS-1)` for offset-binary packing.
pub const PACK_OFFSET: u32 = 16_384;
/// Response block per repetition, v3 packed: 640 coefficients × 15 bits.
///
/// 9600 bits = 1200 bytes exactly (no padding bits). Valid codewords are
/// offset-binary values in `[PACK_OFFSET − RESP_BOUND,
/// PACK_OFFSET + RESP_BOUND]`; a single range check enforces canonicality
/// and the response bound together.
pub const Z_PACKED_BYTES: usize = 1200;
/// Packed-word valid range (offset-binary `centered + PACK_OFFSET`).
pub const Z_PACK_MIN: u32 = PACK_OFFSET - RESP_BOUND;
/// See [`Z_PACK_MIN`].
pub const Z_PACK_MAX: u32 = PACK_OFFSET + RESP_BOUND;
/// Packing block: REMOVED in v8 (SR-2/D16).
///
/// The `u = ⟨r,r⟩` scalar leaked an exact witness equation per proof and
/// the `v` slot was already canonically zero — unenforced values malleate,
/// enforced zeros bloat (audit finding F24). No pack block exists on the
/// wire; the challenge absorbs no packing scalars. Future extensions bump
/// the version instead.
pub const QUAD_OPEN_BYTES: usize = 0;
/// Challenge block: master salt only (32 B reserved tail removed, same
/// cutover — challenge seeds re-derive from the transcript).
pub const CHALLENGE_BYTES: usize = 32;
/// Mask-commitment digest per round (v7: proofs send `H(t1)`, not `t1` —
/// the verifier recomputes `t1' = A·z − c⋆y` and checks the digest;
/// see `0l0_chain/v7-digests.md`). Any 32 B valid (no canonicality trap).
pub const T1_DIGEST_BYTES: usize = 32;
/// Total wire bytes: 1 version byte + `TAU` rounds + challenge.
/// Must stay `≤ 10240` (10 KB envelope) with margin.
pub const PROOF_BYTES: usize =
    1 + TAU * (T1_DIGEST_BYTES + Z_PACKED_BYTES) + QUAD_OPEN_BYTES + CHALLENGE_BYTES;

const _: () = assert!(D == 64, "NTT size assumption");
const _: () = assert!(Q == 1_073_750_017, "modulus assumption");
const _: () = assert!(M_COLS * D == 640, "witness coefficient count");
const _: () = assert!(
    MASK_BOUND - RESP_BOUND >= CHAL_WEIGHT as u32,
    "rejection slack covers ‖c⋆w‖"
);
const _: () = assert!(TAU < 256, "round index fits one transcript byte");
const _: () = assert!(
    M_COLS * D * (PACK_BITS as usize) == Z_PACKED_BYTES * 8,
    "exact packing, no pad bits"
);
const _: () = assert!(
    Z_PACK_MAX - Z_PACK_MIN == 2 * RESP_BOUND,
    "pack range matches response bound"
);
const _: () = assert!(PROOF_BYTES <= 10_240, "proof must fit 10 KB envelope");
const _: () = assert!(
    PROOF_BYTES >= 1024,
    "budget sanity: proofs are concise, not empty (floor lowered at v7: digests replaced 2304 B t1 sections)"
);

#[cfg(test)]
mod tests {
    use super::{B_NORM, COMMIT_BYTES, PROOF_BYTES};

    #[test]
    fn budget_in_envelope() {
        assert!(PROOF_BYTES <= 10_240);
        assert!(PROOF_BYTES >= 1024);
        assert_eq!(COMMIT_BYTES, 9 * 64 * 4);
        assert!(B_NORM >= 26, "must cover ternary witnesses");
    }
}
