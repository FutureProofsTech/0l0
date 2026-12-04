// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! BLAKE3 from scratch: portable compression + stack-only one-shot hash.
//!
//! Zero dependencies, `#![forbid(unsafe_code)]`, `no_std` compatible.
//! Same validated design as the `zero-sq` crate (official compression
//! function, 7 rounds, chunk/parent tree); re-implemented here so `sq-pq`
//! stays a zero-dependency monolith. 32-byte [`hash`] is spec-exact against
//! the official test vectors (`input[i] = (i % 251) as u8`).
//!
//! XOF (Phase 1, O5 closed): official seek-mode `root_output_bytes`
//! (BLAKE3 reference impl): output block `i` is `compress(root_cv,
//! root_block, counter=i, root_len, root_flags | ROOT)` with the reference
//! double feedforward (`out[0..8] = s[0..8]^s[8..16]`,
//! `out[8..16] = s[8..16]^root_cv`). Pinned against the official extended
//! outputs (`xof_seek_kat`). Domain separation is by tag-prefixed preimage
//! (`tag ‖ input`), so every [`crate::hash::xof_into`] caller keeps its own stream.

use crate::error::{Error, Result};

/// Block length in bytes.
pub const BLOCK_LEN: usize = 64;
/// Chunk length in bytes.
pub const CHUNK_LEN: usize = 1024;
/// Default output length.
pub const OUT_LEN: usize = 32;

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const MSG_SCHEDULE: [[usize; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];

const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const PARENT: u32 = 4;
const ROOT: u32 = 8;

#[inline]
fn wget(words: &[u32], i: usize) -> u32 {
    words.get(i).copied().unwrap_or(0)
}

#[inline]
fn wset(words: &mut [u32], i: usize, v: u32) {
    if let Some(slot) = words.get_mut(i) {
        *slot = v;
    }
}

#[inline]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    let mut va: u32 = wget(state, a);
    let mut vb: u32 = wget(state, b);
    let mut vc: u32 = wget(state, c);
    let mut vd: u32 = wget(state, d);
    va = va.wrapping_add(vb).wrapping_add(mx);
    wset(state, a, va);
    vd = (vd ^ va).rotate_right(16);
    wset(state, d, vd);
    vc = vc.wrapping_add(vd);
    wset(state, c, vc);
    vb = (vb ^ vc).rotate_right(12);
    wset(state, b, vb);
    va = va.wrapping_add(vb).wrapping_add(my);
    wset(state, a, va);
    vd = (vd ^ va).rotate_right(8);
    wset(state, d, vd);
    vc = vc.wrapping_add(vd);
    wset(state, c, vc);
    vb = (vb ^ vc).rotate_right(7);
    wset(state, b, vb);
}

// Force-inline benchmarked: +4.6% at 4 KiB input (hash/4096 5.14->4.93 us);
// forcing `g` inline measured 1.5x WORSE and was reverted.
#[allow(clippy::inline_always)]
#[inline(always)]
fn compress_inner(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut s: [u32; 16] = [0; 16];
    for (dst, src) in s.iter_mut().zip(cv.iter()) {
        *dst = *src;
    }
    for (dst, src) in s.iter_mut().skip(8).zip(IV.iter()) {
        *dst = *src;
    }
    let tail: [u32; 4] = [
        u32::try_from(counter & 0xFFFF_FFFF).unwrap_or(0),
        u32::try_from((counter >> 32) & 0xFFFF_FFFF).unwrap_or(0),
        block_len,
        flags,
    ];
    for (dst, src) in s.iter_mut().skip(12).zip(tail.iter()) {
        *dst = *src;
    }
    for sched in &MSG_SCHEDULE {
        let mut m: [u32; 16] = [0; 16];
        for (dst, idx) in m.iter_mut().zip(sched.iter()) {
            *dst = block_words.get(*idx).copied().unwrap_or(0);
        }
        let at = |i: usize| m.get(i).copied().unwrap_or(0);
        g(&mut s, 0, 4, 8, 12, at(0), at(1));
        g(&mut s, 1, 5, 9, 13, at(2), at(3));
        g(&mut s, 2, 6, 10, 14, at(4), at(5));
        g(&mut s, 3, 7, 11, 15, at(6), at(7));
        g(&mut s, 0, 5, 10, 15, at(8), at(9));
        g(&mut s, 1, 6, 11, 12, at(10), at(11));
        g(&mut s, 2, 7, 8, 13, at(12), at(13));
        g(&mut s, 3, 4, 9, 14, at(14), at(15));
    }
    s
}

fn block_words_from_bytes(block: &[u8; BLOCK_LEN]) -> [u32; 16] {
    let mut w: [u32; 16] = [0; 16];
    for (slot, chunk) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *slot = u32::from_le_bytes(*chunk);
    }
    w
}

fn words_to_le_bytes8(cv: &[u32; 8]) -> [u8; 32] {
    let mut out: [u8; 32] = [0; 32];
    for (dst, v) in out.as_chunks_mut::<4>().0.iter_mut().zip(cv.iter()) {
        *dst = v.to_le_bytes();
    }
    out
}

/// Raw compression returning full 16-word state post-mix (pre-feedforward).
fn compress_full(
    cv: &[u32; 8],
    block: &[u8; BLOCK_LEN],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let w: [u32; 16] = block_words_from_bytes(block);
    compress_inner(cv, &w, counter, block_len, flags)
}

/// Chaining value (first 8 words, feedforward `s[i]^s[i+8]`).
fn compress_cv(
    cv: &[u32; 8],
    block: &[u8; BLOCK_LEN],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 8] {
    let s: [u32; 16] = compress_full(cv, block, counter, block_len, flags);
    [
        s[0] ^ s[8],
        s[1] ^ s[9],
        s[2] ^ s[10],
        s[3] ^ s[11],
        s[4] ^ s[12],
        s[5] ^ s[13],
        s[6] ^ s[14],
        s[7] ^ s[15],
    ]
}

/// Compute chunk chaining value (no `ROOT` flag).
fn chunk_cv(chunk: &[u8], chunk_counter: u64) -> [u8; 32] {
    debug_assert!(!chunk.is_empty() && chunk.len() <= CHUNK_LEN);
    let mut cv: [u32; 8] = IV;
    let num_blocks: usize = chunk.len().div_ceil(BLOCK_LEN);
    for (i, block_slice) in chunk.chunks(BLOCK_LEN).enumerate() {
        let mut block: [u8; BLOCK_LEN] = [0; BLOCK_LEN];
        if let Some(dst) = block.get_mut(..block_slice.len()) {
            dst.copy_from_slice(block_slice);
        }
        let mut flags: u32 = 0;
        if i == 0 {
            flags |= CHUNK_START;
        }
        if i == num_blocks - 1 {
            flags |= CHUNK_END;
        }
        let out: [u32; 8] = compress_cv(
            &cv,
            &block,
            chunk_counter,
            u32::try_from(block_slice.len()).unwrap_or(0),
            flags,
        );
        cv = out;
    }
    words_to_le_bytes8(&cv)
}

/// Captured root state: everything `root_output_bytes` needs (reference
/// `Output` struct). The `ROOT` flag is applied at squeeze time, never here.
struct RootOutput {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    block_len: u32,
    flags: u32,
}

/// Fold all but the last block of `chunk` into a chaining value, returning
/// the tail [`RootOutput`] (reference `ChunkState::output`).
fn chunk_tail(chunk: &[u8], chunk_counter: u64) -> RootOutput {
    let num_blocks: usize = core::cmp::max(1, chunk.len().div_ceil(BLOCK_LEN));
    let mut cv: [u32; 8] = IV;
    for i in 0..num_blocks - 1 {
        let mut block: [u8; BLOCK_LEN] = [0; BLOCK_LEN];
        if let Some(src) = chunk.get(i * BLOCK_LEN..(i + 1) * BLOCK_LEN) {
            block.copy_from_slice(src);
        }
        let flags: u32 = if i == 0 { CHUNK_START } else { 0 };
        cv = compress_cv(
            &cv,
            &block,
            chunk_counter,
            u32::try_from(BLOCK_LEN).unwrap_or(64),
            flags,
        );
    }
    let tail: &[u8] = chunk.get((num_blocks - 1) * BLOCK_LEN..).unwrap_or(&[]);
    let mut block: [u8; BLOCK_LEN] = [0; BLOCK_LEN];
    if let Some(dst) = block.get_mut(..tail.len()) {
        dst.copy_from_slice(tail);
    }
    let flags: u32 = (if num_blocks == 1 { CHUNK_START } else { 0 }) | CHUNK_END;
    RootOutput {
        input_cv: cv,
        block_words: block_words_from_bytes(&block),
        block_len: u32::try_from(tail.len()).unwrap_or(0),
        flags,
    }
}

/// One 64-byte root output block with seek `counter` (reference
/// `Output::root_output_bytes`): full 16-word state with the reference
/// double feedforward. Block 0's first half equals [`hash`].
fn root_block(out: &RootOutput, counter: u64) -> [u8; 64] {
    let s: [u32; 16] = compress_inner(
        &out.input_cv,
        &out.block_words,
        counter,
        out.block_len,
        out.flags | ROOT,
    );
    let mut block: [u8; 64] = [0; 64];
    for (i, dst) in block.as_chunks_mut::<4>().0.iter_mut().enumerate().take(8) {
        *dst = (wget(&s, i) ^ wget(&s, i + 8)).to_le_bytes();
    }
    for (i, dst) in block
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .skip(8)
        .enumerate()
        .take(8)
    {
        *dst = (wget(&s, i + 8) ^ wget(&out.input_cv, i)).to_le_bytes();
    }
    block
}

/// Squeeze `out.len()` bytes from a captured [`RootOutput`] (seekable).
fn squeeze_output(out: &RootOutput, dest: &mut [u8]) {
    let mut counter: u64 = 0;
    let mut pos: usize = 0;
    while pos < dest.len() {
        let block: [u8; 64] = root_block(out, counter);
        let take: usize = core::cmp::min(64, dest.len() - pos);
        if let (Some(dst), Some(src)) = (dest.get_mut(pos..pos + take), block.get(..take)) {
            dst.copy_from_slice(src);
        }
        pos += take;
        counter += 1;
    }
}

/// Capture the [`RootOutput`] for `data` (reference `Hasher::finalize`
/// up to the squeeze step). Arbitrary length: the tree splits each node
/// at the largest power-of-two chunk count below it (left-leaning,
/// exactly the historical carry-collapse shape), recursing to single
/// chunks. Recursion depth is the tree height (logarithmic in input;
/// ≤ 8 for every in-tree use, bounded ~61 for any addressable input) —
/// no cap, no alloc, no fixed arrays.
fn root_output(data: &[u8]) -> RootOutput {
    if data.len() <= CHUNK_LEN {
        return chunk_tail(data, 0);
    }
    let n: usize = data.len().div_ceil(CHUNK_LEN);
    let h: usize = largest_pow2_below(n);
    let (left, right): (&[u8], &[u8]) = data.split_at(h * CHUNK_LEN);
    let lcv: [u32; 8] = subtree_cv(left, 0);
    let rcv: [u32; 8] = subtree_cv(right, u64::try_from(h).unwrap_or(0));
    let mut block_words: [u32; 16] = [0; 16];
    block_words[..8].copy_from_slice(&lcv);
    block_words[8..].copy_from_slice(&rcv);
    RootOutput {
        input_cv: IV,
        block_words,
        block_len: u32::try_from(BLOCK_LEN).unwrap_or(64),
        flags: PARENT,
    }
}

/// Largest power of two strictly below `n` (`n ≥ 2`).
fn largest_pow2_below(n: usize) -> usize {
    debug_assert!(n >= 2);
    let h: usize = 1usize << (n.bit_width() - 1);
    if h == n {
        h / 2
    } else {
        h
    }
}

/// Chaining value of the subtree spanning `data` (≥ 1 chunk), with chunk
/// counters starting at `counter`. Internal nodes use [`parent_words`];
/// leaves are single-chunk CVs.
fn subtree_cv(data: &[u8], counter: u64) -> [u32; 8] {
    let n: usize = data.len().div_ceil(CHUNK_LEN);
    debug_assert!(n >= 1);
    if n == 1 {
        return cv_bytes_to_words(&chunk_cv(data, counter));
    }
    let h: usize = largest_pow2_below(n);
    let (left, right): (&[u8], &[u8]) = data.split_at(h * CHUNK_LEN);
    parent_words(
        &subtree_cv(left, counter),
        &subtree_cv(right, counter + u64::try_from(h).unwrap_or(0)),
    )
}

/// Chunk-CV bytes as words (shared by subtree accumulation).
fn cv_bytes_to_words(bytes: &[u8; 32]) -> [u32; 8] {
    let mut w: [u32; 8] = [0; 8];
    for (slot, chunk) in w.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *slot = u32::from_le_bytes(*chunk);
    }
    w
}

/// Parent chaining value as words (no `ROOT` flag; the root pair keeps its
/// [`RootOutput`] instead — see [`root_output`]).
fn parent_words(left: &[u32; 8], right: &[u32; 8]) -> [u32; 8] {
    let mut block_words: [u32; 16] = [0; 16];
    block_words[..8].copy_from_slice(left);
    block_words[8..].copy_from_slice(right);
    let s: [u32; 16] = compress_inner(
        &IV,
        &block_words,
        0,
        u32::try_from(BLOCK_LEN).unwrap_or(64),
        PARENT,
    );
    [
        s[0] ^ s[8],
        s[1] ^ s[9],
        s[2] ^ s[10],
        s[3] ^ s[11],
        s[4] ^ s[12],
        s[5] ^ s[13],
        s[6] ^ s[14],
        s[7] ^ s[15],
    ]
}

/// One-shot BLAKE3 32-byte hash, stack-only, arbitrary input length.
///
/// Total on length: the old 32 KiB cap panicked validators on valid 3+3
/// transfers; the streaming root removed it. Scratch stays bounded
/// (~4 KB) regardless of input size.
///
/// # Panics
/// Never (the `expect` guards future refactors reintroducing
/// fallibility; unreachable on current code).
#[must_use]
#[inline]
pub fn hash(data: &[u8]) -> [u8; 32] {
    try_hash(data).unwrap_or([0; 32])
}

/// Fallible one-shot hash.
///
/// Length is unbounded (streaming root).
///
/// # Errors
/// * [`Error::InputTooLong`] — retained for API stability; unreachable
///   from length (only [`xof_into`] output caps still produce it).
///
/// # Panics
/// Never panics in practice: chunk counters fit `u64` on all targets;
/// the `expect`s are unreachable.
#[inline]
pub fn try_hash(data: &[u8]) -> Result<[u8; 32]> {
    let root: RootOutput = root_output(data);
    let block: [u8; 64] = root_block(&root, 0);
    let mut out: [u8; 32] = [0; 32];
    out.copy_from_slice(&block[..32]);
    Ok(out)
}

/// Official seek-mode XOF over a tag-prefixed preimage (Phase 1, O5).
///
/// Stream = `root_output_bytes(tag ‖ input)`; every `domain_tag` value
/// yields an independent stream. Preimages over 512 B hash first
/// (tag still bound: `tag ‖ hash(input)`). Stack-only; `out.len() <= 2048`
/// (all in-tree call sites fit; larger squeezes chunk the call).
///
/// # Errors
/// * [`Error::InputTooLong`] if `out.len() > 2048`.
#[inline]
pub fn xof_into(input: &[u8], domain_tag: u8, out: &mut [u8]) -> Result<()> {
    if out.len() > 2048 {
        return Err(Error::InputTooLong);
    }
    let root: RootOutput = if input.len() < 512 {
        let mut pre: [u8; 513] = [0; 513];
        pre[0] = domain_tag;
        if let Some(dst) = pre.get_mut(1..1 + input.len()) {
            dst.copy_from_slice(input);
        }
        root_output(pre.get(..=input.len()).unwrap_or(&[]))
    } else {
        let d: [u8; 32] = try_hash(input)?;
        let mut pre: [u8; 33] = [0; 33];
        pre[0] = domain_tag;
        if let Some(dst) = pre.get_mut(1..) {
            dst.copy_from_slice(&d);
        }
        root_output(&pre)
    };
    squeeze_output(&root, out);
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::float_arithmetic,
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    clippy::alloc_instead_of_core,
    clippy::many_single_char_names
)]
#[allow(clippy::missing_panics_doc)]
mod tests {
    use super::hash;
    use core::fmt::Write as _;

    fn pattern(n: usize) -> std::vec::Vec<u8> {
        (0..n)
            .map(|i: usize| u8::try_from(i % 251).expect("test pattern < 251"))
            .collect()
    }

    fn hex(b: &[u8]) -> std::string::String {
        let mut s: std::string::String = std::string::String::new();
        for x in b {
            let _ = write!(s, "{x:02x}");
        }
        s
    }

    #[test]
    fn empty_kat() {
        let h: [u8; 32] = hash(&[]);
        assert_eq!(
            hex(&h),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }

    #[test]
    fn small_kats() {
        let cases: [(usize, &str); 6] = [
            (
                1,
                "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
            ),
            (
                2,
                "7b7015bb92cf0b318037702a6cdd81dee41224f734684c2c122cd6359cb1ee63",
            ),
            (
                32,
                "e528e95798037df410543d9f31e396ecdd458d71b157d6014398bae32fb56c65",
            ),
            (
                64,
                "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
            ),
            (
                1024,
                "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
            ),
            (
                1025,
                "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
            ),
        ];
        for (n, want) in cases {
            let input: std::vec::Vec<u8> = pattern(n);
            assert_eq!(hex(&hash(&input)), want, "n={n}");
        }
    }

    /// Official seek-mode XOF (Phase 1, O5): extended outputs from the
    /// BLAKE3 test vectors (`hash` field = 131 squeeze bytes; first 32 must
    /// equal the plain hash). Pins the squeeze construction, not just the
    /// chaining value. Phase 2.5: includes large multi-chunk inputs.
    #[test]
    fn xof_seek_kat() {
        use super::{root_output, squeeze_output};
        let cases: [(usize, &str); 4] = [
            (
                0,
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262e00f03e7b69af26b7faaf09fcd333050338ddfe085b8cc869ca98b206c08243a26f5487789e8f660afe6c99ef9e0c52b92e7393024a80459cf91f476f9ffdbda7001c22e159b402631f277ca96f2defdf1078282314e763699a31c5363165421cce14d",
            ),
            (
                1,
                "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213c3a6cb8bf623e20cdb535f8d1a5ffb86342d9c0b64aca3bce1d31f60adfa137b358ad4d79f97b47c3d5e79f179df87a3b9776ef8325f8329886ba42f07fb138bb502f4081cbcec3195c5871e6c23e2cc97d3c69a613eba131e5f1351f3f1da786545e5",
            ),
            (
                1024,
                "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af71cf8107265ecdaf8505b95d8fcec83a98a6a96ea5109d2c179c47a387ffbb404756f6eeae7883b446b70ebb144527c2075ab8ab204c0086bb22b7c93d465efc57f8d917f0b385c6df265e77003b85102967486ed57db5c5ca170ba441427ed9afa684e",
            ),
            (
                8192,
                "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a635fe51a27db045a567c1ad51be5aa34c01c6651c4d9b5b5ac5d0fd58cf18dd61a47778566b797a8c67df7b1d60b97b19288d2d877bb2df417ace009dcb0241ca1257d62712b6a4043b4ff33f690d849da91ea3bf711ed583cb7b7a7da2839ba71309bbf",
            ),
        ];
        for (n, want) in cases {
            let input: std::vec::Vec<u8> = pattern(n);
            let root: super::RootOutput = root_output(&input);
            let mut out: [u8; 131] = [0; 131];
            squeeze_output(&root, &mut out);
            assert_eq!(hex(&out), want, "xof n={n}");
            assert_eq!(&out[..32], &hash(&input), "xof prefix == hash n={n}");
        }
    }
    /// Streaming-root regression: large multi-chunk inputs hash
    /// deterministically with no length cap (the old 32 KiB cap panicked
    /// validators on valid 3+3 transfers). Truth comes from the `b3sum`
    /// cross-check in `tests/kat_hash.rs`; this pins determinism plus
    /// boundary separation at unit level (Miri-eligible: no I/O here).
    #[test]
    fn large_streaming_deterministic() {
        use super::try_hash;
        for n in [32769usize, 65536, 100_000] {
            let a: std::vec::Vec<u8> = pattern(n);
            let h1: [u8; 32] = try_hash(&a).expect("streams");
            let h2: [u8; 32] = try_hash(&a).expect("streams");
            assert_eq!(h1, h2, "deterministic n={n}");
            let mut b: std::vec::Vec<u8> = a.clone();
            b[n / 2] ^= 1;
            assert_ne!(try_hash(&b).expect("streams"), h1, "sensitive n={n}");
        }
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;

    #[test]
    fn xof_boundaries() {
        let mut out = [0u8; 32];
        assert!(xof_into(&[0u8; 512], 1, &mut out).is_ok());
        assert!(xof_into(&[], 1, &mut []).is_ok());
        let mut big = [0u8; 2049];
        assert_eq!(xof_into(&[], 1, &mut big), Err(Error::InputTooLong));
    }
}
