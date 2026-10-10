// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 0l0 contributors. See LICENSE.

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
//! (`tag ‖ input`), so every [`xof_into`] caller keeps its own stream.

use crate::error::{Error, Result};

/// Block length in bytes.
pub const BLOCK_LEN: usize = 64;
/// Chunk length in bytes.
pub const CHUNK_LEN: usize = 1024;
/// Default output length.
pub const OUT_LEN: usize = 32;
/// Max input supported by one-shot [`hash`] (32 chunks = 32 KiB, stack-only).
pub const MAX_INPUT_LEN: usize = 32 * CHUNK_LEN;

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
const fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline]
fn compress_inner(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut s: [u32; 16] = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        (counter & 0xFFFF_FFFF) as u32,
        ((counter >> 32) & 0xFFFF_FFFF) as u32,
        block_len,
        flags,
    ];
    for r in 0..7 {
        let sched: [usize; 16] = MSG_SCHEDULE[r];
        g(
            &mut s,
            0,
            4,
            8,
            12,
            block_words[sched[0]],
            block_words[sched[1]],
        );
        g(
            &mut s,
            1,
            5,
            9,
            13,
            block_words[sched[2]],
            block_words[sched[3]],
        );
        g(
            &mut s,
            2,
            6,
            10,
            14,
            block_words[sched[4]],
            block_words[sched[5]],
        );
        g(
            &mut s,
            3,
            7,
            11,
            15,
            block_words[sched[6]],
            block_words[sched[7]],
        );
        g(
            &mut s,
            0,
            5,
            10,
            15,
            block_words[sched[8]],
            block_words[sched[9]],
        );
        g(
            &mut s,
            1,
            6,
            11,
            12,
            block_words[sched[10]],
            block_words[sched[11]],
        );
        g(
            &mut s,
            2,
            7,
            8,
            13,
            block_words[sched[12]],
            block_words[sched[13]],
        );
        g(
            &mut s,
            3,
            4,
            9,
            14,
            block_words[sched[14]],
            block_words[sched[15]],
        );
    }
    s
}

fn block_words_from_bytes(block: &[u8; BLOCK_LEN]) -> [u32; 16] {
    let mut w: [u32; 16] = [0; 16];
    for (i, slot) in w.iter_mut().enumerate() {
        let o: usize = i * 4;
        *slot = u32::from_le_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
    }
    w
}

fn words_to_le_bytes8(cv: &[u32; 8]) -> [u8; 32] {
    let mut out: [u8; 32] = [0; 32];
    for (i, v) in cv.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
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
        block[..block_slice.len()].copy_from_slice(block_slice);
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
            u32::try_from(block_slice.len()).expect("block <= 64"),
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
        block.copy_from_slice(&chunk[i * BLOCK_LEN..(i + 1) * BLOCK_LEN]);
        let flags: u32 = if i == 0 { CHUNK_START } else { 0 };
        cv = compress_cv(&cv, &block, chunk_counter, BLOCK_LEN as u32, flags);
    }
    let tail: &[u8] = &chunk[(num_blocks - 1) * BLOCK_LEN..];
    let mut block: [u8; BLOCK_LEN] = [0; BLOCK_LEN];
    block[..tail.len()].copy_from_slice(tail);
    let flags: u32 = (if num_blocks == 1 { CHUNK_START } else { 0 }) | CHUNK_END;
    RootOutput {
        input_cv: cv,
        block_words: block_words_from_bytes(&block),
        block_len: tail.len() as u32,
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
    for i in 0..8 {
        block[i * 4..i * 4 + 4].copy_from_slice(&(s[i] ^ s[i + 8]).to_le_bytes());
        block[32 + i * 4..36 + i * 4].copy_from_slice(&(s[i + 8] ^ out.input_cv[i]).to_le_bytes());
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
        dest[pos..pos + take].copy_from_slice(&block[..take]);
        pos += take;
        counter += 1;
    }
}

/// Capture the [`RootOutput`] for `data` (reference `Hasher::finalize`
/// up to the squeeze step).
///
/// # Errors
/// * [`Error::InputTooLong`] if `data.len() > MAX_INPUT_LEN`.
fn root_output(data: &[u8]) -> Result<RootOutput> {
    if data.len() > MAX_INPUT_LEN {
        return Err(Error::InputTooLong);
    }
    if data.len() <= CHUNK_LEN {
        return Ok(chunk_tail(data, 0));
    }
    // Multi-chunk: chunk CVs on stack, then collapse carrying words; the
    // final pair forms the root output (never a carried middle CV: the loop
    // below only stops at exactly two).
    let num_chunks: usize = data.len().div_ceil(CHUNK_LEN);
    let mut cvs: [[u32; 8]; 32] = [[0; 8]; 32];
    for (i, chunk) in data.chunks(CHUNK_LEN).enumerate() {
        let bytes: [u8; 32] = chunk_cv(chunk, u64::try_from(i).expect("chunk count < 32"));
        let mut w: [u32; 8] = [0; 8];
        for (k, slot) in w.iter_mut().enumerate() {
            *slot = u32::from_le_bytes([
                bytes[k * 4],
                bytes[k * 4 + 1],
                bytes[k * 4 + 2],
                bytes[k * 4 + 3],
            ]);
        }
        cvs[i] = w;
    }
    let mut n: usize = num_chunks;
    let mut buf: [[u32; 8]; 32] = [[0; 8]; 32];
    while n > 2 {
        let mut m: usize = 0;
        let mut i: usize = 0;
        while i < n {
            if i + 1 < n {
                buf[m] = parent_words(&cvs[i], &cvs[i + 1]);
                m += 1;
                i += 2;
            } else {
                buf[m] = cvs[i];
                m += 1;
                i += 1;
            }
        }
        cvs[..m].copy_from_slice(&buf[..m]);
        n = m;
    }
    let mut block_words: [u32; 16] = [0; 16];
    block_words[..8].copy_from_slice(&cvs[0]);
    block_words[8..].copy_from_slice(&cvs[1]);
    Ok(RootOutput {
        input_cv: IV,
        block_words,
        block_len: BLOCK_LEN as u32,
        flags: PARENT,
    })
}

/// Parent chaining value as words (no `ROOT` flag; the root pair keeps its
/// [`RootOutput`] instead — see [`root_output`]).
fn parent_words(left: &[u32; 8], right: &[u32; 8]) -> [u32; 8] {
    let mut block_words: [u32; 16] = [0; 16];
    block_words[..8].copy_from_slice(left);
    block_words[8..].copy_from_slice(right);
    let s: [u32; 16] = compress_inner(&IV, &block_words, 0, BLOCK_LEN as u32, PARENT);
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

/// One-shot BLAKE3 32-byte hash, stack-only, supports `0..=MAX_INPUT_LEN` bytes.
///
/// # Panics
/// Panics via `expect` in all profiles if input exceeds [`MAX_INPUT_LEN`]
/// (no silent truncation). Use [`try_hash`] for the fallible API.
#[must_use]
pub fn hash(data: &[u8]) -> [u8; 32] {
    try_hash(data).expect("blake3 input too long")
}

/// Fallible one-shot hash.
///
/// # Errors
/// * [`Error::InputTooLong`] if `data.len() > MAX_INPUT_LEN`.
///
/// # Panics
/// Never panics in practice: the chunk counter `i` stays below 32
/// (`MAX_INPUT_LEN` bounds the chunk count); the `expect` is unreachable.
pub fn try_hash(data: &[u8]) -> Result<[u8; 32]> {
    let root: RootOutput = root_output(data)?;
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
pub fn xof_into(input: &[u8], domain_tag: u8, out: &mut [u8]) -> Result<()> {
    if out.len() > 2048 {
        return Err(Error::InputTooLong);
    }
    let root: RootOutput = if input.len() < 512 {
        let mut pre: [u8; 513] = [0; 513];
        pre[0] = domain_tag;
        pre[1..=input.len()].copy_from_slice(input);
        root_output(&pre[..=input.len()])?
    } else {
        let d: [u8; 32] = try_hash(input)?;
        let mut pre: [u8; 33] = [0; 33];
        pre[0] = domain_tag;
        pre[1..].copy_from_slice(&d);
        root_output(&pre)?
    };
    squeeze_output(&root, out);
    Ok(())
}

#[cfg(test)]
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
            let root: super::RootOutput = root_output(&input).expect("root output captures");
            let mut out: [u8; 131] = [0; 131];
            squeeze_output(&root, &mut out);
            assert_eq!(hex(&out), want, "xof n={n}");
            assert_eq!(&out[..32], &hash(&input), "xof prefix == hash n={n}");
        }
    }
}
