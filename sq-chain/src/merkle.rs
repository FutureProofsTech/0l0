// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! Membership Merkle tree (BLAKE3, depth 32, sparse).
//!
//! Leaves are `BLAKE3(flatten(cm))` (validator-computed, public — no
//! circuit proofs anywhere: paths are checked against public data, and the
//! transfer ZK proofs bind `cm` through the transcript). Empty subtrees use
//! precomputed default hashes. The tree holds 32 B nodes in RAM
//! (2^32 capacity; validators persist backend-side — this struct is the
//! in-RAM working image).

use sq_pq::hash::hash;

use crate::TREE_DEPTH;

/// A Merkle inclusion path: 32 sibling hashes, leaf→root order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerklePath {
    /// Sibling per level (leaf level first).
    pub siblings: [[u8; 32]; TREE_DEPTH],
    /// `true` if the running hash is the LEFT child at that level.
    pub is_left: [bool; TREE_DEPTH],
}

/// Sparse depth-32 tree over 32 B leaves.
#[derive(Debug, Clone)]
pub struct MerkleTree {
    /// Default (empty-subtree) hash per level, level 0 = `hash([0; 32])`.
    defaults: [[u8; 32]; TREE_DEPTH],
    /// Stored nodes: `(level, index) → hash` for non-default nodes only.
    nodes: std::collections::HashMap<(usize, u64), [u8; 32]>,
    /// Next free leaf index.
    pub len: u64,
}

/// Pair hash (also used by the file-backed level store — identical math).
pub(crate) fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf: [u8; 64] = [0; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    hash(&buf)
}

/// Default (empty-subtree) hash for `level` (level 0 = `hash([0; 32])`).
#[must_use]
pub(crate) fn default_hash(level: usize) -> [u8; 32] {
    let mut h: [u8; 32] = hash(&[0; 32]);
    for _ in 0..level {
        h = hash_pair(&h, &h);
    }
    h
}

/// Genesis root (empty tree) — bit-identical to `MerkleTree::new().root()`.
#[must_use]
pub(crate) fn genesis_root() -> [u8; 32] {
    hash_pair(&default_hash(TREE_DEPTH - 1), &default_hash(TREE_DEPTH - 1))
}
impl MerkleTree {
    /// Empty tree (all-default hashes).
    #[must_use]
    pub fn new() -> Self {
        let mut defaults: [[u8; 32]; TREE_DEPTH] = [[0; 32]; TREE_DEPTH];
        defaults[0] = hash(&[0; 32]);
        for l in 1..TREE_DEPTH {
            defaults[l] = hash_pair(&defaults[l - 1], &defaults[l - 1]);
        }
        Self {
            defaults,
            nodes: std::collections::HashMap::new(),
            len: 0,
        }
    }

    /// Current root (stored on insert; all-default folding when empty).
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.nodes
            .get(&(TREE_DEPTH, 0))
            .copied()
            .unwrap_or_else(|| {
                hash_pair(
                    &self.defaults[TREE_DEPTH - 1],
                    &self.defaults[TREE_DEPTH - 1],
                )
            })
    }

    fn node(&self, level: usize, index: u64) -> [u8; 32] {
        if level == 0 {
            return self
                .nodes
                .get(&(0, index))
                .copied()
                .unwrap_or(self.defaults[0]);
        }
        if let Some(h) = self.nodes.get(&(level, index)) {
            return *h;
        }
        self.defaults[level]
    }

    /// Append a leaf; returns its index. Errors on overflow (2^32 leaves).
    ///
    /// # Errors
    /// * [`sq_pq::error::Error::InvalidParams`] if the tree is full.
    pub fn insert(&mut self, leaf: [u8; 32]) -> Result<u64, sq_pq::error::Error> {
        if self.len >= (1u64 << 32) {
            return Err(sq_pq::error::Error::InvalidParams);
        }
        let idx: u64 = self.len;
        self.len += 1;
        let mut h: [u8; 32] = leaf;
        let mut i: u64 = idx;
        self.nodes.insert((0, i), h);
        // Levels 1..=31; the root (level 32) is folded separately below
        // (`defaults` only spans levels 0..=31).
        for level in 1..TREE_DEPTH {
            let (l, r): ([u8; 32], [u8; 32]) = if i.is_multiple_of(2) {
                (h, self.node(level - 1, i + 1))
            } else {
                (self.node(level - 1, i - 1), h)
            };
            h = hash_pair(&l, &r);
            if h != self.defaults[level] {
                self.nodes.insert((level, i / 2), h);
            }
            i /= 2;
        }
        let root: [u8; 32] =
            hash_pair(&self.node(TREE_DEPTH - 1, 0), &self.node(TREE_DEPTH - 1, 1));
        self.nodes.insert((TREE_DEPTH, 0), root);
        Ok(idx)
    }

    /// Inclusion path for a stored leaf index.
    ///
    /// # Errors
    /// * [`sq_pq::error::Error::InvalidParams`] if `index >= len`.
    pub fn path(&self, index: u64) -> Result<MerklePath, sq_pq::error::Error> {
        if index >= self.len {
            return Err(sq_pq::error::Error::InvalidParams);
        }
        let mut siblings: [[u8; 32]; TREE_DEPTH] = [[0; 32]; TREE_DEPTH];
        let mut is_left: [bool; TREE_DEPTH] = [false; TREE_DEPTH];
        let mut i: u64 = index;
        for level in 0..TREE_DEPTH {
            if i.is_multiple_of(2) {
                siblings[level] = self.node(level, i + 1);
                is_left[level] = true;
            } else {
                siblings[level] = self.node(level, i - 1);
                is_left[level] = false;
            }
            i /= 2;
        }
        Ok(MerklePath { siblings, is_left })
    }
}

impl Default for MerkleTree {
    fn default() -> Self {
        Self::new()
    }
}

/// Verify `leaf` against `root` through `path`.
#[must_use]
pub fn verify_path(leaf: &[u8; 32], path: &MerklePath, root: &[u8; 32]) -> bool {
    let mut h: [u8; 32] = *leaf;
    for level in 0..TREE_DEPTH {
        h = if path.is_left[level] {
            hash_pair(&h, &path.siblings[level])
        } else {
            hash_pair(&path.siblings[level], &h)
        };
    }
    h == *root
}

/// Leaf encoding for a note commitment (validator-computed).
#[must_use]
pub fn note_leaf(cm_flat: &[u8]) -> [u8; 32] {
    hash(cm_flat)
}

#[cfg(test)]
mod tests {
    use super::{note_leaf, verify_path, MerkleTree};

    #[test]
    fn paths_verify_and_wrong_leaf_fails() {
        let mut t: MerkleTree = MerkleTree::new();
        let r0 = t.root();
        let mut idxs: Vec<u64> = Vec::new();
        for i in 0u8..8 {
            idxs.push(t.insert(note_leaf(&[i; 64])).expect("insert"));
        }
        let root = t.root();
        assert_ne!(r0, root);
        for (k, idx) in idxs.iter().enumerate() {
            let kb: u8 = u8::try_from(k).expect("small");
            let leaf: [u8; 32] = note_leaf(&[kb; 64]);
            let path = t.path(*idx).expect("path");
            assert!(verify_path(&leaf, &path, &root));
            assert!(!verify_path(&note_leaf(&[0xFF; 64]), &path, &root));
        }
        assert!(t.path(8).is_err());
    }

    #[test]
    fn odd_leaf_paths_verify() {
        // Odd-count trees exercise the default-sibling path on every level.
        let mut t: MerkleTree = MerkleTree::new();
        for i in 0u8..5 {
            t.insert(note_leaf(&[i; 32])).expect("insert");
        }
        let root = t.root();
        for idx in 0u8..5 {
            let leaf: [u8; 32] = note_leaf(&[idx; 32]);
            assert!(verify_path(
                &leaf,
                &t.path(u64::from(idx)).expect("path"),
                &root
            ));
        }
    }
}
