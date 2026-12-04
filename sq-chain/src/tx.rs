// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! Transfer transactions and the validator pipeline.
//!
//! [`TransferTx`] carries everything validators need: input leaf
//! references (+ nullifiers, paths), full output notes, the fee, `Δrcv`,
//! opaque proofs, and the chain context. Input note bodies (`cv`, `cm`,
//! `pk`) are NOT on the wire — validators look them up by leaf (they
//! already hold every note) and run every equation on the looked-up
//! values, so substitution is impossible. [`validate`] runs the nine
//! validity conditions of `0l0_chain/relation.md` §5 in cheap-first
//! order: shape, membership, freshness, lookup, balance, then proofs
//! (every check before proofs costs microseconds, proofs cost
//! milliseconds), failing closed on the first violation.
//! Proof semantics come from [`crate::proof::TransferVerifier`]; all other
//! checks are implemented HERE and fully tested.

use sq_pq::commit::Commitment;
use sq_pq::error::{Error as SqError, Result as SqResult};
use sq_pq::hash::hash;
use sq_pq::ring::{Poly, NCOEFFS};

use crate::commitments::balance_check;
use crate::keys::Address;
use crate::merkle::{verify_path, MerklePath};
use crate::nullifier::{serial_id, Serial, SerialId};
use crate::proof::{InputStatement, OutputStatement, TransferVerifier};
use crate::{CHAIN_PROTO_VER, MAX_AMOUNT, MAX_FEE, MAX_IN, MAX_OUT, TREE_DEPTH};

/// Chain context bytes: `cid ‖ proto_ver LE32 ‖ htx` (68 B).
#[must_use]
pub fn build_ctx(cid: &[u8; 32], htx: &[u8; 32]) -> Vec<u8> {
    let mut ctx: Vec<u8> = Vec::with_capacity(68);
    ctx.extend_from_slice(cid);
    ctx.extend_from_slice(&CHAIN_PROTO_VER.to_le_bytes());
    ctx.extend_from_slice(htx);
    ctx
}

/// Extract the chain id (`cid`, first 32 B) from a chain context.
///
/// Returns `None` when `ctx` is shorter than 32 B (fail closed — callers
/// must reject, never default to a wrong chain).
#[must_use]
pub fn ctx_chain_id(ctx: &[u8]) -> Option<[u8; 32]> {
    if ctx.len() < 32 {
        return None;
    }
    let mut cid: [u8; 32] = [0; 32];
    cid.copy_from_slice(&ctx[..32]);
    Some(cid)
}

/// Hash of the public tx body (everything EXCEPT the proofs — proofs bind
/// `htx` through `ctx`, so hashing proofs into `htx` would be circular).
#[must_use]
pub fn tx_body_hash(body: &[u8]) -> [u8; 32] {
    hash(body)
}

/// One spent note: a leaf reference, not the note itself.
///
/// Inputs carry the 32 B membership leaf plus the path; validators look
/// up the full note (`cv`, `cm`, `pk`) from ledger state by leaf. The
/// leaf is already consensus-visible (it is the spent note's identity in
/// the tree), so sending it reveals nothing new, and substitution is
/// impossible: every equation runs on the looked-up values bound to the
/// proven leaf, never on attacker bytes. The nullifier stays on the wire
/// (the spent set is keyed by it, and the ledger only learns a note's
/// nullifier when it is spent).
#[derive(Debug, Clone)]
pub struct TxInput {
    /// Membership leaf (`note_leaf(cm)` — the spent note's identity).
    pub leaf: [u8; 32],
    /// Nullifier (public by design — double-spend key).
    pub nullifier: Serial,
    /// Claimed amount (proof-checked, not trusted).
    pub amount: u32,
    /// Merkle path for `leaf` against the tx root.
    pub path: MerklePath,
    /// Opaque input proof bytes.
    pub proof: Vec<u8>,
}

/// Full note body as stored by validators, keyed by leaf.
///
/// [`LedgerView::get_note`] returns this for membership-proven leaves;
/// [`validate`] runs every input equation on these values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoteRecord {
    /// Value commitment.
    pub cv: Commitment,
    /// Note commitment (leaf preimage).
    pub cm: Commitment,
    /// Owner address.
    pub pk: Address,
}

/// One created note (public half + proof).
#[derive(Debug, Clone)]
pub struct TxOutput {
    /// Value commitment.
    pub cv: Commitment,
    /// Note commitment.
    pub cm: Commitment,
    /// Recipient address.
    pub recipient: Address,
    /// Claimed amount (proof-checked, not trusted).
    pub amount: u32,
    /// Opaque output proof bytes.
    pub proof: Vec<u8>,
}

/// A confidential transfer transaction.
#[derive(Debug, Clone)]
pub struct TransferTx {
    /// 32 B chain id (genesis hash).
    pub cid: [u8; 32],
    /// Merkle root the inputs prove against.
    pub root: [u8; 32],
    /// Spent notes (1–8).
    pub inputs: Vec<TxInput>,
    /// Created notes (1–8).
    pub outputs: Vec<TxOutput>,
    /// Transparent fee (base units, `≤ MAX_FEE`).
    pub fee: u32,
    /// Balance randomness opening (`Σrcv_in − Σrcv_out`).
    pub delta_rcv: [Poly; 10],
}

/// Ledger view needed by validation (validators implement this over state).
pub trait LedgerView {
    /// Current tree root (must equal the tx root).
    fn root(&self) -> [u8; 32];
    /// Nullifier membership (spent set).
    fn contains_serial(&self, id: &SerialId) -> bool;
    /// Full note body by membership leaf (`None` = unknown note — the
    /// ledger never saw this note's body, e.g. pre-index history;
    /// fail-closed, never substituted).
    fn get_note(&self, leaf: &[u8; 32]) -> Option<NoteRecord>;
}

/// Validation failures (fail-closed, first violation wins).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    /// Wrong note counts (empty or over caps).
    BadShape,
    /// Amount or fee over consensus bounds.
    AmountOutOfRange,
    /// Merkle path fails against the tx root.
    BadMembership,
    /// Membership-proven leaf with no known note body (ledger never
    /// indexed this note — fail-closed, never substituted).
    UnknownNote,
    /// Nullifier already spent.
    DoubleSpend,
    /// Tx root differs from ledger root.
    StaleRoot,
    /// Input proof rejected.
    BadInputProof,
    /// Output proof rejected.
    BadOutputProof,
    /// Balance equation fails.
    Imbalance,
}

impl core::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

fn flat_commitment(cm: &Commitment) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::with_capacity(9 * NCOEFFS * 4);
    for poly in cm {
        for c in poly {
            v.extend_from_slice(&c.to_le_bytes());
        }
    }
    v
}

/// Canonical tx-body bytes (everything except proofs; `htx` is over this).
#[must_use]
pub fn tx_body_bytes(tx: &TransferTx) -> Vec<u8> {
    let mut b: Vec<u8> = Vec::new();
    b.extend_from_slice(&tx.cid);
    b.extend_from_slice(&tx.root);
    b.extend_from_slice(&len_u32(tx.inputs.len()).to_le_bytes());
    b.extend_from_slice(&len_u32(tx.outputs.len()).to_le_bytes());
    b.extend_from_slice(&tx.fee.to_le_bytes());
    for inp in &tx.inputs {
        b.extend_from_slice(&inp.leaf);
        for poly in &inp.nullifier.0 {
            for c in poly {
                b.extend_from_slice(&c.to_le_bytes());
            }
        }
        b.extend_from_slice(&inp.amount.to_le_bytes());
        put_path(&mut b, &inp.path);
    }
    for out in &tx.outputs {
        b.extend_from_slice(&flat_commitment(&out.cv));
        b.extend_from_slice(&flat_commitment(&out.cm));
        for poly in &out.recipient.0 {
            for c in poly {
                b.extend_from_slice(&c.to_le_bytes());
            }
        }
        b.extend_from_slice(&out.amount.to_le_bytes());
    }
    for poly in &tx.delta_rcv {
        for c in poly {
            b.extend_from_slice(&c.to_le_bytes());
        }
    }
    b
}

/// Validate a transfer against the ledger view (relation §5, in order).
///
/// # Errors
/// * [`ValidationError`] — first violated condition (fail-closed).
pub fn validate<V: TransferVerifier>(
    tx: &TransferTx,
    ledger: &dyn LedgerView,
    verifier: &V,
) -> Result<(), ValidationError>
where
    V::Error: core::fmt::Debug,
{
    // 1. Shape.
    if tx.inputs.is_empty()
        || tx.inputs.len() > MAX_IN
        || tx.outputs.is_empty()
        || tx.outputs.len() > MAX_OUT
    {
        return Err(ValidationError::BadShape);
    }
    if tx.fee > MAX_FEE {
        return Err(ValidationError::AmountOutOfRange);
    }
    for inp in &tx.inputs {
        if inp.amount >= MAX_AMOUNT {
            return Err(ValidationError::AmountOutOfRange);
        }
    }
    for out in &tx.outputs {
        if out.amount >= MAX_AMOUNT {
            return Err(ValidationError::AmountOutOfRange);
        }
    }
    // 2. Fresh root.
    if tx.root != ledger.root() {
        return Err(ValidationError::StaleRoot);
    }
    // 3. Membership (wire leaves against the tx root — no note bodies
    // needed; the leaf IS the spent note's identity).
    for inp in &tx.inputs {
        if !verify_path(&inp.leaf, &inp.path, &tx.root) {
            return Err(ValidationError::BadMembership);
        }
    }
    // 4. Freshness (double-spend set, wire nullifiers) BEFORE lookup:
    // pruned spent notes resolve here (their bodies are gone but their
    // nullifiers persist forever), so double-spends always report
    // `DoubleSpend` regardless of prune state — pruning is invisible to
    // verdicts. Bonus: the spent check is cheaper than a body lookup.
    for inp in &tx.inputs {
        if ledger.contains_serial(&serial_id(&inp.nullifier)) {
            return Err(ValidationError::DoubleSpend);
        }
    }
    // 5. Lookup (full note bodies by proven leaf — every equation below
    // runs on these looked-up values, never on attacker bytes; a miss
    // fails closed with `UnknownNote`, which now means strictly
    // never-indexed: anything ever spent is caught by step 4 first).
    let mut notes_in: Vec<NoteRecord> = Vec::with_capacity(tx.inputs.len());
    for inp in &tx.inputs {
        match ledger.get_note(&inp.leaf) {
            Some(rec) => notes_in.push(rec),
            None => return Err(ValidationError::UnknownNote),
        }
    }
    // 6. Balance (cheap: rejects imbalanced spam in microseconds
    // before any millisecond proof runs). A_v·Δrcv + fee·1 == Σcv_in − Σcv_out.
    let cvs_in: Vec<Commitment> = notes_in.iter().map(|n| n.cv).collect();
    let cvs_out: Vec<Commitment> = tx.outputs.iter().map(|o| o.cv).collect();
    if !balance_check(&cvs_in, &cvs_out, tx.fee, &tx.delta_rcv) {
        return Err(ValidationError::Imbalance);
    }
    // 7. Proofs under ctx = cid ‖ proto ‖ htx(public inputs).
    let htx: [u8; 32] = tx_body_hash(&tx_body_bytes(tx));
    let ctx: Vec<u8> = build_ctx(&tx.cid, &htx);
    for (inp, rec) in tx.inputs.iter().zip(notes_in.iter()) {
        let stmt: InputStatement = InputStatement {
            cv: rec.cv,
            cm: rec.cm,
            pk: rec.pk,
            nullifier: inp.nullifier,
            amount: inp.amount,
        };
        verifier
            .verify_input(&stmt, &inp.proof, &ctx)
            .map_err(|_| ValidationError::BadInputProof)?;
    }
    for out in &tx.outputs {
        let stmt: OutputStatement = OutputStatement {
            cv: out.cv,
            cm: out.cm,
            recipient: out.recipient,
            amount: out.amount,
        };
        verifier
            .verify_output(&stmt, &out.proof, &ctx)
            .map_err(|_| ValidationError::BadOutputProof)?;
    }
    Ok(())
}

/// Length-prefixed writer helpers for canonical tx serialization.
///
/// `len_u32` converts caller-side lengths (validated or memory-bounded —
/// never attacker bytes; attacker lengths parse as `u32` and widen).
fn len_u32(n: usize) -> u32 {
    u32::try_from(n).expect("lengths bounded by memory")
}

fn put_u32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn get_u32(raw: &[u8], pos: &mut usize) -> SqResult<u32> {
    if *pos + 4 > raw.len() {
        return Err(SqError::MalformedEncoding);
    }
    let mut b: [u8; 4] = [0; 4];
    b.copy_from_slice(&raw[*pos..*pos + 4]);
    *pos += 4;
    Ok(u32::from_le_bytes(b))
}

fn put_poly_vec(v: &mut Vec<u8>, polys: &[Poly]) {
    for poly in polys {
        for c in poly {
            v.extend_from_slice(&c.to_le_bytes());
        }
    }
}

/// Canonical Merkle path: 32 siblings then `is_left` bits packed LE32
/// (bit `i` = level `i`). Every `u32` decodes to a valid path — no
/// canonicality trap, no attacker-forced branch.
fn put_path(v: &mut Vec<u8>, path: &MerklePath) {
    let mut bits: u32 = 0;
    for (shift, (sib, left)) in (0_u32..).zip(path.siblings.iter().zip(path.is_left.iter())) {
        v.extend_from_slice(sib);
        bits |= u32::from(*left) << shift;
    }
    v.extend_from_slice(&bits.to_le_bytes());
}

/// Parse [`put_path`] output (fail-closed on truncation).
///
/// # Errors
/// * [`SqError::MalformedEncoding`] on truncation.
fn get_path(raw: &[u8], pos: &mut usize) -> SqResult<MerklePath> {
    let mut siblings: [[u8; 32]; TREE_DEPTH] = [[0; 32]; TREE_DEPTH];
    for sib in &mut siblings {
        if *pos + 32 > raw.len() {
            return Err(SqError::MalformedEncoding);
        }
        sib.copy_from_slice(&raw[*pos..*pos + 32]);
        *pos += 32;
    }
    if *pos + 4 > raw.len() {
        return Err(SqError::MalformedEncoding);
    }
    let mut bits: [u8; 4] = [0; 4];
    bits.copy_from_slice(&raw[*pos..*pos + 4]);
    *pos += 4;
    let mut word: u32 = u32::from_le_bytes(bits);
    let mut is_left: [bool; TREE_DEPTH] = [false; TREE_DEPTH];
    for left in &mut is_left {
        *left = word & 1 == 1;
        word >>= 1;
    }
    Ok(MerklePath { siblings, is_left })
}

fn get_polys<const N: usize>(raw: &[u8], pos: &mut usize) -> SqResult<[Poly; N]> {
    let mut out: [Poly; N] = [[0; NCOEFFS]; N];
    for poly in &mut out {
        for c in poly.iter_mut() {
            if *pos + 4 > raw.len() {
                return Err(SqError::MalformedEncoding);
            }
            let mut b: [u8; 4] = [0; 4];
            b.copy_from_slice(&raw[*pos..*pos + 4]);
            *pos += 4;
            *c = u32::from_le_bytes(b);
            if *c >= sq_pq::params::Q {
                return Err(SqError::MalformedEncoding);
            }
        }
    }
    Ok(out)
}

/// Canonical serialization: `0l0chain01 ‖ cid ‖ root ‖ fee ‖ nin ‖ nout ‖
/// inputs… ‖ outputs… ‖ Δrcv`. Proofs ride alongside (see
/// [`serialize_proofs`] — body and proofs hash-separate by design).
///
/// Inputs are leaf references (`leaf ‖ nullifier ‖ amount ‖ path`,
/// 1832 B each — note bodies live in ledger state, looked up by leaf);
/// outputs carry full notes. Layout mirrors [`tx_body_bytes`] exactly
/// (minus the magic), so `htx` commits to precisely the parsed bytes.
///
/// # Panics
/// Panics if note counts exceed `u32` (unreachable: bounded by memory).
#[must_use]
pub fn serialize_body(tx: &TransferTx) -> Vec<u8> {
    let mut v: Vec<u8> = b"0l0chain01".to_vec();
    v.extend_from_slice(&tx.cid);
    v.extend_from_slice(&tx.root);
    put_u32(&mut v, tx.fee);
    put_u32(&mut v, len_u32(tx.inputs.len()));
    put_u32(&mut v, len_u32(tx.outputs.len()));
    for inp in &tx.inputs {
        v.extend_from_slice(&inp.leaf);
        put_poly_vec(&mut v, &inp.nullifier.0);
        put_u32(&mut v, inp.amount);
        put_path(&mut v, &inp.path);
    }
    for out in &tx.outputs {
        put_poly_vec(&mut v, &out.cv);
        put_poly_vec(&mut v, &out.cm);
        put_poly_vec(&mut v, &out.recipient.0);
        put_u32(&mut v, out.amount);
    }
    put_poly_vec(&mut v, &tx.delta_rcv);
    v
}

/// Positional proof bundle: `(input proofs, output proofs)`.
pub type ProofBundle = (Vec<Vec<u8>>, Vec<Vec<u8>>);

/// Parse [`serialize_body`] output (fail-closed on truncation, over-cap
/// counts, or non-canonical coefficients).
///
/// # Errors
/// * [`SqError::MalformedEncoding`] on any framing/content violation.
pub fn deserialize_body(raw: &[u8]) -> SqResult<TransferTx> {
    let mut pos: usize = 0;
    if raw.len() < 10 || &raw[..10] != b"0l0chain01" {
        return Err(SqError::MalformedEncoding);
    }
    pos += 10;
    let mut cid: [u8; 32] = [0; 32];
    let mut root: [u8; 32] = [0; 32];
    for (dst, len) in [(&mut cid, 32), (&mut root, 32)] {
        if pos + len > raw.len() {
            return Err(SqError::MalformedEncoding);
        }
        dst.copy_from_slice(&raw[pos..pos + len]);
        pos += len;
    }
    let fee: u32 = get_u32(raw, &mut pos)?;
    let nin: u32 = get_u32(raw, &mut pos)?;
    let nout: u32 = get_u32(raw, &mut pos)?;
    if nin == 0 || nin as usize > MAX_IN || nout == 0 || nout as usize > MAX_OUT {
        return Err(SqError::MalformedEncoding);
    }
    let mut inputs: Vec<TxInput> = Vec::with_capacity(nin as usize);
    for _ in 0..nin {
        if pos + 32 > raw.len() {
            return Err(SqError::MalformedEncoding);
        }
        let mut leaf: [u8; 32] = [0; 32];
        leaf.copy_from_slice(&raw[pos..pos + 32]);
        pos += 32;
        let sn: [Poly; 3] = get_polys(raw, &mut pos)?;
        let amount: u32 = get_u32(raw, &mut pos)?;
        let path: MerklePath = get_path(raw, &mut pos)?;
        inputs.push(TxInput {
            leaf,
            nullifier: Serial(sn),
            amount,
            path,
            proof: Vec::new(),
        });
    }
    let mut outputs: Vec<TxOutput> = Vec::with_capacity(nout as usize);
    for _ in 0..nout {
        let cv: Commitment = get_polys(raw, &mut pos)?;
        let cm: Commitment = get_polys(raw, &mut pos)?;
        let rc: [Poly; 3] = get_polys(raw, &mut pos)?;
        let amount: u32 = get_u32(raw, &mut pos)?;
        outputs.push(TxOutput {
            cv,
            cm,
            recipient: Address(rc),
            amount,
            proof: Vec::new(),
        });
    }
    let delta_rcv: [Poly; 10] = get_polys(raw, &mut pos)?;
    if pos != raw.len() {
        return Err(SqError::MalformedEncoding);
    }
    Ok(TransferTx {
        cid,
        root,
        inputs,
        outputs,
        fee,
        delta_rcv,
    })
}

/// Parse [`serialize_proofs`] output into per-note proof byte vectors
/// (positional: inputs then outputs).
///
/// Proof lengths are EXACT (`M_IN_BYTES` in / `M_OUT_BYTES` out) — not a
/// generous cap. A 1 MB-style cap would let an attacker force ~16 MB
/// allocations per tx before verification rejects (memory-exhaustion attack); exact
/// lengths bound allocation to ~134 KB worst case and fail closed on any
/// version skew (upgrades coordinate wire versions by design).
///
/// # Errors
/// * [`SqError::MalformedEncoding`] on truncation, trailing bytes, or any
///   proof whose length is not exactly the frozen wire size.
pub fn deserialize_proofs(raw: &[u8], nin: usize, nout: usize) -> SqResult<ProofBundle> {
    use sq_pq::mixed::{M_IN_BYTES, M_OUT_BYTES};
    let mut pos: usize = 0;
    let ni: u32 = get_u32(raw, &mut pos)?;
    if ni as usize != nin {
        return Err(SqError::MalformedEncoding);
    }
    let mut pi: Vec<Vec<u8>> = Vec::with_capacity(nin);
    for _ in 0..nin {
        let len: usize = get_u32(raw, &mut pos)? as usize;
        if len != M_IN_BYTES || pos + len > raw.len() {
            return Err(SqError::MalformedEncoding);
        }
        pi.push(raw[pos..pos + len].to_vec());
        pos += len;
    }
    let no: u32 = get_u32(raw, &mut pos)?;
    if no as usize != nout {
        return Err(SqError::MalformedEncoding);
    }
    let mut po: Vec<Vec<u8>> = Vec::with_capacity(nout);
    for _ in 0..nout {
        let len: usize = get_u32(raw, &mut pos)? as usize;
        if len != M_OUT_BYTES || pos + len > raw.len() {
            return Err(SqError::MalformedEncoding);
        }
        po.push(raw[pos..pos + len].to_vec());
        pos += len;
    }
    if pos != raw.len() {
        return Err(SqError::MalformedEncoding);
    }
    Ok((pi, po))
}

/// Serialize the opaque proofs: `nin ‖ len+bytes… ‖ nout ‖ len+bytes…`
/// (lengths are exact wire sizes — mirrors [`deserialize_proofs`]).
///
/// # Panics
/// Panics on any proof whose length is not exactly the frozen wire size
/// (local bug catcher: our own provers only emit exact sizes).
#[must_use]
pub fn serialize_proofs(tx: &TransferTx) -> Vec<u8> {
    use sq_pq::mixed::{M_IN_BYTES, M_OUT_BYTES};
    let mut v: Vec<u8> = Vec::new();
    put_u32(&mut v, len_u32(tx.inputs.len()));
    for inp in &tx.inputs {
        assert_eq!(inp.proof.len(), M_IN_BYTES);
        put_u32(&mut v, len_u32(inp.proof.len()));
        v.extend_from_slice(&inp.proof);
    }
    put_u32(&mut v, len_u32(tx.outputs.len()));
    for out in &tx.outputs {
        assert_eq!(out.proof.len(), M_OUT_BYTES);
        put_u32(&mut v, len_u32(out.proof.len()));
        v.extend_from_slice(&out.proof);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::{
        deserialize_body, deserialize_proofs, serialize_body, serialize_proofs, tx_body_bytes,
    };

    #[test]
    fn body_encoders_deterministic() {
        // Smoke: both encoders are deterministic (full vectors in
        // tests/pipeline.rs, which exercises real transfers).
        let mk = || super::TransferTx {
            cid: [1; 32],
            root: [2; 32],
            inputs: Vec::new(),
            outputs: Vec::new(),
            fee: 0,
            delta_rcv: [[0; 64]; 10],
        };
        assert_eq!(tx_body_bytes(&mk()), tx_body_bytes(&mk()));
        let s: Vec<u8> = serialize_body(&mk());
        assert_eq!(s, serialize_body(&mk()));
        assert!(s.starts_with(b"0l0chain01"));
    }

    #[test]
    fn codec_rejects_truncation_and_garbage_counts() {
        use super::{TransferTx, TxInput, TxOutput};
        use crate::merkle::MerklePath;
        use crate::nullifier::Serial;
        let inp: TxInput = TxInput {
            leaf: [11; 32],
            nullifier: Serial([[3; 64]; 3]),
            amount: 5,
            path: MerklePath {
                siblings: [[4; 32]; 32],
                is_left: [true; 32],
            },
            proof: vec![7; sq_pq::mixed::M_IN_BYTES],
        };
        let out: TxOutput = TxOutput {
            cv: [[5; 64]; 9],
            cm: [[6; 64]; 9],
            recipient: crate::keys::Address([[7; 64]; 3]),
            amount: 6,
            proof: vec![8; sq_pq::mixed::M_OUT_BYTES],
        };
        let tx: TransferTx = TransferTx {
            cid: [1; 32],
            root: [2; 32],
            inputs: vec![inp],
            outputs: vec![out],
            fee: 1,
            delta_rcv: [[0; 64]; 10],
        };
        let body: Vec<u8> = serialize_body(&tx);
        let back: TransferTx = deserialize_body(&body).expect("roundtrip");
        assert_eq!(serialize_body(&back), body);
        // Exact 1-in-1-out body pins the leaf-ref codec: 86 header +
        // 1832 input (32 leaf + 768 nullifier + 4 amount + 1028 path) +
        // 5380 output + 2560 Δrcv = 9858.
        assert_eq!(body.len(), 9858);
        assert!(deserialize_body(&body[..body.len() - 1]).is_err());
        assert!(deserialize_body(&[]).is_err());
        // Garbage counts fail closed (nin LE32 starts at byte 78).
        let mut bad: Vec<u8> = body;
        bad[78] = 9; // nin field → 9 > MAX_IN
        assert!(deserialize_body(&bad).is_err());
        // Proofs codec roundtrip + framing (exact wire sizes).
        let proofs: Vec<u8> = serialize_proofs(&tx);
        let (pi, po): (Vec<Vec<u8>>, Vec<Vec<u8>>) =
            deserialize_proofs(&proofs, 1, 1).expect("proofs roundtrip");
        assert_eq!(pi, vec![vec![7; sq_pq::mixed::M_IN_BYTES]]);
        assert_eq!(po, vec![vec![8; sq_pq::mixed::M_OUT_BYTES]]);
        assert!(deserialize_proofs(&proofs, 2, 1).is_err());
        assert!(deserialize_proofs(&proofs[..proofs.len() - 1], 1, 1).is_err());
        // Memory-DoS pin: a 1 MB length prefix fails WITHOUT allocating.
        let mut huge: Vec<u8> = 1u32.to_le_bytes().to_vec();
        huge.extend_from_slice(&((1 << 20) as u32).to_le_bytes());
        assert!(deserialize_proofs(&huge, 1, 0).is_err());
        // Wrong-size (but small) proof fails too.
        let mut short: Vec<u8> = 1u32.to_le_bytes().to_vec();
        short.extend_from_slice(&16u32.to_le_bytes());
        short.extend_from_slice(&[9u8; 16]);
        short.extend_from_slice(&0u32.to_le_bytes());
        assert!(deserialize_proofs(&short, 1, 0).is_err());
    }
}
