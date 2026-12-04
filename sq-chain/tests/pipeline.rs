// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! Full transfer-pipeline tests with a TESTS-ONLY oracle prover.
//!
//! The oracle serializes opening bundles as "proof" bytes and verifies by
//! recomputation against the statements — it checks the VALIDATOR PIPELINE
//! (shape, membership, freshness, statement wiring, balance), NOT privacy:
//! bundles carry secrets in clear and MUST NEVER ship. The real `R_mixed`
//! prover/verifier will implement the same `TransferProver`/
//! `TransferVerifier` traits without changing consensus code.

#![allow(clippy::missing_panics_doc)]

use sq_chain::commitments::{
    balance_check, commit_note, commit_value, decompose_amount, sample_note_rand,
};
use sq_chain::keys::{address_of, Address, SpendKey};
use sq_chain::merkle::{note_leaf, verify_path, MerkleTree};
use sq_chain::nullifier::{nullifier, serial_id, Serial, SerialId};
use sq_chain::proof::{
    InputRandomness, InputStatement, OutputRandomness, OutputStatement, TransferProver,
    TransferVerifier,
};
use sq_chain::v8_tx::{
    build_ctx, ctx_chain_id, tx_body_bytes, tx_body_hash, validate, LedgerView, NoteRecord,
    TransferTx, TxInput, TxOutput, ValidationError,
};
use sq_chain::v8_wallet::Wallet;
use sq_chain::{MAX_AMOUNT, MAX_IN};
use sq_pq::commit::Commitment;
use sq_pq::ring::{Poly, NCOEFFS};

// Ternary test randomness: norm-checked balance requires short
// openings (wide randomness no longer validates — the oracle checks
// openings by recomputation, unaffected by width).
fn test_rand(tag: u8) -> [Poly; 10] {
    let mut seed: [u8; 32] = [tag; 32];
    seed[31] = tag ^ 0x5A;
    sample_note_rand(&seed)
}

fn flat_cm(cm: &Commitment) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    for poly in cm {
        for c in poly {
            v.extend_from_slice(&c.to_le_bytes());
        }
    }
    v
}

// ---------------------------------------------------------------- oracle

#[derive(Debug)]
struct OracleError;

#[derive(Debug, Default)]
struct Oracle;

fn put_polys(v: &mut Vec<u8>, ps: &[Poly]) {
    for poly in ps {
        for c in poly {
            v.extend_from_slice(&c.to_le_bytes());
        }
    }
}

impl TransferProver for Oracle {
    type Error = OracleError;
    fn prove_input(
        &self,
        stmt: &InputStatement,
        sk: &SpendKey,
        r: &InputRandomness,
        ctx: &[u8],
    ) -> Result<Vec<u8>, OracleError> {
        // Oracle bundle (TESTS ONLY — secrets in clear, see module docs).
        // Mirrors production: chain-bound serials from the ctx chain id.
        let cid: [u8; 32] = ctx_chain_id(ctx).ok_or(OracleError)?;
        let pk: Address = address_of(sk).map_err(|_| OracleError)?;
        let n: Serial = nullifier(sk, &cid).map_err(|_| OracleError)?;
        assert_eq!(pk, stmt.pk);
        assert_eq!(
            commit_value(stmt.amount, &r.rcv).map_err(|_| OracleError)?,
            stmt.cv
        );
        assert_eq!(
            commit_note(stmt.amount, &pk, &r.rhom).map_err(|_| OracleError)?,
            stmt.cm
        );
        assert_eq!(n, stmt.nullifier);
        assert_eq!(
            decompose_amount(stmt.amount).map_err(|_| OracleError)?,
            r.bits
        );
        let mut v: Vec<u8> = vec![0x0B];
        v.extend_from_slice(&stmt.amount.to_le_bytes());
        put_polys(&mut v, &r.rcv);
        for b in &r.bits {
            v.extend_from_slice(&b.to_le_bytes());
        }
        put_polys(&mut v, &r.rhom);
        put_polys(&mut v, &sk.0);
        Ok(v)
    }
    fn prove_output(
        &self,
        stmt: &OutputStatement,
        r: &OutputRandomness,
        _ctx: &[u8],
    ) -> Result<Vec<u8>, OracleError> {
        assert_eq!(
            commit_value(stmt.amount, &r.rcv).map_err(|_| OracleError)?,
            stmt.cv
        );
        assert_eq!(
            commit_note(stmt.amount, &stmt.recipient, &r.rhom).map_err(|_| OracleError)?,
            stmt.cm
        );
        assert_eq!(
            decompose_amount(stmt.amount).map_err(|_| OracleError)?,
            r.bits
        );
        let mut v: Vec<u8> = vec![0x0C];
        v.extend_from_slice(&stmt.amount.to_le_bytes());
        put_polys(&mut v, &r.rcv);
        for b in &r.bits {
            v.extend_from_slice(&b.to_le_bytes());
        }
        put_polys(&mut v, &r.rhom);
        Ok(v)
    }
}

fn read_u32(raw: &[u8], pos: &mut usize) -> Result<u32, OracleError> {
    if *pos + 4 > raw.len() {
        return Err(OracleError);
    }
    let mut b: [u8; 4] = [0; 4];
    b.copy_from_slice(&raw[*pos..*pos + 4]);
    *pos += 4;
    Ok(u32::from_le_bytes(b))
}

fn read_polys<const N: usize>(raw: &[u8], pos: &mut usize) -> Result<[Poly; N], OracleError> {
    let mut out: [Poly; N] = [[0; NCOEFFS]; N];
    for poly in &mut out {
        for c in poly.iter_mut() {
            if *pos + 4 > raw.len() {
                return Err(OracleError);
            }
            let mut b: [u8; 4] = [0; 4];
            b.copy_from_slice(&raw[*pos..*pos + 4]);
            *pos += 4;
            *c = u32::from_le_bytes(b);
        }
    }
    Ok(out)
}

fn read_bits(raw: &[u8], pos: &mut usize) -> Result<[u32; 64], OracleError> {
    let mut out: [u32; 64] = [0; 64];
    for b in &mut out {
        *b = read_u32(raw, pos)?;
    }
    Ok(out)
}

impl TransferVerifier for Oracle {
    type Error = OracleError;
    fn verify_input(
        &self,
        stmt: &InputStatement,
        proof: &[u8],
        ctx: &[u8],
    ) -> Result<(), OracleError> {
        let cid: [u8; 32] = ctx_chain_id(ctx).ok_or(OracleError)?;
        let mut pos: usize = 0;
        if proof.first() != Some(&0x0B) {
            return Err(OracleError);
        }
        pos += 1;
        let a: u32 = read_u32(proof, &mut pos)?;
        if a != stmt.amount || a >= MAX_AMOUNT {
            return Err(OracleError);
        }
        let rcv: [Poly; 10] = read_polys(proof, &mut pos)?;
        let bits: [u32; 64] = read_bits(proof, &mut pos)?;
        let rhom: [Poly; 10] = read_polys(proof, &mut pos)?;
        let skraw: [Poly; 4] = read_polys(proof, &mut pos)?;
        if pos != proof.len() {
            return Err(OracleError);
        }
        if decompose_amount(a).map_err(|_| OracleError)? != bits {
            return Err(OracleError);
        }
        let sk: SpendKey = SpendKey(skraw);
        let pk: Address = address_of(&sk).map_err(|_| OracleError)?;
        if commit_value(a, &rcv).map_err(|_| OracleError)? != stmt.cv {
            return Err(OracleError);
        }
        if commit_note(a, &pk, &rhom).map_err(|_| OracleError)? != stmt.cm {
            return Err(OracleError);
        }
        if nullifier(&sk, &cid).map_err(|_| OracleError)? != stmt.nullifier {
            return Err(OracleError);
        }
        Ok(())
    }
    fn verify_output(
        &self,
        stmt: &OutputStatement,
        proof: &[u8],
        _ctx: &[u8],
    ) -> Result<(), OracleError> {
        let mut pos: usize = 0;
        if proof.first() != Some(&0x0C) {
            return Err(OracleError);
        }
        pos += 1;
        let a: u32 = read_u32(proof, &mut pos)?;
        if a != stmt.amount || a >= MAX_AMOUNT {
            return Err(OracleError);
        }
        let rcv: [Poly; 10] = read_polys(proof, &mut pos)?;
        let bits: [u32; 64] = read_bits(proof, &mut pos)?;
        let rhom: [Poly; 10] = read_polys(proof, &mut pos)?;
        if pos != proof.len() {
            return Err(OracleError);
        }
        if decompose_amount(a).map_err(|_| OracleError)? != bits {
            return Err(OracleError);
        }
        if commit_value(a, &rcv).map_err(|_| OracleError)? != stmt.cv {
            return Err(OracleError);
        }
        if commit_note(a, &stmt.recipient, &rhom).map_err(|_| OracleError)? != stmt.cm {
            return Err(OracleError);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- ledger

#[derive(Default)]
struct TestLedger {
    tree: MerkleTree,
    notes: std::collections::HashMap<[u8; 32], NoteRecord>,
    spent: std::collections::HashSet<SerialId>,
}

impl LedgerView for TestLedger {
    fn root(&self) -> [u8; 32] {
        self.tree.root()
    }
    fn contains_serial(&self, id: &SerialId) -> bool {
        self.spent.contains(id)
    }
    fn get_note(&self, leaf: &[u8; 32]) -> Option<NoteRecord> {
        self.notes.get(leaf).copied()
    }
}

impl TestLedger {
    fn add_note(&mut self, leaf: [u8; 32], cv: &Commitment, cm: &Commitment, pk: &Address) {
        self.notes.insert(
            leaf,
            NoteRecord {
                cv: *cv,
                cm: *cm,
                pk: *pk,
            },
        );
    }
}

// ---------------------------------------------------------------- scenario

struct Note {
    amount: u32,
    rcv: [Poly; 10],
    bits: [u32; 64],
    rhom: [Poly; 10],
    cv: Commitment,
    cm: Commitment,
}

fn make_note(amount: u32, pk: &Address, tag: u8) -> Note {
    let rcv: [Poly; 10] = test_rand(tag);
    let rhom: [Poly; 10] = test_rand(tag + 100);
    let bits: [u32; 64] = decompose_amount(amount).expect("valid amount");
    let cv: Commitment = commit_value(amount, &rcv).expect("cv");
    let cm: Commitment = commit_note(amount, pk, &rhom).expect("cm");
    Note {
        amount,
        rcv,
        bits,
        rhom,
        cv,
        cm,
    }
}

struct Funded {
    wallet: Wallet,
    alice_key: SpendKey,
    alice_addr: Address,
    bob_addr: Address,
    fund: Note,
    fund_path: sq_chain::merkle::MerklePath,
    ledger: TestLedger,
}

fn setup_funded() -> Funded {
    let mut wallet: Wallet = Wallet::new();
    let alice_idx: usize = wallet.receive(&[0xA1; 32]);
    let bob_idx: usize = wallet.receive(&[0xB0; 32]);
    let bob_addr: Address = wallet.address(bob_idx).expect("bob");
    let alice_key: SpendKey = wallet.spend_key(alice_idx).expect("spend");
    let alice_addr: Address = address_of(&alice_key).expect("alice addr");

    // Fund Alice with a 100-note (genesis-style: tree starts with it).
    let fund: Note = make_note(100, &alice_addr, 11);
    let mut ledger: TestLedger = TestLedger::default();
    let fund_leaf: [u8; 32] = note_leaf(&flat_cm(&fund.cm));
    let fund_idx: u64 = ledger.tree.insert(fund_leaf).expect("insert");
    ledger.add_note(fund_leaf, &fund.cv, &fund.cm, &alice_addr);
    let fund_path = ledger.tree.path(fund_idx).expect("path");
    assert!(verify_path(
        &note_leaf(&flat_cm(&fund.cm)),
        &fund_path,
        &ledger.root()
    ));
    Funded {
        wallet,
        alice_key,
        alice_addr,
        bob_addr,
        fund,
        fund_path,
        ledger,
    }
}

/// Δrcv = `base − Σ rest` over `R_q` (balance opening for the tx).
fn diff_rand(base: &[Poly; 10], rest: &[&[Poly; 10]]) -> [Poly; 10] {
    let q: u32 = sq_pq::params::Q;
    let mut delta: [Poly; 10] = *base;
    for src in rest {
        for (dst, s2) in delta.iter_mut().zip(src.iter()) {
            for (x, y) in dst.iter_mut().zip(s2.iter()) {
                *x = (*x + q - *y) % q;
            }
        }
    }
    delta
}

fn build_valid_tx() -> (TransferTx, TestLedger, Wallet) {
    let Funded {
        wallet,
        alice_key,
        alice_addr,
        bob_addr,
        fund,
        fund_path,
        ledger,
    } = setup_funded();

    // Alice spends 100 → Bob 70 + change 25 + fee 5.
    let out1: Note = make_note(70, &bob_addr, 21);
    let out2: Note = make_note(25, &alice_addr, 22);
    let oracle: Oracle = Oracle;
    let cid: [u8; 32] = [0xC0; 32];
    let delta = diff_rand(&fund.rcv, &[&out1.rcv, &out2.rcv]);
    assert!(balance_check(&[fund.cv], &[out1.cv, out2.cv], 5, &delta));

    let in_stmt: InputStatement = InputStatement {
        cv: fund.cv,
        cm: fund.cm,
        pk: alice_addr,
        nullifier: nullifier(&alice_key, &cid).expect("serial"),
        amount: fund.amount,
    };
    let in_rand: InputRandomness = InputRandomness {
        rcv: fund.rcv,
        bits: fund.bits,
        rhom: fund.rhom,
    };
    let o1_stmt: OutputStatement = OutputStatement {
        cv: out1.cv,
        cm: out1.cm,
        recipient: bob_addr,
        amount: out1.amount,
    };
    let o2_stmt: OutputStatement = OutputStatement {
        cv: out2.cv,
        cm: out2.cm,
        recipient: alice_addr,
        amount: out2.amount,
    };
    // ctx needs htx needs body needs proofs — two-pass assembly: proofs
    // first with provisional ctx, then final ctx, re-prove (oracle is
    // deterministic; real provers re-run with final ctx — same flow).
    let mut tx: TransferTx = TransferTx {
        cid,
        root: ledger.root(),
        inputs: vec![TxInput {
            leaf: note_leaf(&flat_cm(&fund.cm)),
            nullifier: in_stmt.nullifier,
            amount: fund.amount,
            path: fund_path,
            proof: Vec::new(),
        }],
        outputs: vec![
            TxOutput {
                cv: out1.cv,
                cm: out1.cm,
                recipient: bob_addr,
                amount: out1.amount,
                proof: Vec::new(),
            },
            TxOutput {
                cv: out2.cv,
                cm: out2.cm,
                recipient: alice_addr,
                amount: out2.amount,
                proof: Vec::new(),
            },
        ],
        fee: 5,
        delta_rcv: delta,
    };
    let htx: [u8; 32] = tx_body_hash(&tx_body_bytes(&tx));
    let ctx: Vec<u8> = build_ctx(&cid, &htx);
    tx.inputs[0].proof = oracle
        .prove_input(&in_stmt, &alice_key, &in_rand, &ctx)
        .expect("oracle input");
    tx.outputs[0].proof = oracle
        .prove_output(
            &o1_stmt,
            &OutputRandomness {
                rcv: out1.rcv,
                bits: out1.bits,
                rhom: out1.rhom,
            },
            &ctx,
        )
        .expect("oracle o1");
    tx.outputs[1].proof = oracle
        .prove_output(
            &o2_stmt,
            &OutputRandomness {
                rcv: out2.rcv,
                bits: out2.bits,
                rhom: out2.rhom,
            },
            &ctx,
        )
        .expect("oracle o2");
    (tx, ledger, wallet)
}

#[test]
fn valid_transfer_accepts() {
    let (tx, ledger, _): (TransferTx, TestLedger, Wallet) = build_valid_tx();
    validate(&tx, &ledger, &Oracle).expect("valid tx validates");
    assert!(tx.inputs.len() <= MAX_IN);
}

#[test]
fn unknown_note_body_fails_closed() {
    // Membership-valid leaf whose body the ledger never indexed: the
    // lookup gate fires AFTER membership, BEFORE any proof runs.
    let (tx, _, _): (TransferTx, TestLedger, Wallet) = build_valid_tx();
    let mut bare: TestLedger = TestLedger::default();
    bare.tree.insert(tx.inputs[0].leaf).expect("leaf");
    assert_eq!(bare.root(), tx.root, "single-leaf trees share the root");
    assert_eq!(
        validate(&tx, &bare, &Oracle),
        Err(ValidationError::UnknownNote)
    );
}

#[test]
fn negatives_reject_with_right_errors() {
    let (mut tx, ledger, _): (TransferTx, TestLedger, Wallet) = build_valid_tx();
    // Tampered amount (statement/proof mismatch).
    let mut t1: TransferTx = tx.clone();
    t1.inputs[0].amount = 101;
    assert_eq!(
        validate(&t1, &ledger, &Oracle),
        Err(ValidationError::BadInputProof)
    );
    // Double spend (body indexed so the tx reaches the freshness gate —
    // lookup fires first by construction, pinned in
    // `unknown_note_body_fails_closed`).
    let mut spent_ledger: TestLedger = TestLedger {
        tree: ledger.tree.clone(),
        notes: ledger.notes.clone(),
        ..TestLedger::default()
    };
    spent_ledger
        .spent
        .insert(serial_id(&tx.inputs[0].nullifier));
    assert_eq!(
        validate(&tx, &spent_ledger, &Oracle),
        Err(ValidationError::DoubleSpend)
    );
    // Bad membership path.
    let mut t3: TransferTx = tx.clone();
    t3.inputs[0].path.siblings[0][0] ^= 1;
    assert_eq!(
        validate(&t3, &ledger, &Oracle),
        Err(ValidationError::BadMembership)
    );
    // Wrong fee breaks balance.
    let mut t4: TransferTx = tx.clone();
    t4.fee = 6;
    assert_eq!(
        validate(&t4, &ledger, &Oracle),
        Err(ValidationError::Imbalance)
    );
    // Stale root.
    let mut t5: TransferTx = tx.clone();
    t5.root = [9; 32];
    assert_eq!(
        validate(&t5, &ledger, &Oracle),
        Err(ValidationError::StaleRoot)
    );
    // Empty inputs.
    tx.inputs.clear();
    assert_eq!(
        validate(&tx, &ledger, &Oracle),
        Err(ValidationError::BadShape)
    );
}

/// Max-shape transfer (8+8): exercises the old 32 KiB hash cap — this
/// body is ~103 KB and PANICKED every validator before streaming BLAKE3
/// (`tx_body_hash` → `hash` → `expect`). With the oracle (no ZK needed —
/// the panic was in body hashing, pre-proof), 8 funded notes → 8 outputs
/// + fee must validate.
struct MaxShape {
    in_keys: Vec<SpendKey>,
    in_addrs: Vec<Address>,
    bob: Address,
    funds: Vec<Note>,
    outs: Vec<Note>,
    paths: Vec<sq_chain::merkle::MerklePath>,
    delta: [Poly; 10],
    ledger: TestLedger,
}

fn build_max_shape() -> MaxShape {
    let mut ledger: TestLedger = TestLedger::default();
    let mut wallet: Wallet = Wallet::new();
    // 8 distinct input keypairs (nullifiers are per-key: reuse = double spend).
    let mut in_keys: Vec<SpendKey> = Vec::with_capacity(MAX_IN);
    let mut in_addrs: Vec<Address> = Vec::with_capacity(MAX_IN);
    for i in 0..MAX_IN {
        let mut seed: [u8; 32] = [0xA1; 32];
        seed[0] = u8::try_from(i).expect("8 notes");
        let idx: usize = wallet.receive(&seed);
        in_addrs.push(wallet.address(idx).expect("addr"));
        in_keys.push(wallet.spend_key(idx).expect("spend"));
    }
    let bob_idx: usize = wallet.receive(&[0xB0; 32]);
    let bob: Address = wallet.address(bob_idx).expect("bob");
    // 8×100 in; 7×100 + 95 out + fee 5 = 800 balance.
    let mut funds: Vec<Note> = Vec::with_capacity(MAX_IN);
    for (k, pk) in in_addrs.iter().enumerate() {
        let note: Note = make_note(100, pk, 30 + u8::try_from(k).expect("8 notes"));
        let leaf: [u8; 32] = note_leaf(&flat_cm(&note.cm));
        let _idx: u64 = ledger.tree.insert(leaf).expect("insert");
        ledger.add_note(leaf, &note.cv, &note.cm, pk);
        funds.push(note);
    }
    // Paths only after ALL inserts (each insert re-roots the tree).
    // Insert order is 0..8, so leaf i lives at index i.
    let mut paths: Vec<sq_chain::merkle::MerklePath> = Vec::with_capacity(MAX_IN);
    for i in 0..MAX_IN {
        let idx: u64 = u64::try_from(i).expect("8 leaves");
        paths.push(ledger.tree.path(idx).expect("path"));
    }
    let mut outs: Vec<Note> = Vec::with_capacity(sq_chain::MAX_OUT);
    for k in 0..7 {
        outs.push(make_note(100, &bob, 40 + u8::try_from(k).expect("7 notes")));
    }
    outs.push(make_note(95, &bob, 47));
    let mut rest: Vec<&[Poly; 10]> = Vec::with_capacity(MAX_IN - 1 + sq_chain::MAX_OUT);
    for f in funds.iter().skip(1) {
        rest.push(&f.rcv);
    }
    for o in &outs {
        rest.push(&o.rcv);
    }
    // Δrcv = Σfunds − Σouts = fund0 + Σfunds[1..] − Σouts. `diff_rand`
    // only subtracts, so add the tail funds back after (2× − Σ = +Σ).
    let neg_rest = diff_rand(&funds[0].rcv, &rest);
    let mut tail_sum: [Poly; 10] = [[0; sq_pq::ring::NCOEFFS]; 10];
    let q: u32 = sq_pq::params::Q;
    for f in funds.iter().skip(1) {
        for (dst, src) in tail_sum.iter_mut().zip(f.rcv.iter()) {
            for (x, y) in dst.iter_mut().zip(src.iter()) {
                *x = (*x + *y) % q;
            }
        }
    }
    let mut delta: [Poly; 10] = neg_rest;
    for (dst, src) in delta.iter_mut().zip(tail_sum.iter()) {
        for (x, y) in dst.iter_mut().zip(src.iter()) {
            *x = (*x + 2 * *y) % q;
        }
    }
    let cvs_in: Vec<Commitment> = funds.iter().map(|f| f.cv).collect();
    let cvs_out: Vec<Commitment> = outs.iter().map(|o| o.cv).collect();
    assert!(balance_check(&cvs_in, &cvs_out, 5, &delta));
    MaxShape {
        in_keys,
        in_addrs,
        bob,
        funds,
        outs,
        paths,
        delta,
        ledger,
    }
}

#[test]
fn max_shape_transfer_validates() {
    let oracle: Oracle = Oracle;
    let cid: [u8; 32] = [0xC0; 32];
    let MaxShape {
        in_keys,
        in_addrs,
        bob,
        funds,
        outs,
        paths,
        delta,
        ledger,
    } = build_max_shape();
    let mut tx: TransferTx = TransferTx {
        cid,
        root: ledger.root(),
        inputs: Vec::with_capacity(MAX_IN),
        outputs: Vec::with_capacity(sq_chain::MAX_OUT),
        fee: 5,
        delta_rcv: delta,
    };
    for (k, fund) in funds.iter().enumerate() {
        tx.inputs.push(TxInput {
            leaf: note_leaf(&flat_cm(&fund.cm)),
            nullifier: nullifier(&in_keys[k], &cid).expect("serial"),
            amount: fund.amount,
            path: paths[k].clone(),
            proof: Vec::new(),
        });
    }
    for out in &outs {
        tx.outputs.push(TxOutput {
            cv: out.cv,
            cm: out.cm,
            recipient: bob,
            amount: out.amount,
            proof: Vec::new(),
        });
    }
    // Body size pins the leaf-ref codec exactly (8+8 max shape, no magic
    // in `tx_body_bytes`): 76 header + 8×1832 inputs + 8×5380 outputs +
    // 2560 Δrcv = 60332.
    assert_eq!(tx_body_bytes(&tx).len(), 60332);
    let htx: [u8; 32] = tx_body_hash(&tx_body_bytes(&tx));
    let ctx: Vec<u8> = build_ctx(&cid, &htx);
    for (k, fund) in funds.iter().enumerate() {
        let stmt: InputStatement = InputStatement {
            cv: fund.cv,
            cm: fund.cm,
            pk: in_addrs[k],
            nullifier: nullifier(&in_keys[k], &cid).expect("serial"),
            amount: fund.amount,
        };
        tx.inputs[k].proof = oracle
            .prove_input(
                &stmt,
                &in_keys[k],
                &InputRandomness {
                    rcv: fund.rcv,
                    bits: fund.bits,
                    rhom: fund.rhom,
                },
                &ctx,
            )
            .expect("oracle input");
    }
    for (k, out) in outs.iter().enumerate() {
        let stmt: OutputStatement = OutputStatement {
            cv: out.cv,
            cm: out.cm,
            recipient: bob,
            amount: out.amount,
        };
        tx.outputs[k].proof = oracle
            .prove_output(
                &stmt,
                &OutputRandomness {
                    rcv: out.rcv,
                    bits: out.bits,
                    rhom: out.rhom,
                },
                &ctx,
            )
            .expect("oracle output");
    }
    validate(&tx, &ledger, &Oracle).expect("max-shape tx validates");
}

#[test]
fn ctx_construction_separates_chains() {
    // Pins the BINDING MECHANISM (ctx = cid ‖ proto ‖ htx): distinct cids
    // give distinct contexts, which real verifiers enforce. The oracle
    // ignores ctx by design (documented limitation — this test does NOT
    // show replay protection, only that the mechanism inputs differ).
    let (tx, _, _): (TransferTx, TestLedger, Wallet) = build_valid_tx();
    let htx: [u8; 32] = tx_body_hash(&tx_body_bytes(&tx));
    let c1: Vec<u8> = build_ctx(&[0xC0; 32], &htx);
    let c2: Vec<u8> = build_ctx(&[0xC1; 32], &htx);
    assert_ne!(c1, c2);
    assert_eq!(c1.len(), 68);
}

/// T1-kill exhibit: INFLATED outputs (70 + 60 = 130 from 100) with a
/// `Δrcv` obtained by SOLVING the balance equation via Gaussian
/// elimination mod `q` (576×640, always solvable — the equation alone
/// constrains nothing). The test asserts BOTH that the solved `Δ`
/// satisfies the equation exactly AND that validation still rejects
/// (`Imbalance`, solely through the norm check). Pre-norm-check, this
/// transaction validated: pure linear-algebra minting, no custom prover
/// needed. The norm bound (`‖Δ‖∞ ≤ nin+nout`) is the entire fix —
/// finding a SHORT solution is SIS (estimator gap `2^21`).
#[test]
fn solved_delta_inflation_rejects() {
    use sq_pq::commit::Commitment;
    const ROWS: usize = 9 * 64;
    let oracle: Oracle = Oracle;
    let cid: [u8; 32] = [0xC0; 32];
    let mut ledger: TestLedger = TestLedger::default();
    let mut wallet: Wallet = Wallet::new();
    let alice_idx: usize = wallet.receive(&[0xA1; 32]);
    let bob_idx: usize = wallet.receive(&[0xB0; 32]);
    let bob_addr: Address = wallet.address(bob_idx).expect("bob");
    let alice_key: SpendKey = wallet.spend_key(alice_idx).expect("spend");
    let alice_addr: Address = address_of(&alice_key).expect("alice addr");
    let fund: Note = make_note(100, &alice_addr, 61);
    let fund_leaf: [u8; 32] = note_leaf(&flat_cm(&fund.cm));
    let fund_idx: u64 = ledger.tree.insert(fund_leaf).expect("insert");
    ledger.add_note(fund_leaf, &fund.cv, &fund.cm, &alice_addr);
    let fund_path = ledger.tree.path(fund_idx).expect("path");
    // Inflation: 100 in, 70 + 60 = 130 out, fee 0 (mints 30).
    let out1: Note = make_note(70, &bob_addr, 62);
    let out2: Note = make_note(60, &bob_addr, 63);
    let q: u64 = u64::from(sq_pq::params::Q);
    let amat = sq_chain::commitments::value_matrix();
    let target: [u64; ROWS] = inflated_target(&fund.cv, &[&out1.cv, &out2.cv], q);
    let delta = solve_balance_delta(&amat, &target);
    // The solved Δ satisfies the equation EXACTLY (mechanism, not assumption).
    let lhs: Commitment = sq_pq::commit::commit(&amat, &delta);
    let mut rhs: Commitment = [[0; sq_pq::ring::NCOEFFS]; 9];
    for (dst, src) in rhs.iter_mut().zip(fund.cv.iter()) {
        for (d, s) in dst.iter_mut().zip(src.iter()) {
            *d = (*d + *s) % sq_pq::params::Q;
        }
    }
    for cv in [&out1.cv, &out2.cv] {
        for (dst, src) in rhs.iter_mut().zip(cv.iter()) {
            for (d, s) in dst.iter_mut().zip(src.iter()) {
                *d = (*d + sq_pq::params::Q - *s) % sq_pq::params::Q;
            }
        }
    }
    assert_eq!(lhs, rhs, "solved delta satisfies balance equation");
    // ...yet validation rejects SOLELY through the norm check.
    let mut tx: TransferTx = TransferTx {
        cid,
        root: ledger.root(),
        inputs: vec![TxInput {
            leaf: fund_leaf,
            nullifier: nullifier(&alice_key, &cid).expect("serial"),
            amount: fund.amount,
            path: fund_path,
            proof: Vec::new(),
        }],
        outputs: vec![
            TxOutput {
                cv: out1.cv,
                cm: out1.cm,
                recipient: bob_addr,
                amount: out1.amount,
                proof: Vec::new(),
            },
            TxOutput {
                cv: out2.cv,
                cm: out2.cm,
                recipient: bob_addr,
                amount: out2.amount,
                proof: Vec::new(),
            },
        ],
        fee: 0,
        delta_rcv: delta,
    };
    prove_inflated_tx(
        &oracle,
        &cid,
        &mut tx,
        &alice_key,
        &fund,
        &[&out1, &out2],
        &bob_addr,
    );
    assert_eq!(
        validate(&tx, &ledger, &Oracle),
        Err(ValidationError::Imbalance),
        "solved-delta inflation must die at the norm check"
    );
}

/// Target vector `Σcv_in − Σcv_out` over `Z_q` for the solver.
fn inflated_target(
    base: &sq_pq::commit::Commitment,
    rest: &[&sq_pq::commit::Commitment],
    q: u64,
) -> [u64; 576] {
    let mut target: [u64; 576] = [0; 576];
    for r in 0..9 {
        for k in 0..64 {
            let mut t: u64 = u64::from(base[r][k]);
            for cv in rest {
                t = (t + q - u64::from(cv[r][k])) % q;
            }
            target[r * 64 + k] = t;
        }
    }
    target
}

/// Attach oracle proofs to the inflated tx (all statements consistent —
/// only the balance is attacked, so proofs pass and the norm check alone
/// decides).
#[allow(clippy::too_many_arguments)]
fn prove_inflated_tx(
    oracle: &Oracle,
    cid: &[u8; 32],
    tx: &mut TransferTx,
    alice_key: &SpendKey,
    fund: &Note,
    outs: &[&Note],
    bob: &Address,
) {
    let htx: [u8; 32] = tx_body_hash(&tx_body_bytes(tx));
    let ctx: Vec<u8> = build_ctx(cid, &htx);
    let in_stmt: InputStatement = InputStatement {
        cv: fund.cv,
        cm: fund.cm,
        pk: address_of(alice_key).expect("addr"),
        nullifier: nullifier(alice_key, cid).expect("serial"),
        amount: fund.amount,
    };
    tx.inputs[0].proof = oracle
        .prove_input(
            &in_stmt,
            alice_key,
            &InputRandomness {
                rcv: fund.rcv,
                bits: fund.bits,
                rhom: fund.rhom,
            },
            &ctx,
        )
        .expect("oracle input");
    for (k, out) in outs.iter().enumerate() {
        let stmt: OutputStatement = OutputStatement {
            cv: out.cv,
            cm: out.cm,
            recipient: *bob,
            amount: out.amount,
        };
        tx.outputs[k].proof = oracle
            .prove_output(
                &stmt,
                &OutputRandomness {
                    rcv: out.rcv,
                    bits: out.bits,
                    rhom: out.rhom,
                },
                &ctx,
            )
            .expect("oracle output");
    }
}

/// Solve `A·x = t` over `Z_q` for the value matrix in negacyclic
/// expansion (576 equations, 640 unknowns — underdetermined, free
/// variables stay zero). Test-only linear algebra for the T1 exhibit.
fn solve_balance_delta(amat: &sq_pq::commit::MatrixA, target: &[u64; 576]) -> [Poly; 10] {
    const ROWS: usize = 9 * 64;
    const COLS: usize = 10 * 64;
    let q: u64 = u64::from(sq_pq::params::Q);
    let mut mat: Vec<Vec<u64>> = vec![vec![0; COLS + 1]; ROWS];
    for (r, arow) in amat.iter().enumerate() {
        for (c, apoly) in arow.iter().enumerate() {
            for k in 0..64 {
                for (j, cell) in mat[r * 64 + k].iter_mut().enumerate().skip(c * 64).take(64) {
                    let jj: usize = j - c * 64;
                    let (kk, neg): (usize, bool) = if k >= jj {
                        (k - jj, false)
                    } else {
                        (k + 64 - jj, true)
                    };
                    let a: u64 = u64::from(apoly[kk]);
                    let v: u64 = if neg { (q - a) % q } else { a };
                    *cell = (*cell + v) % q;
                }
            }
        }
    }
    for (r, slot) in mat.iter_mut().enumerate() {
        slot[COLS] = target[r];
    }
    gauss_jordan(&mut mat, q);
    let mut delta: [Poly; 10] = [[0; sq_pq::ring::NCOEFFS]; 10];
    for (r, mrow) in mat.iter().enumerate() {
        let mut lead: Option<usize> = None;
        for (c, val) in mrow.iter().enumerate().take(COLS) {
            if *val == 1 {
                let clean: bool = mat
                    .iter()
                    .enumerate()
                    .all(|(rr, orow)| rr == r || orow[c] == 0);
                if clean {
                    lead = Some(c);
                    break;
                }
            }
        }
        if let Some(c) = lead {
            delta[c / 64][c % 64] = u32::try_from(mrow[COLS]).expect("reduced mod q fits u32");
        }
    }
    delta
}

/// Gauss-Jordan elimination to reduced form over `Z_q` (`q` prime).
fn gauss_jordan(mat: &mut [Vec<u64>], q: u64) {
    let rows: usize = mat.len();
    let cols: usize = mat[0].len() - 1;
    let mut row: usize = 0;
    for col in 0..cols {
        let mut piv: Option<usize> = None;
        for (r, mrow) in mat.iter().enumerate().skip(row) {
            if mrow[col] % q != 0 {
                piv = Some(r);
                break;
            }
        }
        let Some(pr) = piv else { continue };
        mat.swap(row, pr);
        let inv: u64 = modinv(mat[row][col], q);
        for cell in mat[row].iter_mut().skip(col) {
            *cell = (*cell * inv) % q;
        }
        let prow: Vec<u64> = mat[row].clone();
        for (r, mrow) in mat.iter_mut().enumerate() {
            if r != row && mrow[col] != 0 {
                let f: u64 = mrow[col];
                for (c, cell) in mrow.iter_mut().enumerate().skip(col) {
                    *cell = (*cell + q - f * prow[c] % q) % q;
                }
            }
        }
        row += 1;
        if row == rows {
            break;
        }
    }
}

/// Modular inverse via extended Euclid (`q` prime; input nonzero).
fn modinv(val: u64, modulus: u64) -> u64 {
    let (mut t, mut nt): (i64, i64) = (0, 1);
    let (mut r, mut nr): (i64, i64) = (
        i64::try_from(modulus).expect("modulus fits i64"),
        i64::try_from(val % modulus).expect("reduced fits i64"),
    );
    while nr != 0 {
        let quot: i64 = r / nr;
        (t, nt) = (nt, t - quot * nt);
        (r, nr) = (nr, r - quot * nr);
    }
    let mi: i64 = i64::try_from(modulus).expect("modulus fits i64");
    let v: i64 = ((t % mi + mi) % mi + mi) % mi;
    u64::try_from(v).expect("reduced mod q fits u64")
}
