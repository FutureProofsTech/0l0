// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! v8 chain end-to-end bench: real mixed proofs, validation, codec.

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::cast_precision_loss)]
#![allow(clippy::missing_panics_doc)]
use sq_chain::commitments::{
    balance_check, commit_note, commit_value, decompose_amount, sample_note_rand,
};
use sq_chain::keys::{address_of, Address, SpendKey};
use sq_chain::merkle::{note_leaf, MerkleTree};
use sq_chain::nullifier::{nullifier, SerialId};
use sq_chain::proof::{
    InputRandomness, InputStatement, OutputRandomness, OutputStatement, TransferProver,
};
use sq_chain::real::{MixedProver, MixedVerifier};
use sq_chain::v8_tx::{
    build_ctx, deserialize_body, deserialize_proofs, serialize_body, serialize_proofs,
    tx_body_bytes, tx_body_hash, validate, LedgerView, NoteRecord, TransferTx, TxInput, TxOutput,
};
use sq_chain::v8_wallet::Wallet;
use sq_pq::commit::Commitment;
use sq_pq::ring::Poly;
use std::time::Instant;

fn stats(mut v: Vec<f64>) -> (f64, f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    let q = |p: f64| v[((v.len() as f64 * p) as usize).min(v.len() - 1)];
    (v[0], q(0.5), q(0.99), v[v.len() - 1])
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

struct Note {
    amount: u32,
    rcv: [Poly; 10],
    bits: [u32; 64],
    rhom: [Poly; 10],
    cv: Commitment,
    cm: Commitment,
}

/// Ternary note (REQUIRED by the real prover — the relation enforces
/// `‖rv‖∞ ≤ 1`, `‖ρm‖∞ ≤ 1`).
fn make_note(amount: u32, pk: &Address, seed: u8) -> Note {
    let rcv: [Poly; 10] = sample_note_rand(&[seed; 32]);
    let rhom: [Poly; 10] = sample_note_rand(&[seed.wrapping_add(100); 32]);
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

struct Scenario {
    alice_key: SpendKey,
    alice_addr: Address,
    bob_addr: Address,
    fund: Note,
    out1: Note,
    out2: Note,
    fund_path: sq_chain::merkle::MerklePath,
    ledger: TestLedger,
}

fn build_scenario() -> Scenario {
    let mut wallet: Wallet = Wallet::new();
    let alice_idx: usize = wallet.receive(&[0xA1; 32]);
    let bob_idx: usize = wallet.receive(&[0xB0; 32]);
    let bob_addr: Address = wallet.address(bob_idx).expect("bob");
    let alice_key: SpendKey = wallet.spend_key(alice_idx).expect("spend");
    let alice_addr: Address = address_of(&alice_key).expect("alice addr");
    let fund: Note = make_note(100, &alice_addr, 11);
    let mut ledger: TestLedger = TestLedger::default();
    let fund_leaf: [u8; 32] = note_leaf(&flat_cm(&fund.cm));
    let fund_idx: u64 = ledger.tree.insert(fund_leaf).expect("insert");
    ledger.notes.insert(
        fund_leaf,
        NoteRecord {
            cv: fund.cv,
            cm: fund.cm,
            pk: alice_addr,
        },
    );
    let fund_path = ledger.tree.path(fund_idx).expect("path");
    let out1: Note = make_note(70, &bob_addr, 21);
    let out2: Note = make_note(25, &alice_addr, 22);
    Scenario {
        alice_key,
        alice_addr,
        bob_addr,
        fund,
        out1,
        out2,
        fund_path,
        ledger,
    }
}

fn build_valid_tx() -> (TransferTx, TestLedger) {
    let Scenario {
        alice_key,
        alice_addr,
        bob_addr,
        fund,
        out1,
        out2,
        fund_path,
        ledger,
    } = build_scenario();
    let prover: MixedProver = MixedProver;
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
    prove_all(
        prover, &mut tx, &alice_key, &in_stmt, &o1_stmt, &o2_stmt, &fund, &out1, &out2, &ctx,
    );
    (tx, ledger)
}

#[allow(clippy::too_many_arguments)]
fn prove_all(
    prover: MixedProver,
    tx: &mut TransferTx,
    alice_key: &SpendKey,
    in_stmt: &InputStatement,
    o1_stmt: &OutputStatement,
    o2_stmt: &OutputStatement,
    fund: &Note,
    out1: &Note,
    out2: &Note,
    ctx: &[u8],
) {
    tx.inputs[0].proof = prover
        .prove_input(
            in_stmt,
            alice_key,
            &InputRandomness {
                rcv: fund.rcv,
                bits: fund.bits,
                rhom: fund.rhom,
            },
            ctx,
        )
        .expect("real input proof");
    tx.outputs[0].proof = prover
        .prove_output(
            o1_stmt,
            &OutputRandomness {
                rcv: out1.rcv,
                bits: out1.bits,
                rhom: out1.rhom,
            },
            ctx,
        )
        .expect("real output proof 1");
    tx.outputs[1].proof = prover
        .prove_output(
            o2_stmt,
            &OutputRandomness {
                rcv: out2.rcv,
                bits: out2.bits,
                rhom: out2.rhom,
            },
            ctx,
        )
        .expect("real output proof 2");
}

fn main() {
    let (tx, ledger): (TransferTx, TestLedger) = build_valid_tx();
    let body: Vec<u8> = serialize_body(&tx);
    let proofs: Vec<u8> = serialize_proofs(&tx);
    println!(
        "v8_tx body={} proofs={} total={} in/out={}/{}",
        body.len(),
        proofs.len(),
        body.len() + proofs.len(),
        tx.inputs.len(),
        tx.outputs.len()
    );
    println!(
        "v8_proof_bytes in={} out={}",
        tx.inputs[0].proof.len(),
        tx.outputs[0].proof.len()
    );
    validate(&tx, &ledger, &MixedVerifier).expect("warm validate");
    let mut tv: Vec<f64> = Vec::with_capacity(100);
    for _ in 0..100 {
        let t0 = Instant::now();
        validate(&tx, &ledger, &MixedVerifier).expect("validate");
        tv.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(tv);
    println!("v8_validate: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns (n=100)");

    let mut ts: Vec<f64> = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        let b2 = serialize_body(&tx);
        let p2 = serialize_proofs(&tx);
        std::hint::black_box((&b2, &p2));
        ts.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(ts);
    println!("v8_serialize: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns");

    let mut td: Vec<f64> = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        let b2 = deserialize_body(&body).expect("body");
        let p2 = deserialize_proofs(&proofs, tx.inputs.len(), tx.outputs.len()).expect("proofs");
        std::hint::black_box((&b2, &p2));
        td.push(t0.elapsed().as_nanos() as f64);
    }
    let (a, b, c, d) = stats(td);
    println!("v8_deserialize: min={a:.0} p50={b:.0} p99={c:.0} max={d:.0} ns");
}
