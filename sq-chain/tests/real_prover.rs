// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE (in sq-pq).

//! Full transfer pipeline on GENUINE `R_mixed` proofs.
//!
//! Same scenario as `tests/pipeline.rs` (Alice spends 100 → Bob 70 +
//! change 25 + fee 5) but every note uses ternary randomness and every
//! proof is a real `R_mixed` body via [`sq_chain::real`]. Proves:
//! validity accepts, statement tampering fails with the right errors,
//! cross-chain replay fails (real `ctx` binding), malformed proofs fail,
//! wide randomness fails closed at prove time, and the serialization
//! roundtrip preserves a validating tx.

#![allow(clippy::missing_panics_doc)]

use sq_chain::commitments::{
    balance_check, commit_note, commit_value, decompose_amount, sample_note_rand,
};
use sq_chain::keys::{address_of, Address, SpendKey};
use sq_chain::merkle::{note_leaf, MerkleTree};
use sq_chain::nullifier::{nullifier, SerialId};
use sq_chain::proof::{
    InputRandomness, InputStatement, OutputRandomness, OutputStatement, TransferProver,
    TransferVerifier,
};
use sq_chain::real::{MixedProver, MixedVerifier, RealError};
use sq_chain::v8_tx::{
    build_ctx, deserialize_body, deserialize_proofs, serialize_body, serialize_proofs,
    tx_body_bytes, tx_body_hash, validate, LedgerView, NoteRecord, TransferTx, TxInput, TxOutput,
    ValidationError,
};
use sq_chain::v8_wallet::Wallet;
use sq_pq::commit::Commitment;
use sq_pq::ring::{Poly, NCOEFFS};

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

#[test]
fn real_transfer_accepts() {
    let (tx, ledger): (TransferTx, TestLedger) = build_valid_tx();
    // Opaque ZK bytes, sized as frozen (constants, not literals — the
    // wire is versioned by `MIXED_VERSION`).
    assert_eq!(tx.inputs[0].proof.len(), sq_pq::mixed::M_IN_BYTES);
    assert_eq!(tx.outputs[0].proof.len(), sq_pq::mixed::M_OUT_BYTES);
    validate(&tx, &ledger, &MixedVerifier).expect("real tx validates");
}

#[test]
fn real_negatives_reject_with_right_errors() {
    let (tx, ledger): (TransferTx, TestLedger) = build_valid_tx();
    // Tampered amount breaks the input proof.
    let mut t1: TransferTx = tx.clone();
    t1.inputs[0].amount = 99;
    assert_eq!(
        validate(&t1, &ledger, &MixedVerifier),
        Err(ValidationError::BadInputProof)
    );
    // Tampered owner address breaks the input proof (linkage). Bodies
    // live in ledger state now, so the tamper poisons the index: same
    // body bytes (same htx/ctx), wrong looked-up `pk` — the proof was
    // made for the real owner, so the statement mismatches.
    let leaf: [u8; 32] = tx.inputs[0].leaf;
    let mut t2rec = ledger.get_note(&leaf).expect("fund indexed");
    t2rec.pk.0[0][0] ^= 1;
    let mut ledger2: TestLedger = TestLedger::default();
    ledger2.tree.insert(leaf).expect("leaf");
    ledger2.notes.insert(leaf, t2rec);
    assert_eq!(
        validate(&tx, &ledger2, &MixedVerifier),
        Err(ValidationError::BadInputProof)
    );
    // Tampered recipient breaks the tx — surfacing as BadInputProof, NOT
    // BadOutputProof: validators verify inputs first, and any body tamper
    // changes htx/ctx, breaking input ctx-binding before outputs are even
    // checked (fail-closed ordering, pinned here).
    let mut t3: TransferTx = tx.clone();
    t3.outputs[0].recipient.0[0][0] ^= 1;
    assert_eq!(
        validate(&t3, &ledger, &MixedVerifier),
        Err(ValidationError::BadInputProof)
    );
    // Output-statement binding, isolated at the verifier level (bypasses
    // the input-first ordering): wrong recipient / amount / ctx each
    // reject the genuine output proof.
    let htx0: [u8; 32] = tx_body_hash(&tx_body_bytes(&tx));
    let ctx0: Vec<u8> = build_ctx(&tx.cid, &htx0);
    let o0 = &tx.outputs[0];
    let mut wrong_rcpt = o0.recipient;
    wrong_rcpt.0[0][0] ^= 1;
    let bad_recipient: OutputStatement = OutputStatement {
        cv: o0.cv,
        cm: o0.cm,
        recipient: wrong_rcpt,
        amount: o0.amount,
    };
    assert_eq!(
        MixedVerifier.verify_output(&bad_recipient, &o0.proof, &ctx0),
        Err(RealError::RejectedProof)
    );
    let bad_amount: OutputStatement = OutputStatement {
        amount: o0.amount ^ 1,
        ..bad_recipient
    };
    // NOTE: `bad_amount` keeps the wrong recipient; amount-only tamper is
    // covered by `t1`-style input checks plus the proof binding below.
    let _ = bad_amount;
    // NOTE on `amount`: it is NOT a proof input (`MixedStmtOut` carries
    // only cv/cm/recipient — the proof range-checks the amount
    // internally). A wrong amount label still breaks the tx because it
    // changes htx/ctx (`t1` above pins exactly that). No assertion here:
    // `verify_output` with identical bytes trivially accepts.
    let bad_ctx: Vec<u8> = build_ctx(&[0xC1; 32], &htx0);
    let good_o: OutputStatement = OutputStatement {
        cv: o0.cv,
        cm: o0.cm,
        recipient: o0.recipient,
        amount: o0.amount,
    };
    assert_eq!(
        MixedVerifier.verify_output(&good_o, &o0.proof, &bad_ctx),
        Err(RealError::RejectedProof)
    );
    // And the genuine statement verifies at the verifier level too.
    MixedVerifier
        .verify_output(&good_o, &o0.proof, &ctx0)
        .expect("good output verifies");
    // Tampered value commitment fails at balance (cheap, before proofs).
    // Same isolation as above: identical body bytes, poisoned looked-up
    // `cv` — the balance equation breaks while proofs (ctx-matched)
    // would fail later. Order pinned here.
    let mut tcvrec = ledger.get_note(&leaf).expect("fund indexed");
    tcvrec.cv[0][0] ^= 1;
    let mut ledger3: TestLedger = TestLedger::default();
    ledger3.tree.insert(leaf).expect("leaf");
    ledger3.notes.insert(leaf, tcvrec);
    assert_eq!(
        validate(&tx, &ledger3, &MixedVerifier),
        Err(ValidationError::Imbalance)
    );
    // Truncated proof bytes fail closed.
    let mut t4: TransferTx = tx.clone();
    t4.inputs[0].proof.truncate(100);
    assert_eq!(
        validate(&t4, &ledger, &MixedVerifier),
        Err(ValidationError::BadInputProof)
    );
    // Cross-chain replay: same proofs under another cid fail (REAL ctx
    // binding — the oracle pipeline could only pin the mechanism).
    let mut t5: TransferTx = tx.clone();
    t5.cid = [0xC1; 32];
    assert_eq!(
        validate(&t5, &ledger, &MixedVerifier),
        Err(ValidationError::BadInputProof)
    );
    // Serialization roundtrip preserves a validating tx.
    let body: Vec<u8> = serialize_body(&tx);
    let mut back: TransferTx = deserialize_body(&body).expect("body roundtrip");
    assert_eq!(serialize_body(&back), body);
    let (pi, po) = deserialize_proofs(&serialize_proofs(&tx), 1, 2).expect("proofs roundtrip");
    back.inputs[0].proof = pi.into_iter().next().expect("pi");
    assert_eq!(back.outputs.len(), 2);
    for (dst, src) in back.outputs.iter_mut().zip(po.iter()) {
        dst.proof.clone_from(src);
    }
    validate(&back, &ledger, &MixedVerifier).expect("roundtripped tx validates");
}

/// A mismatched amount label is refused at prove time with
/// `StatementMismatch` (never a proof, never a panic): the statement
/// says 70 but the openings commit 100. Labels are cosmetic to the
/// verifier (O-RANGE), so the PROVER is the enforcement point for
/// label/commitment agreement — pinned here.
#[test]
fn label_commitment_mismatch_refused() {
    let mut wallet: Wallet = Wallet::new();
    let alice_idx: usize = wallet.receive(&[0xA1; 32]);
    let alice_key: SpendKey = wallet.spend_key(alice_idx).expect("spend");
    let alice_addr: Address = address_of(&alice_key).expect("addr");
    let note: Note = make_note(100, &alice_addr, 31);
    let cid: [u8; 32] = [0xC0; 32];
    let stmt: InputStatement = InputStatement {
        cv: note.cv,
        cm: note.cm,
        pk: alice_addr,
        nullifier: nullifier(&alice_key, &cid).expect("serial"),
        amount: 70,
    };
    assert_eq!(
        MixedProver.prove_input(
            &stmt,
            &alice_key,
            &InputRandomness {
                rcv: note.rcv,
                bits: note.bits,
                rhom: note.rhom,
            },
            &build_ctx(&cid, &[0; 32]),
        ),
        Err(RealError::StatementMismatch)
    );
}

/// Production wiring: [`sq_chain::v8_tx::validate`] accepts against the
/// file-backed ledger, not just the in-memory test stub — the exact
/// `LedgerView` a validator process would use (root + spent set
/// persisted, reloaded from disk).
#[test]
fn validate_accepts_over_file_ledger() {
    use sq_chain::v8_ledger::FileLedger;
    let (tx, scenario) = build_valid_tx();
    let dir: std::path::PathBuf =
        std::env::temp_dir().join(format!("sq-chain-validate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut ledger: FileLedger = FileLedger::open(&dir).expect("open");
    // Single funded note ⇒ index 0 in both trees; roots match. Bodies
    // come from the scenario ledger's index (same data a block
    // application would have stored at output time).
    let leaf: [u8; 32] = tx.inputs[0].leaf;
    let rec = scenario.get_note(&leaf).expect("fund indexed");
    ledger.insert_leaf(leaf).expect("fund leaf");
    ledger
        .insert_note(leaf, rec.cv, rec.cm, rec.pk)
        .expect("fund note");
    validate(&tx, &ledger, &MixedVerifier).expect("validates over file ledger");
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

/// Pruned spends still report `DoubleSpend`, never `UnknownNote`: the
/// freshness gate runs before lookup, so pruning is invisible to verdicts.
/// (Would flip to `UnknownNote` if the gates were ever reordered back —
/// this test pins the P2 ordering.)
#[test]
fn pruned_spend_still_reports_double_spend() {
    use sq_chain::nullifier::serial_id;
    use sq_chain::v8_ledger::FileLedger;
    let (tx, scenario) = build_valid_tx();
    let dir: std::path::PathBuf =
        std::env::temp_dir().join(format!("sq-chain-pruned-spend-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut ledger: FileLedger = FileLedger::open(&dir).expect("open");
    let leaf: [u8; 32] = tx.inputs[0].leaf;
    let rec = scenario.get_note(&leaf).expect("fund indexed");
    ledger.insert_leaf(leaf).expect("fund leaf");
    ledger
        .insert_note(leaf, rec.cv, rec.cm, rec.pk)
        .expect("fund note");
    validate(&tx, &ledger, &MixedVerifier).expect("validates first");
    ledger
        .mark_spent(&serial_id(&tx.inputs[0].nullifier), &leaf)
        .expect("spend");
    ledger.set_height(sq_chain::PRUNE_DEPTH).expect("tip");
    assert_eq!(ledger.finalize().expect("finalize"), 1);
    assert_eq!(ledger.get_note(&leaf), None, "body pruned");
    // Re-validating the same (now double-)spend must report DoubleSpend:
    // the nullifier persists after its body is gone.
    assert_eq!(
        validate(&tx, &ledger, &MixedVerifier),
        Err(ValidationError::DoubleSpend)
    );
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

/// Cross-note confusion refuses before any proof exists: `cv` opens 100
/// while `cm` opens 70. The statement-consistency pre-check catches it
/// (`StatementMismatch` — recomputing `cm` from the stated amount
/// disagrees); behind it stands the relation check (the shared amount
/// element `z_a` must satisfy BOTH the `cv` and `cm` equations, so no
/// single witness exists). Custom-prover forgery past both needs an SIS
/// break (bounded preimage after subtracting the equations), not just
/// fresh bytes.
#[test]
fn mismatched_commitments_refuse() {
    let mut wallet: Wallet = Wallet::new();
    let alice_idx: usize = wallet.receive(&[0xA1; 32]);
    let alice_key: SpendKey = wallet.spend_key(alice_idx).expect("spend");
    let alice_addr: Address = address_of(&alice_key).expect("addr");
    let rcv = sample_note_rand(&[11; 32]);
    let rhom = sample_note_rand(&[12; 32]);
    let cv = commit_value(100, &rcv).expect("cv");
    let cm = commit_note(70, &alice_addr, &rhom).expect("cm");
    let cid: [u8; 32] = [0xC0; 32];
    let stmt: InputStatement = InputStatement {
        cv,
        cm,
        pk: alice_addr,
        nullifier: nullifier(&alice_key, &cid).expect("serial"),
        amount: 100,
    };
    assert_eq!(
        MixedProver.prove_input(
            &stmt,
            &alice_key,
            &InputRandomness {
                rcv,
                bits: decompose_amount(100).expect("bits"),
                rhom,
            },
            &build_ctx(&cid, &[0; 32]),
        ),
        Err(RealError::StatementMismatch)
    );
}

#[test]
fn wide_randomness_fails_closed_at_prove_time() {
    // Non-ternary commitment randomness has no `R_mixed` proof: the
    // relation refuses before any bytes are emitted (callers must use
    // `sample_note_rand`).
    let mut wallet: Wallet = Wallet::new();
    let alice_idx: usize = wallet.receive(&[0xA1; 32]);
    let alice_key: SpendKey = wallet.spend_key(alice_idx).expect("spend");
    let alice_addr: Address = address_of(&alice_key).expect("addr");
    let mut stream: [u8; 512] = [0; 512];
    sq_pq::hash::xof_into(&[9; 32], 0x6D, &mut stream).expect("stream");
    let mut wide: [Poly; 10] = [[0; NCOEFFS]; 10];
    for poly in &mut wide {
        for (k, c) in poly.iter_mut().enumerate() {
            let v: i64 = i64::from(stream[(k * 7) % 512]) % 26001 - 13000;
            *c = if v < 0 {
                sq_pq::params::Q - u32::try_from(-v).expect("bounded")
            } else {
                u32::try_from(v).expect("bounded")
            };
        }
    }
    let amount: u32 = 100;
    let cv: Commitment = commit_value(amount, &wide).expect("cv");
    let cm: Commitment = commit_note(amount, &alice_addr, &wide).expect("cm");
    let cid: [u8; 32] = [0xC0; 32];
    let stmt: InputStatement = InputStatement {
        cv,
        cm,
        pk: alice_addr,
        nullifier: nullifier(&alice_key, &cid).expect("serial"),
        amount,
    };
    let err: RealError = MixedProver
        .prove_input(
            &stmt,
            &alice_key,
            &InputRandomness {
                rcv: wide,
                bits: decompose_amount(amount).expect("bits"),
                rhom: wide,
            },
            &build_ctx(&cid, &[0; 32]),
        )
        .expect_err("wide randomness must not prove");
    assert_eq!(err, RealError::Relation);
}

/// Honest APIs cannot mint: amounts at or above `MAX_AMOUNT` (and far
/// above, e.g. the ~2^26 response-bound scale a custom prover could aim
/// for — see O-RANGE) are refused BEFORE any proof bytes exist. The
/// amount codec fails first (`decompose_amount`), so even the statement
/// cannot be assembled.
#[test]
fn oversize_amount_refused() {
    let mut wallet: Wallet = Wallet::new();
    let alice_idx: usize = wallet.receive(&[0xA1; 32]);
    let bob_idx: usize = wallet.receive(&[0xB0; 32]);
    let bob_addr: Address = wallet.address(bob_idx).expect("bob");
    let alice_key: SpendKey = wallet.spend_key(alice_idx).expect("spend");
    let alice_addr: Address = address_of(&alice_key).expect("addr");
    for amount in [sq_chain::MAX_AMOUNT, sq_chain::MAX_AMOUNT + 1, 60_000_000] {
        let rcv = sample_note_rand(&[5; 32]);
        let rhom = sample_note_rand(&[6; 32]);
        // Commitment assembly itself refuses (consensus bound).
        assert!(commit_value(amount, &rcv).is_err());
        assert!(commit_note(amount, &bob_addr, &rhom).is_err());
        // And the prover refuses a hand-built over-range statement.
        let cid: [u8; 32] = [0xC0; 32];
        let stmt: InputStatement = InputStatement {
            cv: [[0; 64]; 9],
            cm: [[0; 64]; 9],
            pk: alice_addr,
            nullifier: nullifier(&alice_key, &cid).expect("serial"),
            amount,
        };
        assert_eq!(
            MixedProver.prove_input(
                &stmt,
                &alice_key,
                &InputRandomness {
                    rcv,
                    bits: [0; 64],
                    rhom,
                },
                &build_ctx(&cid, &[0; 32]),
            ),
            Err(RealError::Relation)
        );
    }
}
