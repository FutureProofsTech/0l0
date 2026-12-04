//! v9 live pipeline: wallet -> ledger -> transfer proof -> validation.

use sq_chain::tx::{LedgerView, NoteRecord, TransferTx};
use sq_chain::v9::{build_note, build_output, cm_leaf, serial_id_v9, tx_ctx, V9Tx, V9TxInput};
use sq_chain::wallet::Wallet;
use std::path::PathBuf;

const CHAIN: &[u8] = b"v9-live-chain";
const CTX: &[u8] = b"v9-live-test";
const ENTROPY: [u8; 32] = [0xA5; 32];

fn scratch(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "sq-chain-v9-live-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    p
}

fn run_big<F: FnOnce() + Send + 'static>(f: F) {
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("join");
}

fn salt(i: u32) -> [u8; 32] {
    let mut s = [0x61; 32];
    s[..4].copy_from_slice(&i.to_le_bytes());
    s
}

#[test]
fn wallet_ledger_prove_validate_roundtrip() {
    run_big(wallet_ledger_body);
}

fn wallet_ledger_body() {
    let dir = scratch("roundtrip");
    let mut ledger = sq_chain::ledger::FileLedger::open(&dir).expect("ledger");
    let note = build_note(1000, &[11; 32], &[12; 32], CHAIN).expect("note");
    let leaf = ledger
        .insert_note(&NoteRecord::new(note.cv, note.cm, note.pk.0))
        .expect("insert");
    assert_eq!(leaf, cm_leaf(&note.cm));
    let path = ledger.path(&leaf).expect("path");
    let out = build_output(993, &note.pk.0, &[13; 32]).expect("output");

    let inputs = vec![V9TxInput::new(note.clone(), path)];
    let outputs = vec![out];
    let mut made = None;
    for i in 0..200u32 {
        if let Ok(tx) = TransferTx::prove(
            inputs.clone(),
            outputs.clone(),
            7,
            CHAIN,
            &ledger.root(),
            &salt(i),
            &ENTROPY,
        ) {
            made = Some(tx);
            break;
        }
    }
    let tx = made.expect("proof");
    tx.validate(&ledger).expect("validate");

    let mut bad_root = tx.clone();
    bad_root.root[0] ^= 1;
    assert_eq!(
        bad_root.validate(&ledger),
        Err(sq_chain::tx::TxError::StaleRoot)
    );
    let mut bad_path = tx.clone();
    bad_path.inputs[0].path.siblings[0][0] ^= 1;
    assert_eq!(
        bad_path.validate(&ledger),
        Err(sq_chain::tx::TxError::BadMembership)
    );
    let mut bad_cv = tx.clone();
    bad_cv.outputs[0].cv[0][0] ^= 1;
    assert!(bad_cv.validate(&ledger).is_err());
    let mut bad_serial = tx.clone();
    bad_serial.inputs[0].serial.0[0][0] ^= 1;
    assert!(bad_serial.validate(&ledger).is_err());

    let raw = tx.to_bytes();
    let parsed = TransferTx::from_slice(&raw).expect("parse");
    assert_eq!(parsed.body_bytes(), tx.body_bytes());
    parsed.validate(&ledger).expect("parsed validate");

    let sid = serial_id_v9(&note.serial);
    assert!(ledger.mark_spent(&sid).expect("mark"));
    assert_eq!(
        tx.validate(&ledger),
        Err(sq_chain::tx::TxError::DoubleSpend)
    );
    drop(ledger);

    let reopened = sq_chain::ledger::FileLedger::open(&dir).expect("reopen");
    assert!(reopened.contains_serial(&sid));
    assert!(reopened.get_note(&leaf).is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn live_adversarial_bindings() {
    run_big(live_adversarial_body);
}

fn live_adversarial_body() {
    let dir = scratch("adversarial");
    let mut ledger = sq_chain::ledger::FileLedger::open(&dir).expect("ledger");
    let note = build_note(1000, &[41; 32], &[42; 32], CHAIN).expect("note");
    let leaf = ledger
        .insert_note(&NoteRecord::new(note.cv, note.cm, note.pk.0))
        .expect("insert");
    let path = ledger.path(&leaf).expect("path");
    let out = build_output(993, &note.pk.0, &[43; 32]).expect("output");
    let inputs = vec![V9TxInput::new(note, path)];
    let outputs = vec![out];
    let mut tx = None;
    for i in 0..200u32 {
        if let Ok(candidate) = TransferTx::prove(
            inputs.clone(),
            outputs.clone(),
            7,
            CHAIN,
            &ledger.root(),
            &salt(i),
            &ENTROPY,
        ) {
            tx = Some(candidate);
            break;
        }
    }
    let tx = tx.expect("proof");
    tx.validate(&ledger).expect("honest");

    let mut bad = tx.clone();
    bad.outputs[0].cm[0][0] ^= 1;
    assert!(bad.validate(&ledger).is_err());
    let mut bad = tx.clone();
    bad.outputs[0].recipient[0][0] ^= 1;
    assert!(bad.validate(&ledger).is_err());
    let mut bad = tx.clone();
    bad.fee += 1;
    assert!(bad.validate(&ledger).is_err());
    let mut bad = tx.clone();
    bad.cid.push(0);
    assert!(bad.validate(&ledger).is_err());
    let mut bad = tx.clone();
    bad.inputs[0].leaf[0] ^= 1;
    assert_eq!(
        bad.validate(&ledger),
        Err(sq_chain::tx::TxError::BadMembership)
    );
    let mut bad = tx.clone();
    bad.inputs.push(bad.inputs[0].clone());
    assert_eq!(
        bad.validate(&ledger),
        Err(sq_chain::tx::TxError::DuplicateSerial)
    );

    let raw = tx.to_bytes();
    for cut in [0, 1, 4, raw.len() / 2, raw.len() - 1] {
        assert!(TransferTx::from_slice(&raw[..cut]).is_err(), "cut {cut}");
    }
    let mut bad_raw = raw.clone();
    bad_raw[0] ^= 1;
    assert!(TransferTx::from_slice(&bad_raw).is_err());
    let mut bad_raw = raw;
    let last = bad_raw.len() - 1;
    bad_raw[last] ^= 1;
    if let Ok(parsed) = TransferTx::from_slice(&bad_raw) {
        assert!(parsed.validate(&ledger).is_err());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v9_model_and_wallet_agree() {
    let note = build_note(500, &[21; 32], &[22; 32], CHAIN).expect("note");
    let mut wallet = Wallet::new();
    let idx = wallet.receive(&[21; 32]).expect("receive");
    assert_eq!(wallet.address(idx).expect("address"), note.pk);
    assert_eq!(wallet.serial(idx, CHAIN).expect("serial"), note.serial);
    let sk = wallet.spend_key(idx).expect("spend");
    assert_eq!(sk.0, note.sk.0);
    assert!(wallet.spend_key(idx).is_err());
}

#[test]
fn v9_model_tx_validates_against_ledger() {
    run_big(model_tx_body);
}

fn model_tx_body() {
    let dir = scratch("model");
    let mut ledger = sq_chain::ledger::FileLedger::open(&dir).expect("ledger");
    let note = build_note(1000, &[31; 32], &[32; 32], CHAIN).expect("note");
    let leaf = ledger
        .insert_note(&NoteRecord::new(note.cv, note.cm, note.pk.0))
        .expect("insert");
    let path = ledger.path(&leaf).expect("path");
    let out = build_output(993, &note.pk.0, &[33; 32]).expect("output");
    let inputs = vec![V9TxInput::new(note, path)];
    let outputs = vec![out];
    let mut made = None;
    for i in 0..200u32 {
        if let Ok(tx) = V9Tx::prove(
            inputs.clone(),
            outputs.clone(),
            7,
            CHAIN,
            &ledger.root(),
            &salt(i),
            &ENTROPY,
        ) {
            made = Some(tx);
            break;
        }
    }
    let tx = made.expect("model proof");
    tx.validate_consensus(CHAIN, &ledger.root(), &std::collections::HashSet::new())
        .expect("model validate");
    let _ = CTX;
    let _ = tx_ctx(CHAIN, &ledger.root());
    let _ = std::fs::remove_dir_all(&dir);
}
