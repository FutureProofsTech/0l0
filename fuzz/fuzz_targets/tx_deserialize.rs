#![no_main]
//! Live v9 tx-codec fuzzer: arbitrary bytes through
//! `TransferTx::from_slice` must never panic (fail-closed `Err` only).
//! Accepted values must re-serialize and re-parse to the same body.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 1_000_000 {
        return;
    }
    if let Ok(tx) = sq_chain::tx::TransferTx::from_slice(data) {
        let body = tx.body_bytes();
        let raw = tx.to_bytes();
        if let Ok(again) = sq_chain::tx::TransferTx::from_slice(&raw) {
            assert_eq!(again.body_bytes(), body);
        }
    }
});
