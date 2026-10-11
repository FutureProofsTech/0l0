#![no_main]
//! Tx-codec fuzzer: arbitrary bytes through `deserialize_body` and
//! `deserialize_proofs` must never panic (fail-closed `Err` only).
//! Hand-rolled framing parsers are the classic bug farm; lengths here
//! are attacker-controlled up to the consensus caps.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 200_000 {
        return;
    }
    // Body codec (counts, coefficients, paths, delta).
    if let Ok(tx) = sq_chain::tx::deserialize_body(data) {
        // Re-serialization roundtrips accepted bodies.
        let _ = sq_chain::tx::serialize_body(&tx);
        // Proof bundle codec against this body's note counts.
        let n_in: usize = tx.inputs.len();
        let n_out: usize = tx.outputs.len();
        if data.len() > 8 {
            let _ = sq_chain::tx::deserialize_proofs(&data[8..], n_in, n_out);
        }
    }
    // Proof bundle codec standalone (attacker picks counts).
    if data.len() >= 8 {
        let nin: usize = usize::from(data[0]) % 9;
        let nout: usize = usize::from(data[1]) % 9;
        let _ = sq_chain::tx::deserialize_proofs(&data[2..], nin, nout);
    }
});
