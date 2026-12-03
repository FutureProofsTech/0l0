#![no_main]
use libfuzzer_sys::fuzz_target;
use sq_pq::v9::mixed::{MixedProofIn, MixedProofOut};
use sq_pq::v9::transfer::TransferProof;

// v9 parsers must reject arbitrary bytes without panicking; only the
// exact wire lengths reach allocation.
fuzz_target!(|data: &[u8]| {
    let _ = MixedProofIn::from_slice(data);
    let _ = MixedProofOut::from_slice(data);
    let _ = TransferProof::from_slice(data);
});
