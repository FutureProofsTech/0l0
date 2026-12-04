#![no_main]
use libfuzzer_sys::fuzz_target;
use sq_pq::v9::mixed::{derive_mats_in, prepare_in, prepare_out, MatsOut, StmtIn, StmtOut};
use sq_pq::v9::transfer::{verify_transfer, TransferProof, TransferStmt};
use std::sync::OnceLock;

struct Ctx {
    pin: sq_pq::v9::mixed::PreparedIn,
    pout: sq_pq::v9::mixed::PreparedOut,
    stmt: TransferStmt,
}

fn ctx() -> &'static Ctx {
    static C: OnceLock<Ctx> = OnceLock::new();
    C.get_or_init(|| {
        let mi = derive_mats_in(&[0x5A; 32]).expect("mats");
        let mo = MatsOut::from_boxed(mi.av.clone(), mi.am.clone(), mi.apk.clone());
        let zero = [[0u32; 64]; 20];
        Ctx {
            pin: prepare_in(&mi),
            pout: prepare_out(&mo),
            stmt: TransferStmt::new(
                vec![StmtIn::new(zero, zero, zero, zero)],
                vec![StmtOut::new(zero, zero, zero)],
                0,
            ),
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let c = ctx();
    if let Ok(p) = TransferProof::from_slice(data) {
        let _ = verify_transfer(&c.pin, &c.pout, &c.stmt, &p, b"fuzz");
    }
});
