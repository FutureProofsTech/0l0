// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! v9 mixed integration: wire pins, determinism, statement binding,
//! mutation sample, prover-side witness-class refusal.

#![allow(clippy::missing_panics_doc)]
#![allow(clippy::many_single_char_names)]

use sq_pq::error::Error;
use sq_pq::v9::mixed::{
    check_relation_in, derive_mats_in, derive_mats_out, prepare_in, prepare_out, prove_in_prepared,
    prove_out_prepared, sample_in_for, sample_out_for, verify_in_prepared, verify_out_prepared,
    MixedProofIn, MixedProofOut, M_IN_BYTES, M_OUT_BYTES,
};

const CTX: &[u8] = b"v9-mixed-integration";
const ENTROPY: [u8; 32] = [0xC3; 32];

fn prove_in_ok(
    prep: &sq_pq::v9::mixed::PreparedIn,
    w: &sq_pq::v9::mixed::WitnessIn,
    s: &sq_pq::v9::mixed::StmtIn,
) -> (MixedProofIn, [u8; 32]) {
    for i in 0..500u32 {
        let mut salt: [u8; 32] = [0x31; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if let Ok(p) = prove_in_prepared(prep, w, s, &salt, CTX, &ENTROPY) {
            return (p, salt);
        }
    }
    panic!("no input salt");
}

fn prove_out_ok(
    prep: &sq_pq::v9::mixed::PreparedOut,
    w: &sq_pq::v9::mixed::WitnessOut,
    s: &sq_pq::v9::mixed::StmtOut,
) -> (MixedProofOut, [u8; 32]) {
    for i in 0..500u32 {
        let mut salt: [u8; 32] = [0x32; 32];
        salt[..4].copy_from_slice(&i.to_le_bytes());
        if let Ok(p) = prove_out_prepared(prep, w, s, &salt, CTX, &ENTROPY) {
            return (p, salt);
        }
    }
    panic!("no output salt");
}

#[test]
fn mixed_wire_and_roundtrip() {
    assert_eq!(M_IN_BYTES, 28_361);
    assert_eq!(M_OUT_BYTES, 16_297);
    let mi = derive_mats_in(&[11; 32]).expect("mats");
    let mo = derive_mats_out(&[11; 32]).expect("mats");
    let pi = prepare_in(&mi);
    let po = prepare_out(&mo);
    let (wi, si) = sample_in_for(&mi, &[22; 32]);
    let (wo, so) = sample_out_for(&mo, &si.pk, &[23; 32]);
    assert!(check_relation_in(&mi, &wi, &si));
    assert!(sq_pq::v9::mixed::check_relation_out(&mo, &wo, &so));
    let (pin, _) = prove_in_ok(&pi, &wi, &si);
    let (pout, _) = prove_out_ok(&po, &wo, &so);
    assert_eq!(pin.to_bytes().len(), M_IN_BYTES);
    assert_eq!(pout.to_bytes().len(), M_OUT_BYTES);
    verify_in_prepared(&pi, &si, &pin, CTX).expect("input verifies");
    verify_out_prepared(&po, &so, &pout, CTX).expect("output verifies");
    // Cross-context and cross-version reject.
    assert!(verify_in_prepared(&pi, &si, &pin, b"other").is_err());
    let mut raw = pin.to_bytes();
    raw[0] = 8;
    assert!(MixedProofIn::from_slice(&raw).is_err());
    let mut raw = pout.to_bytes();
    raw[0] = 8;
    assert!(MixedProofOut::from_slice(&raw).is_err());
}

#[test]
fn mixed_determinism_and_entropy() {
    let mi = derive_mats_in(&[11; 32]).expect("mats");
    let pi = prepare_in(&mi);
    let (wi, si) = sample_in_for(&mi, &[22; 32]);
    let (p, salt) = prove_in_ok(&pi, &wi, &si);
    let p2 = prove_in_prepared(&pi, &wi, &si, &salt, CTX, &ENTROPY).expect("replay");
    assert_eq!(p.to_bytes(), p2.to_bytes());
    let p3 = prove_in_prepared(&pi, &wi, &si, &salt, CTX, &[0xD3; 32]).expect("new entropy");
    assert_ne!(p.to_bytes(), p3.to_bytes());
    verify_in_prepared(&pi, &si, &p3, CTX).expect("new entropy verifies");
    assert_eq!(
        prove_in_prepared(&pi, &wi, &si, &salt, CTX, &[0; 32]),
        Err(Error::EntropyRequired)
    );
}

#[test]
fn mixed_statement_and_mutation_binding() {
    let mi = derive_mats_in(&[11; 32]).expect("mats");
    let mo = derive_mats_out(&[11; 32]).expect("mats");
    let pi = prepare_in(&mi);
    let po = prepare_out(&mo);
    let (wi, si) = sample_in_for(&mi, &[22; 32]);
    let (wo, so) = sample_out_for(&mo, &si.pk, &[23; 32]);
    let (pin, _) = prove_in_ok(&pi, &wi, &si);
    let (pout, _) = prove_out_ok(&po, &wo, &so);

    let mut s = si;
    s.cv[0][0] ^= 1;
    assert!(verify_in_prepared(&pi, &s, &pin, CTX).is_err());
    let mut s = si;
    s.cm[0][0] ^= 1;
    assert!(verify_in_prepared(&pi, &s, &pin, CTX).is_err());
    let mut s = si;
    s.pk[0][0] ^= 1;
    assert!(verify_in_prepared(&pi, &s, &pin, CTX).is_err());
    let mut s = si;
    s.n[0][0] ^= 1;
    assert!(verify_in_prepared(&pi, &s, &pin, CTX).is_err());

    let mut s = so;
    s.recipient[0][0] ^= 1;
    assert!(verify_out_prepared(&po, &s, &pout, CTX).is_err());
    let mut s = so;
    s.cv[0][0] ^= 1;
    assert!(verify_out_prepared(&po, &s, &pout, CTX).is_err());

    // Wrong matrices (same dimensions) reject.
    let other = prepare_in(&derive_mats_in(&[99; 32]).expect("mats"));
    assert!(verify_in_prepared(&other, &si, &pin, CTX).is_err());

    // Sampled byte mutations over every region reject.
    let raw = pin.to_bytes();
    let mut positions: Vec<usize> = (1..M_IN_BYTES).step_by(97).collect();
    positions.extend([
        1, 31, 32, 127, 128, 129, 327, 328, 329, 28_327, 28_328, 28_359,
    ]);
    positions.sort_unstable();
    positions.dedup();
    for idx in positions {
        if idx >= M_IN_BYTES {
            continue;
        }
        let mut tmp = raw;
        tmp[idx] ^= 1 << (idx % 8);
        let res =
            MixedProofIn::from_slice(&tmp).and_then(|pp| verify_in_prepared(&pi, &si, &pp, CTX));
        assert!(res.is_err(), "input mutant {idx} accepted");
    }
    let raw = pout.to_bytes();
    let mut positions: Vec<usize> = (1..M_OUT_BYTES).step_by(97).collect();
    positions.extend([1, 31, 32, 63, 64, 65, 263, 264, 265, 16_263, 16_264, 16_295]);
    positions.sort_unstable();
    positions.dedup();
    for idx in positions {
        if idx >= M_OUT_BYTES {
            continue;
        }
        let mut tmp = raw;
        tmp[idx] ^= 1 << (idx % 8);
        let res =
            MixedProofOut::from_slice(&tmp).and_then(|pp| verify_out_prepared(&po, &so, &pp, CTX));
        assert!(res.is_err(), "output mutant {idx} accepted");
    }
}

#[test]
fn mixed_witness_classes_refuse() {
    let mi = derive_mats_in(&[11; 32]).expect("mats");
    let mo = derive_mats_out(&[11; 32]).expect("mats");
    let pi = prepare_in(&mi);
    let po = prepare_out(&mo);
    let (wi, si) = sample_in_for(&mi, &[22; 32]);
    let (wo, so) = sample_out_for(&mo, &si.pk, &[23; 32]);
    let salt: [u8; 32] = [7; 32];
    let cases: Vec<sq_pq::v9::mixed::WitnessIn> = {
        let mut v = Vec::new();
        let mut w = wi.clone();
        w.b[0] = 2;
        v.push(w);
        let mut w = wi.clone();
        w.a[0] = w.a[0].wrapping_add(1);
        v.push(w);
        let mut w = wi.clone();
        w.a[1] = 1;
        v.push(w);
        let mut w = wi.clone();
        w.sk[0][0] = 2;
        v.push(w);
        let mut w = wi.clone();
        w.ev[0][0] = 6;
        v.push(w);
        let mut w = wi;
        w.en[0][0] = 6;
        v.push(w);
        v
    };
    for w in &cases {
        assert_eq!(
            prove_in_prepared(&pi, w, &si, &salt, CTX, &ENTROPY),
            Err(Error::UnsatisfiedRelation)
        );
    }
    let mut w = wo;
    w.rm[0][0] = 2;
    assert_eq!(
        prove_out_prepared(&po, &w, &so, &salt, CTX, &ENTROPY),
        Err(Error::UnsatisfiedRelation)
    );
}
