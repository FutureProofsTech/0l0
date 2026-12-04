// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nul0 (FutureProofsTech). See LICENSE.

//! Byte-identical `R_mixed` differential gate: Rust vs independent Python model.
//!
//! Machine-local gate (requires `python3`; this PC guarantees it). Runs
//! `tools/diff_mixed.py` (2 byte-identical proofs + mutant agreement) and
//! fails on any mismatch or nonzero exit.

#![allow(clippy::missing_panics_doc)]

use std::process::Command;

#[test]
fn python_model_mixed_byte_identical() {
    let out: std::process::Output = Command::new("python3")
        .arg("tools/diff_mixed.py")
        .output()
        .expect("python3 must run tools/diff_mixed.py on this PC");
    let log: String =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "mixed differential failed:\n{log}");
    assert!(
        log.contains("byte-identical"),
        "missing differential line:\n{log}"
    );
}
