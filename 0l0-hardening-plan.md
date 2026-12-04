# 0l0 Hardening Plan: From Prototype to Blockchain-Grade

Repository: https://github.com/FutureProofsTech/0l0

Each phase has a **gate**. Do not start the next phase until the gate is passed.

**Speed rule for every phase:** no change may regress verifier p50 (80 µs) or prover p50 (184 µs) by more than an agreed budget (for example 10%). Enforce this with a CI benchmark check.

---

## Phase 0: Define the target (week 1)

1. **Write the exact statement** the blockchain needs to prove (hidden amounts, ownership, identity). Check whether `R*` (`A·w = y`, ternary `w`, `⟨w,w⟩ = t`) actually covers it. If not, stop and redesign the relation first.
2. **Write a threat model** covering: forged proof (inflation or theft), privacy break, DoS, consensus split, and replay across chains.
3. **Set security targets**: at least 128-bit classical and about 100-bit quantum (Core-SVP) for both binding (MSIS) and hiding (MLWE), and soundness error at most 2^-128.
4. **Freeze a performance baseline**: record the benchmark numbers, hardware, and compiler as the reference.

**Gate:** signed-off statement, threat model, targets, and baseline.

---

## Phase 1: Fix the cryptographic foundation (weeks 2-6)

1. **Re-estimate parameters** with `lattice-estimator` for MSIS and MLWE, including the module-lattice attack surface for the splitting-friendly `q`. Replace the closed-form Core-SVP script as the authority.
2. **Choose new parameters** (ring degree, module rank, modulus, norm bounds) to meet the targets. Measure the cost in proof size and speed, and accept it only if the budget holds. The verifier has a large margin, so use it.
3. **Write a QROM soundness argument**, not just ROM, since the claim is post-quantum. Document the exact loss in the bound.
4. **Complete the reduction story**: close the open items O1/O2 in the whitepaper, or state clearly what is only heuristic.
5. **Make matrix `A` nothing-up-my-sleeve**: derive it from a public, documented seed (for example a hash of a fixed string), publish the derivation, and add a test that recomputes it.
6. **Fix the nonce/salt design**: derive the masking randomness as `XOF(witness || salt || OS randomness)` so a caller mistake cannot leak the witness. Add a test showing reused salts do not break hiding.
7. **Bind the proof to context**: include chain ID, protocol version, full statement, and parameters in the transcript, with strict domain separation and length-prefixing.

**Gate:** parameters and proofs reviewed in writing by at least one independent cryptographer; benchmarks within budget.

---

## Phase 2: Harden the implementation (weeks 4-10, overlaps Phase 1)

1. **Canonical encoding everywhere**: reject any non-canonical coefficient (`>= q`), wrong length, or non-zero reserved byte. Add one test per decoding rule.
2. **Formal bounds checking** of all ring and norm arithmetic with Kani or a similar tool, so release builds need no runtime overflow checks.
3. **Constant-time review**: inspect generated assembly for secret-dependent branches or indexing on the target compilers, and add `dudect`-style timing tests to CI.
4. **Expand testing**:
   - Structure-aware fuzzing of the prover as well as the verifier.
   - Mutation testing (`cargo-mutants`) to prove the tests catch real changes.
   - Property tests for completeness, soundness rejection, and serialization round trips.
   - A larger known-answer test-vector suite.
5. **BLAKE3 check**: compare the from-scratch implementation against the reference on large and unusual inputs, not only the 11 KATs.
6. **Supply chain**: pin the toolchain, require signed tags, build reproducibly, and generate the SBOM in CI.

**Gate:** all tests green, zero open findings, benchmark budget still met.

---

## Phase 3: Blockchain integration readiness (weeks 8-14)

1. **Second independent implementation** (different team or language), validated by differential testing against the first. This protects against consensus bugs.
2. **Determinism suite**: identical accept/reject results on x86_64, ARM64, wasm, and big-endian emulation, over a large corpus of valid and invalid proofs.
3. **DoS limits**: strict input size limits, and a test showing an invalid proof never costs more than a valid one to reject.
4. **Non-malleability audit**: confirm no two distinct byte strings verify for the same statement, or define the transaction ID so malleability is harmless.
5. **Crypto-agility plan**: versioned format (already present), a documented upgrade path, and an emergency procedure if a flaw is found.
6. **Resolve licensing**: decide whether GPL-3.0-or-later fits the target clients, or obtain an alternative license.

**Gate:** two implementations agree on a large corpus; integration review passed.

---

## Phase 4: External validation (weeks 12-26)

1. **Commission an independent audit** from a firm or team with lattice-cryptography experience, covering the paper, the parameters, and the code.
2. **Fix every finding**, re-test, and publish a response log.
3. **Publish the papers** and invite academic review, since public scrutiny finds what private review misses.
4. **Launch a bug bounty** sized to the value at risk, with a clear scope and disclosure policy (a dedicated security contact, not only public issues).

**Gate:** audit complete with all critical and high findings closed; no unresolved cryptographic objections.

---

## Phase 5: Staged rollout (months 6-12)

1. **Public testnet** for several months, with monitoring and incident drills.
2. **Mainnet with limits** (caps on value, kill switch or migration path) at first.
3. **Raise limits gradually** only after a defined period without incidents.
4. **Continuous maintenance**: re-run the lattice estimator when new attacks are published, rerun fuzzing and benchmarks on every release, and re-audit after any change to parameters or the protocol.

---

## Ongoing rules

- Every security claim needs a reproducible test or document, as the repo already does well.
- Every change goes through review by someone other than its author.
- Benchmarks run in CI on every commit, with a hard failure on regression.
- Never ship unaudited changes to cryptographic code.

---

## Progress checklist

- [ ] Phase 0: statement, threat model, targets, baseline
- [ ] Phase 1: parameters, QROM argument, matrix derivation, nonce design, context binding
- [ ] Phase 2: canonical encoding, formal bounds, constant-time review, expanded testing, supply chain
- [ ] Phase 3: second implementation, determinism suite, DoS limits, non-malleability, agility, licensing
- [ ] Phase 4: audit, publication, bug bounty
- [ ] Phase 5: testnet, limited mainnet, gradual limit increases
