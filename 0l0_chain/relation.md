# `0l0_chain` Relation Specification (DRAFT 0 — design, not implementation)

Status: Phase 0 exit work. This directory defines the TARGET relation for
confidential transfers (`S_chain` in `docs/phase0.md`). Nothing here is
implemented; the proving protocol (`R_mixed`) is a work package defined in
`gadgets.md`. Security analysis (estimator, QROM, review) must follow per
Phases 1–2 before any implementation is trusted.

## 1. Notation

Engine ring/params are the v3 `R*` ones (`D = 64`, `q = 1073750017`):
`R_q = Z_q[X]/(X^64+1)`. All norm bounds use centered representatives.
`MAX_AMOUNT = 2^20`, `MAX_IN = 8`, `MAX_OUT = 8` (see `consensus.md`).

## 2. Keys and addresses

- Spending key: `sk ∈ R_q^4`, ternary (`‖sk‖∞ ≤ 1`).
- Address (public key): `pk = A_p·sk ∈ R_q^2`, with fixed public `A_p`
  (LWE address; hiding = ternary-secret recovery leg).
- A user holds `sk`; publishes `pk` as their address.

## 3. Notes (coins)

A note is a triple `(cv, cm, pk_r)`:

- Value commitment: `cv = A_v·rcv + a·1`, with amount `a ∈ [0, MAX_AMOUNT)`,
  randomness `rcv` uniform in `[-S_v, S_v]^640` (`S_v = 13000`, same shape
  as engine masks). KEY-FREE (no owner data) — this is what makes balance
  work.
- Note commitment: `cm = A_m·ρm + a·1 + A_p·pk_r`, binding amount `a` to
  recipient address `pk_r` (all of `ρm`, `a` secret; `pk_r` public).
- `pk_r`: recipient address the note pays to.

Ledger state: Merkle tree (BLAKE3, depth 32) over all `cm`; nullifier set
of spent serials (below).

## 4. Nullifiers

Serial for spending with key `sk`: `N = A_n·sk ∈ R_q^2` (fixed public
`A_n`). Deterministic per key (double-spend detectable), unlinkable to
any `(cv, cm)` without recovering `sk` (ternary-secret leg). Freshness:
ledger rejects duplicate `N`.

NOTE (design consequence): one key ⇒ one serial ⇒ one spend EVER per key
under this exact scheme. Key rotation per note is REQUIRED (each received
note should use a fresh address). Diversified addresses (one `sk`, many
`pk_d`) are deferred to the `R_mixed` work package — draft 0 requires
fresh keys per received note (wallet duty, consensus-enforced by
nullifier uniqueness).

## 5. Transfer statement

Public: `{cv_in[i], cm_in[i], N_in[i]}_{i<nin}`,
`{cv_out[j], cm_out[j], pk_out[j]}_{j<nout}`,
Merkle root `Rt`, chain id `cid`, tx body hash `htx`
(`nin ≤ MAX_IN`, `nout ≤ MAX_OUT`).
Witness: amounts, randomnesses, bit decompositions, spending keys.

A transfer is VALID iff ALL of:

1. **Range (outputs):** each `a_out[j] ∈ [0, MAX_AMOUNT)` (bit-proven,
   `gadgets.md` §R_bin).
2. **Range (inputs):** each `a_in[i] ∈ [0, MAX_AMOUNT)` (same; inputs were
   range-proven at creation, re-proven here — no trust in history).
3. **Balance:** `Σ_i a_in[i] = Σ_j a_out[j]` (revealed-`Δrcv` check,
   `gadgets.md` §balance).
4. **Ownership (inputs):** prover knows `sk[i]` with `A_p·sk[i] = pk_in[i]`
   (the address bound in `cm_in[i]`) and `N_in[i] = A_n·sk[i]`.
5. **Note integrity (inputs):** `cm_in[i]` opens to `(a_in[i], pk_in[i])`
   with the SAME `a_in[i]` as `cv_in[i]`.
6. **Note integrity (outputs):** `cm_out[j]` opens to `(a_out[j], pk_out[j])`
   with the SAME `a_out[j]` as `cv_out[j]`.
7. **Membership:** each `cm_in[i]` is in the tree rooted at `Rt`
   (validator-checked Merkle path — public data, no circuit proofs).
8. **Freshness:** no `N_in[i]` in the nullifier set (ledger check).
9. **Binding:** the ZK proofs bind `(cid, htx, Rt, all of the above)`
   via the ctx path (no cross-chain / cross-tx replay).

## 6. What is deliberately NOT in the relation

- Sender/recipient privacy beyond (amounts, keys): `nin/nout` counts,
  `Rt`, timing, and network metadata are public (network privacy is
  out of scope — same position as Zcash).
- Amounts above `MAX_AMOUNT`, more than 8+8 notes/tx: consensus rejects
  (overflow safety needs `n·MAX_AMOUNT < q` — `consensus.md`).
- Multi-spend keys, diversified addresses, memo fields, staking/voting:
  future drafts.
