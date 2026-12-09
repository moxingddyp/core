# `slh-dsa-fips205` (RFC-003 NIST FIPS 205 `SLH-DSA-SHA2-128s` & Canonical L1 Templates)

Clean-room, zero-external-dependency Rust implementation of **NIST FIPS 205 `SLH-DSA-SHA2-128s`**, canonical anti-replay segregated-witness L1 spend templates, and a reproducible single-core commodity CPU benchmark harness supporting [`RFC-003`](../../rfcs/003-pq-cryptography-and-privacy.md).

## Scope

1. **Standards-Compliant NIST FIPS 205 `SLH-DSA-SHA2-128s` (`src/fips205.rs`):**
   - Exact FIPS 205 Table 2 parameters: `n = 16`, `h = 63`, `d = 7`, `h' = 9`, `a = 12`, `k = 14`, `lg_w = 4 (w = 16)`, `m = 30`, `len = 35`.
   - Exact sizes: `PK_BYTES = 32`, `SK_BYTES = 64`, `SIG_BYTES = 7,856`.
   - FIPS 205 §11.2.1 Category 1 SHA2 instantiation (`SHA-256`, `HMAC-SHA-256`, `MGF1-SHA-256`, 22-byte compressed `ADRS^c`, precomputed 64-byte `PK.seed || 0^48` midstate).
   - Pure external mode (`slh_sign`, `slh_sign_with_randomness`, `slh_verify` with domain prefix `0x00 || len(ctx) || ctx`, `ctx.len() <= 255`) and internal mode (`slh_keygen_internal`, `slh_sign_internal`, `slh_verify_internal`).
   - Zero heap allocation (`0 B` peak heap) and panic-free verification on all untrusted inputs.
   - Verified byte-for-byte against official NIST ACVP FIPS 205 vectors from `usnistgov/ACVP-Server` (`c719d09ba78c58c8a2083f0967c23fafb2e088bc`).

2. **Canonical Anti-Replay Segregated-Witness L1 Spend Templates (`src/templates.rs`):**
   - Strict `TxCore` vs `TxWitness` separation (`txid` commits only to non-witness fields; `wtxid` commits to `txid || witness`).
   - Transparent supply and value conservation (`sum(outputs) <= sum(inputs) + subsidy <= MAX_SUPPLY_ATOMS`, mirrored from `core_types::emission::MAX_SUPPLY_CAP`).
   - Domain-separated `sighash_v1` binding `tx_core_hash`, `input_index`, `prevout`, `spent_amount_atoms`, `template_hash`, `branch_tag`, and multisig `signer_index`, signed under FIPS 205 context `b"PQR-L1-SIGHASH-V1"`.
   - Four fixed ossified spend templates:
     - `P2PQH` (`0x01`)
     - `P2PQH_CLTV` (`0x02`)
     - `P2PQH_CSV` (`0x03`, enforcing `relative_blocks >= 1` and `confirm_height.checked_add(relative_blocks)`)
     - `HTLC_OR_MULTISIG` (`0x04`, enforcing `branch_tag = 0x10` 32-byte preimage + receiver signature vs `branch_tag = 0x20` `1 <= k <= n <= 15` unique template pubkeys with strictly monotonic `signer_index` witnesses).

3. **Commodity CPU Benchmark & STARK Breakeven Runner (`src/main.rs`):**
   - Measures real single-core `keygen`, `sign`, `verify`, exact `PeakAlloc` verify heap, and end-to-end template verification latencies, plus 500/1,000/2,000-input block budgets and a Phase-2 optional Mersenne31 STARK witness-aggregation breakeven table.

## Running Tests & Benchmarks

```bash
# Full workspace verification (zero warnings, locked Cargo.lock)
RUSTFLAGS="-D warnings" cargo test --workspace --locked
RUSTFLAGS="-D warnings" cargo test --workspace --locked --release

# Reproducible single-core FIPS 205 & template benchmark
cargo run --release --locked -p slh-dsa-fips205
```
