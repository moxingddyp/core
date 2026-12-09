# Executable Red-Team Critique (Tier T4): 33.3% `Keccak-f[1600]` Midstate Shortcut & Non-Canonical `n_bits` Malleability in `RFC-002` (PR #39)

- **Target Open RFC:** `RFC-002` (Active Proposal: PR #39 @ `53f2d5510a51f2b0299cf26364eb859f810f3baf`)
- **Reward Tier:** `T4 — Executable Red-Team Break` (First Reproducible Break per [`INCENTIVES.md`](../../INCENTIVES.md) & [`SECURITY.md`](../../SECURITY.md))
- **Author(s):** `@moxingddyp`
- **Assisted-by:** `Antigravity (Gemini)`
- **Status:** Executable Red-Team Break, Empirical Benchmark & Verified Reference Fix
- **Base USDC Payout Address (EIP-55):** `0x74bCC524E9371BaBc267ca0635773c258223E323`

---

## 1. Executive Summary

PR #39 (`rfc(002): SHA3-256d Dedicated-ASIC Proof of Work, 51% Hyperscaler Cost Model & Clean-Room Benchmark`, commit `53f2d55`) defines a 144-byte header `BlockHeader144` hashed with `SHA3-256d`, explicitly claiming in `crates/pow-bench/src/lib.rs:154-158`:

> *"For a 144-byte block header, requires exactly 3 `Keccak-f[1600]` permutations (`2` to absorb 144 bytes at `r = 136`, plus `1` to re-hash the 32-byte inner digest), **preventing fixed-prefix inner-sponge shortcuts**..."*

This Red-Team submission provides **two deterministic, executable breaks** against PR #39, backed by a zero-dependency Rust harness and release-mode empirical benchmark in [`crates/redteam-rfc002`](../../crates/redteam-rfc002/src/lib.rs) (Gate `G0`–`G3` compliant):

| # | Severity | Defect | Root Cause in PR #39 (`53f2d55`) | Verified Impact |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **HIGH** | **33.3% `Keccak-f[1600]` Midstate Shortcut Over `2^64` Nonces** | `BlockHeader144::encode_144` (`lib.rs:183-193`) places `nonce[0..32]` at bytes `112..144`, straddling the `SHA3-256` sponge rate boundary `r = 136`. Bytes `0..136` cover all fixed fields + `nonce[0..24]`, leaving `nonce[24..32]` (64 bits = `2^64` nonces) in block 1. | Caching the 200-byte state after 1 permutation reduces per-hash work from **3** to **2 `Keccak-f[1600]` permutations** (`-33.33%` permutations, **1.40× measured single-core CPU speedup** and **1.50× pipelined ASIC energy/area advantage**) with bit-for-bit identical digests across `2^64` nonces — directly falsifying PR #39's no-shortcut claim. |
| **2** | **MEDIUM** | **Non-Canonical Compact `n_bits` Encoding Malleability** | `expand_compact_target` (`lib.rs:243-283`) accepts arbitrary leading-zero mantissa encodings without canonical round-trip validation (and contains an unreachable overflow branch at line 270). | Distinct `n_bits` fields expand to identical 256-bit targets (e.g., `0x2000_0001 == 0x1f00_0100 == 0x1e01_0000`, and `0x0400_0001 == 0x0300_0100 == 0x0201_0000`), creating consensus ambiguity between `n_bits` equality and expanded-target equality. |

---

## 2. Empirical Benchmark & Technical Breakdown

### Break 1: Fixed-Prefix Midstate Shortcut (`pow-bench/src/lib.rs:154-193`)

`BlockHeader144` byte layout in PR #39:
- Bytes `0..112`: `version` (4B) + `prev_block_hash` (32B) + `tx_merkle_root` (32B) + `witness_commitment_root` (32B) + `timestamp` (8B) + `n_bits` (4B)
- Bytes `112..136`: `nonce[0..24]` (192 bits — still inside first `136`-byte sponge rate block)
- Bytes `136..144`: **`nonce[24..32]` (64 bits = `18,446,744,073,709,551,616` nonces entirely inside block 1!)**

A miner absorbs bytes `0..136` **once** (1 `Keccak-f[1600]` permutation), clones the 200-byte state, and sweeps `nonce[24..32]` across `2^64` candidates using only **2 `Keccak-f[1600]` permutations per hash** (1 for the final 8-byte padded block + 1 for the outer `SHA3-256`).

Reproducible release benchmark (`cargo run --release --locked -p redteam-rfc002`, `100,000` hashes on single x86_64 core):

| Method | `Keccak-f[1600]` Permutations (`100k` hashes) | Measured Latency | Measured Throughput | Relative Advantage |
| :--- | ---: | ---: | ---: | :--- |
| Naive PR #39 `BlockHeader144::pow_hash` | `300,000` (`3.00 / hash`) | `1,901.8 ns/hash` | `525,811 H/s` | `1.00×` baseline |
| **`MidstateMiner` (`nonce[24..32]` sweep)** | **`200,001` (`2.00 / hash`)** | **`1,353.6 ns/hash`** | **`738,763 H/s`** | **`-33.33%` perms / `1.40×` CPU speedup** |

In dedicated 5nm Keccak ASICs (PR #39's own target hardware), cutting 3 pipeline stages to 2 saves **33.3% silicon area and energy per hash**, creating a hidden 50% hashrate-per-watt advantage for non-naive miners unless the spec either acknowledges 2-permutation midstate mining or fixes the header layout.

### Break 2: Non-Canonical `n_bits` Encodings (`pow-bench/src/lib.rs:243-283`)

In PR #39:
- `expand_compact_target(0x2000_0001)` == `expand_compact_target(0x1f00_0100)` == `expand_compact_target(0x1e01_0000)` == `[0x00, 0x00, 0x01, 0x00, ...]`
- `expand_compact_target(0x0400_0001)` == `expand_compact_target(0x0300_0100)` == `expand_compact_target(0x0201_0000)` == `[0x00, ..., 0x01, 0x00]`

If header validation checks `pow_hash <= expand_compact_target(header.n_bits)` while DAA comparison checks expanded targets instead of bit-exact canonical `n_bits`, multiple distinct 144-byte headers encode the exact same difficulty target.

---

## 3. Reproducible Verification & Verified Reference Fixes

```bash
# Run deterministic unit tests (passes CI Gates G0-G3)
cargo test -p redteam-rfc002 -- --nocapture
cargo test --workspace --locked

# Reproduce the 100,000-hash 3-perm vs 2-perm wall-clock benchmark
cargo run --release --locked -p redteam-rfc002
```

[`crates/redteam-rfc002/src/lib.rs`](../../crates/redteam-rfc002/src/lib.rs) includes verified fixes for both defects:
1. **`fixed_reference::encode_144_nonce_first`**: Places the 32-byte `nonce` at bytes `0..32` (first sponge block `0..136`), so every single nonce bit flip invalidates block 0 and mathematically enforces all **3 `Keccak-f[1600]` permutations per hash** with zero midstate reuse.
2. **`fixed_reference::expand_compact_target_canonical` + `compress_target_canonical`**: Enforces exact 1-to-1 canonical `n_bits` round-trip (`compress(expand(n_bits)) == n_bits`), rejecting `0x2000_0001`, `0x1f00_0100`, `0x0400_0001`, and `0x0300_0100` while preserving canonical `0x1e01_0000`, `0x0201_0000`, and `0x1f00_ffff`.
