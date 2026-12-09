# Executable Red-Team Critique (Tier T4): Duplicate-Commit Minting, Unenforced 15% Cap, `u128` Overflow & Merkle Verifier Forgery in `RFC-004` (PR #40)

- **Target Open RFC:** `RFC-004` (Active Proposal: PR #40 @ `2837122068526a577f1acbf3af492c93aa7e13cd`)
- **Reward Tier:** `T4 — Executable Red-Team Break` (First Reproducible Break per [`INCENTIVES.md`](../../INCENTIVES.md) & [`SECURITY.md`](../../SECURITY.md))
- **Author(s):** `@moxingddyp`
- **Assisted-by:** `Antigravity (Gemini)`
- **Status:** Executable Red-Team Break & Verified Reference Fix
- **Base USDC Payout Address (EIP-55):** `0x74bCC524E9371BaBc267ca0635773c258223E323`

---

## 1. Executive Summary

PR #40 (`rfc(004): Zero-Founder 2.5% Work-Earned Genesis Merkle Launch & Audit Crate`, commit `2837122`) proposes `crates/launch-audit` as the deterministic consensus auditor for the `2.50%` (`525,000` coin) Model B work-earned genesis Merkle root.

This Red-Team submission provides **five deterministic, executable breaks** against PR #40's `crates/launch-audit/src/merkle.rs`, verified in [`crates/redteam-rfc004`](../../crates/redteam-rfc004/src/lib.rs) (zero external dependencies, Gate `G0`–`G3` compliant) and directly reproducible against PR #40 (`0 passed; 5 failed`):

| # | Severity | Defect | Root Cause in PR #40 (`2837122`) | Impact |
| :--- | :--- | :--- | :--- | :--- |
| **1A** | **CRITICAL** | **Non-Adjacent Duplicate Commit Minting Bypass** | `merkle.rs:236, 256` sorts by `(pr_number, id)` instead of `(pr_number, commit_sha)` and checks only `sorted[i - 1]`. | Inserting any intermediate `id` on the same PR (`PAY-0001: shaA`, `PAY-0002: shaB`, `PAY-0003: shaA`) bypasses deduplication and awards **2× genesis allocation** (`35T` base units out of `52.5T`) to the exact same commit. |
| **1B** | **CRITICAL** | **Hex-Case Duplicate Commit Multiplication (`2^k×`)** | `merkle.rs:244, 256` accepts mixed-case hex (`is_ascii_hexdigit()`) while comparing commit SHAs with case-sensitive `==`. | Submitting `"5d89a2..."` and `"5D89A2..."` passes `audit_and_build_genesis`, allowing up to `2^k` duplicate credits per merged git commit SHA. |
| **2** | **HIGH** | **15% Single-Contributor Concentration Cap Is Dead Code** | `merkle.rs:14-16` exports `SINGLE_CONTRIBUTOR_MAX_BPS = 1_500` and `CONCENTRATION_CAP_MIN_CONTRIBUTORS = 20`, but neither constant is referenced in `audit_and_build_genesis`. | In a 25-contributor ledger (`>= 20`), a single handle (`whale`) captures **`51,269,531,250,000` base units (`97.66%` of the entire genesis pool)** — **6.5× over the advertised 15% cap (`7,875,000,000,000`)**. |
| **3** | **HIGH** | **`u128` Multiplication Overflow: Debug Panic & Release Allocation Corruption** | `merkle.rs:285-286` computes `((e.credit_points as u128) * micro_budget) / micro_raw` where `micro_budget = (major_raw * 10_000) / 9`. | Valid `u64` point totals (`major_raw = 2^60`, `T1 = 2^60`, sum `2^61 < u64::MAX`) overflow `u128::MAX` (`~1.47e39 > 3.40e38`): **debug panics** at `merkle.rs:282`, while **release silently wraps** and corrupts allocations. |
| **4** | **MEDIUM** | **Merkle Verifier Accepts Internal Nodes & Depth-0 Root** | `merkle.rs:198-211` `verify_merkle_proof` accepts raw `[u8; 32]` digests without enforcing `LEAF_DOMAIN (0x00)` hashing or tree cardinality bounds. | Internal node `N01 = hash_internal_node(L0, L1)` verifies as a valid leaf with 1-step proof `[Right: N23]`, and `(root, &[], root)` returns `true` for any multi-leaf tree. |

---

## 2. Reproducible Verification & Verified Reference Fix

### A. Running the Self-Contained Verification Harness on `main` (Passes CI Gates `G0`–`G3`)

```bash
cargo test -p redteam-rfc004 -- --nocapture
cargo test --workspace --locked
```

[`crates/redteam-rfc004/src/lib.rs`](../../crates/redteam-rfc004/src/lib.rs) ships:
1. `pr40_vulnerable`: verbatim reproduction of PR #40's `audit_and_build_genesis` and `verify_merkle_proof`,
2. `fixed_reference`: hardened implementation fixing all 5 defects:
   - Enforces canonical lowercase 40-char hex and global `HashSet` deduplication on `commit_sha` (Eliminates Breaks 1A & 1B),
   - Enforces `SINGLE_CONTRIBUTOR_MAX_BPS = 1_500` per case-folded GitHub handle once `>= 20` distinct contributors exist, burning excess above 15% (Eliminates Break 2),
   - Partitions `target_pool_base_units` directly into `micro_pool` (10%) and `major_pool` (90%) when clamped, keeping every intermediate product `< 2^46 * 2^64 = 2^110 << 2^128` — provably overflow-free for all `u64` inputs (Eliminates Break 3),
   - Replaces raw-digest proof checking with `verify_genesis_leaf_proof(leaf: &GenesisLeaf, proof, expected_root, leaf_count)` enforcing `LEAF_DOMAIN (0x00)` internally and rejecting empty proofs for `leaf_count > 1` (Eliminates Break 4).

### B. Direct Failure Reproduction Against PR #40 (`2837122`)

Checking out PR #40 (`git fetch origin pull/40/head:pr-40 && git checkout pr-40`) and running the 5 tests directly against `launch_audit::merkle` deterministically yields **`0 passed; 5 failed`** (`pr40_break_1a`, `pr40_break_1b`, `pr40_break_2`, `pr40_break_3` panicking at `merkle.rs:282:13`, and `pr40_break_4`).
