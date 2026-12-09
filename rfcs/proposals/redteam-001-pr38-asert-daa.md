# Executable Red-Team Critique (Tier T4): Consensus Split, Difficulty Collapse & 256-Bit Target Mismatch in `RFC-001` (PR #38)

- **Target Open RFC:** `RFC-001` (Active Proposal: PR #38 @ `e7a12eaaadff015fc528bb79e0671034c8639ea4`)
- **Reward Tier:** `T4 — Executable Red-Team Break` (First Reproducible Break per [`INCENTIVES.md`](../../INCENTIVES.md) & [`SECURITY.md`](../../SECURITY.md))
- **Author(s):** `@moxingddyp`
- **Assisted-by:** `Antigravity (Gemini)`
- **Status:** Executable Red-Team Break & Verified Reference Fix
- **Base USDC Payout Address (EIP-55):** `0x74bCC524E9371BaBc267ca0635773c258223E323`

---

## 1. Executive Summary

PR #38 (`rfc(001): Linear Nakamoto 120s Consensus, Integer ASERT-2d DAA & Lean 4 Formalization`, commit `e7a12ea`) proposes `crates/core-types/src/consensus_daa.rs` as an exact Rust implementation of its Lean 4 specification `ConsensusDaa.asertNextTarget` (`lean/consensus-daa/ConsensusDaa/ConsensusDaaSpec.lean`), explicitly claiming:

> *"Matches `ConsensusDaa.asertNextTarget` identically for all `u128` targets and signed `time_delta` values."* (`consensus_daa.rs:39-40`)

This Red-Team submission provides **four deterministic, executable breaks** against PR #38, verified in [`crates/redteam-rfc001`](../../crates/redteam-rfc001/src/lib.rs) (zero external dependencies, Gate `G0`–`G3` compliant) and directly reproducible against PR #38 with a drop-in failing `cargo test`:

| # | Severity | Defect | Root Cause in PR #38 (`e7a12ea`) | Impact |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **CRITICAL** | **Rust-vs-Lean4 Consensus Split & Difficulty-Collapse (Instamine) Attack** | `consensus_daa.rs:63-66` maps intermediate overflow `scaled_opt == None` unconditionally to `max_target`, **even when `q < 0`** (blocks mined faster than 120s). | Whenever `anchor_target > u128::MAX / 2` and `drift < 0` (even **1 second early** or during a **10-half-life hashflood**), Rust collapses target all the way to `max_target` (`u128::MAX`) instead of tightening difficulty — **up to `1,365×` easier than the Lean 4 spec**, shattering DAA monotonicity. |
| **2** | **HIGH** | **Signed Subtraction Overflow: Debug Panic & Release Silent Wrap-Around Split** | `consensus_daa.rs:51` executes unchecked `time_delta - TARGET_SPACING_SECS * (height_delta as i128)`. | On `(height_delta = 1, time_delta = i128::MIN)`, **debug builds panic** (`attempt to subtract with overflow`) while **release builds silently wrap `drift` positive** (`i128::MAX - 119`) and return `max_target` (`u128::MAX`) instead of `min_target` (`1`) — a debug-vs-release consensus split. |
| **3** | **HIGH** | **128-Bit vs. 256-Bit Target Space Incompatibility with `RFC-002` & `ConsensusDaaSpec.lean`** | `consensus_daa.rs:42-48` narrows all targets to `u128` (`< 2^128`), whereas `ConsensusDaaSpec.lean` defines `POW2_256 = 2^256` and `RFC-002` (PR #39) uses 256-bit `[u8; 32]` targets (`0x1f00_ffff ≈ 2^240`). | Any `u128` target enforces minimum difficulty `>= 2^128` hashes/block (`> 10^15×` Bitcoin's global network difficulty), making PR #38's Rust DAA **unusable for genesis, testnet, or 50-year mainnet**. |
| **4** | **MEDIUM** | **CI Gate `G2` Verification Blindspot** | `.github/workflows/ci-gates.yml:108-112` only builds `CoreLemmas`, `monetary-invariants`, and `mersenne31`. | PR #38's `lean/consensus-daa` package, `lake exe axioms`, and `vectors/consensus_daa_vectors.json` diff were **never executed by GitHub Actions CI** despite claiming CI-verified Lean 4 artifacts. |

---

## 2. Technical Breakdown & Exact Counterexamples

### Break 1: Consensus Split, Difficulty Collapse & Monotonicity Inversion (`consensus_daa.rs:60-95`)

In `ConsensusDaaSpec.lean`, `asertNextTarget` evaluates over unbounded `Nat`:

```lean
let scaled : Nat := (anchorTarget * asertPoly x) / RADIX
clampTarget minTarget maxTarget (shiftTarget scaled q)
```

In `consensus_daa.rs:60-67`, PR #38 attempts to avoid `u128` overflow by splitting `anchor_target = q_hi * RADIX + q_lo`:

```rust
let q_hi = anchor_target / RADIX;
let q_lo = anchor_target % RADIX;
let scaled_opt = q_hi
    .checked_mul(poly)
    .and_then(|a| a.checked_add((q_lo * poly) / RADIX));

let shifted = match scaled_opt {
    None => max_target,   // <--- FATAL BUG WHEN q < 0!
    Some(scaled) => { ... }
};
```

Because Euclidean remainder `r = drift.rem_euclid(172_800)` lies in `[0, 172_800)`, **any negative drift just below an integer multiple of `HALF_LIFE_SECS`** (for example, `drift = -1s`, just 1 second faster than 120s!) produces:
- `q = -1` (difficulty MUST increase / right-shift by 1 bit),
- `r = 172_799`, `x = 65_535`, `poly = asert_poly(65_535) = 131_071 ≈ 2 * RADIX`.

Therefore, `scaled = (anchor_target * poly) / RADIX ≈ 2 * anchor_target`. For **every `anchor_target > u128::MAX / 2`** (half of the entire `u128` domain!):
- `q_hi.checked_mul(poly)` exceeds `u128::MAX` and returns **`None`** BEFORE `q < 0` is ever inspected!
- PR #38 immediately returns **`max_target`** instead of right-shifting the 129-bit intermediate `scaled >> (-q)`.

#### Concrete Verified Counterexamples (`anchor = 3 * 2^126 = 255,211,775,190,703,847,597,530,955,573,826,158,592`, `min = 1`, `max = u128::MAX`)

| Scenario | Inputs `(height_delta, time_delta)` | `q` | Exact Lean 4 Spec (`ConsensusDaa.asertNextTarget`) | PR #38 Rust (`consensus_daa.rs`) | Divergence |
| :--- | :--- | ---: | ---: | ---: | :--- |
| On-schedule | `(1, 120)` (`drift = 0s`) | `0` | `255,211,775,190,703,847,597,530,955,573,826,158,592` | `255,211,775,190,703,847,597,530,955,573,826,158,592` | `0` (exact) |
| **1 second fast** | `(1, 119)` (`drift = -1s`) | `-1` | **`255,209,828,079,381,897,037,170,256,637,702,701,056`** (harder) | **`340,282,366,920,938,463,463,374,607,431,768,211,455`** (`u128::MAX`!) | **+33.3% EASIER (Monotonicity inverted!)** |
| **10 half-lives + 1s hashflood** | `(1000, -1,608,001)` (`q = -11`) | `-11` | **`249,228,347,733,771,383,825,361,578,747,756,544`** (`1,024×` harder) | **`340,282,366,920,938,463,463,374,607,431,768,211,455`** (`u128::MAX`!) | **`1,365.3×` EASIER (Total difficulty collapse!)** |

### Break 2: Signed Subtraction Overflow — Debug Panic & Release Wrap-Around Split (`consensus_daa.rs:51`)

```rust
let drift: i128 = time_delta - TARGET_SPACING_SECS * (height_delta as i128);
```

Calling `asert_next_target(1_000_000, 1, i128::MIN, 1, u128::MAX)`:
- **Debug builds (`cargo test`)**: deterministically **panics** at `crates/core-types/src/consensus_daa.rs:51:23` (`attempt to subtract with overflow`).
- **Release builds (`cargo test --release`)**: silently wraps `i128::MIN - 120` to `+i128::MAX - 119` (`q > 0`) and returns **`max_target` (`u128::MAX`)** instead of **`min_target` (`1`)** — causing both a **debug-vs-release node split** and a complete sign-flip difficulty collapse.

### Break 3: 128-Bit vs. 256-Bit Target Mismatch (`RFC-001` vs. `RFC-002`)

`RFC-001` explicitly states *"144-byte headers (aligned with `RFC-002`)"* and defines `POW2_256 = 2^256` in `ConsensusDaaSpec.lean`. In `RFC-002` (PR #39), compact targets expand to 256-bit `[u8; 32]` integers (e.g., `0x1f00_ffff = 0x0000_ffff << 224 ≈ 1.77 × 10^72`). Restricting `consensus_daa.rs` to `u128` caps every target below `2^128`, enforcing a minimum PoW difficulty of `2^256 / 2^128 = 2^128` hashes per block — impossible to mine at genesis or mainnet.

---

## 3. Reproducible Verification & Verified Reference Fix

### A. Running the Self-Contained Verification Harness on `main` (Passes CI Gates `G0`–`G3`)

```bash
cargo test -p redteam-rfc001 -- --nocapture
cargo test --workspace --locked
```

[`crates/redteam-rfc001/src/lib.rs`](../../crates/redteam-rfc001/src/lib.rs) includes:
1. `pr38_vulnerable`: exact verbatim copy of PR #38's `asert_poly` and `asert_next_target`,
2. `fixed_reference::asert_next_target_u128_exact`: overflow-free 129-bit `(scaled_hi, scaled_lo)` intermediate + `checked_sub` for `drift` — exact parity with `ConsensusDaa.asertNextTarget` over the entire `u128 × u64 × i128` domain,
3. `fixed_reference::asert_next_target_u256`: zero-dependency 256-bit (`[u64; 4]`) overflow-free ASERT with 257-bit intermediate, natively compatible with `RFC-002`'s `[u8; 32]` targets,
4. 6 deterministic unit tests witnessing Breaks 1A, 1B, 1C, 2, and 3, and validating both fixes.

### B. Direct Failure Reproduction Against PR #38 (`e7a12ea`)

Checking out PR #38 (`git fetch origin pull/38/head:pr-38 && git checkout pr-38`) and running the 4 tests against `core_types::consensus_daa::asert_next_target` directly yields **`0 passed; 4 failed`** (`poc_1a`, `poc_1b`, `poc_1c`, and `poc_2` panicking at `consensus_daa.rs:51:23`).

### C. Required Remediation Before Ratifying `RFC-001`

1. Replace the `u128` API in `crates/core-types/src/consensus_daa.rs` with 256-bit (`[u8; 32]` / `[u64; 4]`) integer ASERT using a 257-bit intermediate `(scaled[0..5])` so `q < 0` shifts right *before* clamping (never mapping intermediate carry to `max_target` when `q < 0`).
2. Use `time_delta.checked_sub(TARGET_SPACING_SECS * (height_delta as i128))` and return `min_target` on underflow (eliminating the `i128` panic).
3. Add high-target negative-drift edge vectors (`anchor > 2^255`, `drift = -1`, `q = -11`) to `vectors/consensus_daa_vectors.json` and wire `lean/consensus-daa` into `.github/workflows/ci-gates.yml` Gate `G2` before ratification.
