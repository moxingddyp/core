# RFC Proposal: Sybil-Proof Two-Pool Work-Earned Genesis Merkle Launch, Union-Find Entity Capping, and 120s PoW Hard-Cap Emission

- **Target Open RFC:** `RFC-004`
- **Author(s):** `@moxingddyp`
- **Assisted-by:** `Antigravity (Gemini)`
- **Status:** Draft Proposal
- **Base USDC Payout Address (optional):** `0x74bCC524E9371BaBc267ca0635773c258223E323`

---

## 1. Summary & Core Recommendation

This proposal resolves all three core design questions of [`RFC-004`](../004-contributor-incentives-and-launch.md) with a **zero-founder, zero-VC, strictly hard-capped, mathematically Sybil-proof launch and emission architecture** backed by a clean-room, zero-dependency Rust reference auditor (`crates/genesis-fair-launch`):

1. **Hardened Model B — Zero-Founder Work-Earned Genesis Cap (`<= 2.50%`, `525,000` coins) + `>= 97.50%` Pure PoW Emission:**
   - Founders, insiders, VCs, and foundations receive **0.00%**.
   - At most `525,000.00000000` coins (`52,500,000,000,000` atomic base units = `2.50%` of the immutable `21,000,000` hard cap) are committed at Block 0 via a single 32-byte **Genesis Root Envelope** mapped 1-to-1 to publicly merged, CI-verified entries in [`LEDGER.json`](../../LEDGER.json).
   - Every genesis leaf is locked under an ossified, zero-governance **4-year block-height timelock**: **0% spendable through block `131,250` (~6-month bootstrap cliff)**, ensuring **100% miner-only circulating supply during launch price discovery**, followed by **continuous per-block linear unlock through block `1,050,000` (~48 months)** (maximum genesis unlock rate `<= 0.5714 coins/block`, only `5.86%` of simultaneous PoW issuance).
2. **Sybil-Proof Two-Pool Water-Filling + Union-Find Entity Capping + Deterministic Surplus Burn:**
   - **Strict Pool Isolation:** Low-complexity micro-tasks (`T0`, `T1`) are physically isolated from substantive engineering/cryptography/review work (`T2`, `T3`, `T4`, `SR`). The micro-task sub-pool is simultaneously bounded by `<= 10.00%` of `GENESIS_WORK_CAP`, `<= 10.00%` of realized minted genesis supply (`9 * A_M <= A_S`), and a **Zero Micro-Task Per-Point Premium** theorem (`A_M / P_M <= A_S / P_S`).
   - **Deterministic Surplus Burn (Never Spill Into Micro-Tasks):** Every economic entity is capped **unconditionally** at `<= 15.00%` of `GENESIS_WORK_CAP` (`78,750` coins) at **all contributor counts `N >= 1`** (eliminating arbitrary `N < 20` early-cartel loopholes). Any unabsorbable substantive surplus above the 15% cap is **deterministically burned** (permanently reducing total supply below `21,000,000`), never redistributed into `T0/T1` accounts.
   - **Transitive Union-Find Identity Clustering:** Contributors are canonicalized (`trim`, strip all leading `@`, lowercase, enforce strict GitHub username syntax) and clustered via Disjoint-Set Union (Union-Find) across `(canonical_github, payout_address_base, pq_pubkey_hash)` so handle variants, shared USDC addresses, shared `SLH-DSA` spend keys, and multi-hop alias chains share a single `15.00%` ceiling.
   - **Exact `u128` Hamilton Allocation + Cardinality/Position-Bound Merkle Envelope:** Direct base-unit `u128` Hamilton (Largest-Remainder) rounding eliminates fixed-point truncation collapse even across `1,000+` valid small `T1` contributors. Every Merkle leaf commits `u64_be(leaf_index)` under domain tag `0x00`, internal nodes promote odd tails without duplication under `0x01`, and the committed Block-0 root envelope (`0x02`) binds `(leaf_count, total_minted, total_burned, raw_tree_root)`.
3. **120-Second PoW Integer-Halving Emission Schedule & Strict Hard Cap (`21,000,000` Coins):**
   - Perpetual tail emission is **constitutionally rejected** under [`CONSTITUTION.md`](../../CONSTITUTION.md) §1.2 (*"hard cap fixed at genesis"*).
   - Calibrated directly to `RFC-001` (`T = 120 s`, `B_max = 2 MiB`, `aserti3-2d`), `RFC-002` (`SHA3-256d` dedicated-ASIC PoW), and `RFC-003` (`SLH-DSA-SHA2-128s` transparent UTXOs): `HALVING_INTERVAL_120S = 1,050,000` blocks (exact 4-year wall-clock cadence matching Bitcoin's `126,000,000 s`) and `INITIAL_POW_SUBSIDY_120S = 9.75` coins (`975,000,000` base units), yielding exact asymptotic PoW emission `20,474,999.86350000` coins so `GENESIS_WORK_CAP + POW_ASYMPTOTIC_SUPPLY = 20,999,999.86350000 <= 21,000,000.00000000` bit-for-bit.

---

## 2. Constitutional Compliance Check

- [x] **Zero founder/VC premine:** 0.00% reserved for founders, investors, or foundations. Every genesis atomic unit maps 1-to-1 to a public, CI-verified merged PR in `LEDGER.json`; unallocated cap headroom is permanently burned.
- [x] **Hard, commodity-verifiable supply cap:** Strict `21,000,000` coin hard cap (`2,100,000,000,000,000` base units) verified at compile time (`const _: () = assert!(GENESIS_WORK_CAP + POW_ASYMPTOTIC_SUPPLY <= MAX_SUPPLY_CAP)`) and auditable from the Block-0 root envelope plus transparent UTXO sums.
- [x] **Zero elliptic-curve / Shor-vulnerable assumptions:** L1 genesis leaves lock exclusively to post-quantum `SLH-DSA-SHA2-128s` public-key hashes (`pq_pubkey_hash: [u8; 32]`) and FIPS 180-4 SHA-256 Merkle envelopes. Phase-0 Base USDC EVM addresses are used strictly as off-chain Sybil-clustering evidence during pre-genesis auditing and never enter L1 consensus spend logic.
- [x] **Zero trusted setup:** Deterministic pure-integer state machine over public Git history and `LEDGER.json`; any commodity node reproduces the exact 32-byte `genesis_merkle_root` independently.
- [x] **Safe for permanent L1 ossification (no governance/upgrades required):** All vesting unlocks use static block-height math (`P2PQH_CLTV` / height-checked genesis claim nullifiers), requiring zero admin keys, zero multisig custodians, and zero post-launch governance.
- [x] **Permissive license compatibility (`deny.toml`):** `crates/genesis-fair-launch` is dual-licensed `MIT OR Apache-2.0` with **zero external crate dependencies** (`Cargo.lock` contains only workspace members) and zero `unsafe` code.

---

## 3. Technical Specification

### 3.1 Launch Model Selection & Monetary Partition

| Dimension | Model A (0% Genesis) | Naive Model B (Single-Pool Water-Fill) | **Proposed Hardened Model B (Joint Two-Pool + Burn)** |
| --- | --- | --- | --- |
| Pre-mainnet talent attraction on `$5,000` seed runway | Weak for multi-week Lean 4 / Rust milestones | Strong on paper, but gameable by AI Sybils | **Strong & merit-weighted** (`credit-only 2x` unlocks upside without draining USDC runway) |
| Founder / VC / Foundation allocation | 0.00% | 0.00% | **0.00%** |
| Max Genesis Work Cap | 0.00% | 2.50% (always 100% minted) | **`<= 2.50%` (`525,000` coins); unabsorbable cap surplus permanently burned** |
| PoW Miner Share of Hard Cap | 100.00% | 97.50% | **`>= 97.50%` (`20,475,000` coins, rising above 97.5% whenever surplus burns)** |
| Liquid Supply at Blocks `0..131,250` (~6 months) | 100% Miners | Miners + early unlockers | **100.00% Miners (0 genesis coins spendable during 6-month bootstrap cliff)** |
| Anti-Sybil `T0+T1` Cap Under 100 Sybils vs 1 Core Dev | N/A | **Broken** (single-pool water-filling leaks `85.00%` to Sybils) | **Provably locked `<= 10.00%` of minted supply (`1.67%` of cap); surplus burned** |
| Single-Entity Concentration Ceiling | N/A | Bypassable via `@` prefix, shared PQ key, or `N < 20` launch | **Unconditional `<= 15.00%` across Union-Find connected components for all `N >= 1`** |

**Why Hardened Model B dominates Model A:** A `$5,000` seed budget cannot pay market salaries for formally verified post-quantum L1 engineering. Model A forces contributors either to donate free labor or to compete in an opaque off-chain equity vehicle (reintroducing regulatory/custodial trust). Hardened Model B preserves complete Store-of-Value legitimacy—zero insider premine, zero genesis liquidity during the first 6 months of mining, and a strict `<= 2.50%` ceiling where `>= 97.50%` of supply is pure PoW—while aligning Phase-0/1 cryptographers with 4-year protocol success.

### 3.2 Strict `LEDGER.json` Parsing & Schema Validation

Pre-genesis consensus tooling MUST NOT rely on ad-hoc substring search, `rfind(']')`, or string-unaware brace counting. `crates/genesis-fair-launch/src/json.rs` implements a strict zero-dependency RFC-8259 recursive-descent parser enforcing:

1. Full RFC-8259 string decoding (`\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, `\uXXXX` including UTF-16 surrogate pairs) and rejection of unescaped control bytes `< 0x20`.
2. **Duplicate-key rejection** at every object nesting level (eliminating parser-differential smuggling such as duplicate `"credit_points"` keys).
3. **Trailing non-whitespace rejection** and bounded nesting depth (`MAX_JSON_DEPTH = 32`).
4. **Strict top-level `"entries"` extraction** — unrelated sibling arrays (e.g., `"revoked_entries"`, metadata schemas) are ignored and can never inject phantom leaves.
5. Per-entry structural invariants enforced on both JSON ingestion and direct Rust API entry points:
   - `id`: trimmed non-empty string, **globally unique** across the ledger.
   - `pr_number`: unsigned integer `>= 1`.
   - `commit_sha`: exact 40-character ASCII hex SHA-1 (canonicalized to lowercase).
   - `tier`: strictly one of `T0 | T1 | T2 | T3 | T4 | SR`.
   - `credit_points`: unsigned integer `>= 1`.
   - `payout_address_base`: `null` or valid `0x` + 40 ASCII hex chars, strictly non-zero (`!= 0x0000...0000`).
   - `pq_pubkey_hash` (optional in `Phase0Preview`, mandatory in `MainnetStrict`): valid 32-byte hex digest, strictly non-zero (`!= [0u8; 32]`).

### 3.3 Canonical GitHub Handle Normalization & Union-Find Economic Entity Clustering

To prevent trivial concentration-cap evasion (`"whale"`, `"@whale"`, `"@@WHALE"`, or splitting PRs across throwaway GitHub accounts that settle to the same wallet or spend key):

1. **Handle Canonicalization (`canonicalize_github_handle`):**
   - Trim ASCII whitespace, strip **all** leading `@` characters, lowercase ASCII letters, and validate strict GitHub username syntax: length `1..=39`, characters strictly in `[a-z0-9-]`, alphanumeric start and end, and no consecutive hyphens (`--`).
   - All downstream leaves, preview key placeholders, and reports store exclusively the canonicalized handle.
2. **Transitive Union-Find Clustering (`cluster_economic_entities`):**
   - Two entries `i` and `j` are unioned into the same **Economic Entity** whenever they share ANY non-null identity anchor:
     - `canonical_github[i] == canonical_github[j]`, OR
     - `payout_address_base[i] == Some(a) && payout_address_base[j] == Some(a)`, OR
     - `pq_pubkey_hash[i] == Some(pk) && pq_pubkey_hash[j] == Some(pk)`.
   - `None` anchors (`credit-only` entries without a Base address, or Phase-0 entries without a bound PQ key) are **never** unified with one another.
   - Transitive chains `(alice, addr_A, pk_1) — (bob, addr_A, pk_2) — (carol, addr_B, pk_2)` automatically collapse into a single economic entity whose deterministic `entity_id` is the lexicographically smallest canonical handle in the connected component (`"alice"`).

### 3.4 Joint Two-Pool Water-Filling with Deterministic Surplus Burn

Let `G = GENESIS_WORK_CAP = 52_500_000_000_000` atomic base units (`525,000` coins), `C_entity = floor(G * 1500 / 10000) = 7_875_000_000_000` (`15.00%` = `78,750` coins), and `C_micro_abs = floor(G * 1000 / 10000) = 5_250_000_000_000` (`10.00%` = `52,500` coins).

Partition tiers into **Substantive Pool `S = {T2, T3, T4, SR}`** and **Micro-Task Pool `M = {T0, T1}`**. For each Union-Find economic entity `e`, let `p_S(e)` and `p_M(e)` be its summed substantive and micro-task credit points, with global totals `P_S = sum_e p_S(e)` and `P_M = sum_e p_M(e)`:

1. **Zero Substantive Guard (`P_S == 0`):** Every allocation is `0`, `total_minted = 0`, `total_burned = G`. Pure micro-task farming without substantive L1 engineering yields strictly zero genesis coins.
2. **Target Budgets (`P_S > 0`):**
   - `B_M_raw = min(C_micro_abs, floor(G * P_M / (P_S + P_M)))` (zero if `P_M == 0`).
   - `B_S = G - B_M_raw`.
3. **Phase 1 — Isolated Substantive Water-Filling:**
   - Run exact integer water-filling of `B_S` across `{e : p_S(e) > 0}` with per-entity cap `C_entity`.
   - In each iteration, any active entity satisfying `remaining * p_S(e) >= C_entity * active_pts` (in checked `u128`) is fixed at `C_entity` and removed. Once strict `<` holds for all remaining active entities, distribute `remaining` via **exact `u128` Hamilton (Largest-Remainder) rounding** with deterministic tie-break `(rem DESC, weight DESC, entity_id ASC)`. Because strict `<` implies `floor(...) <= C_entity - 1` and Hamilton adds at most `+1`, no entity can ever exceed `C_entity`.
   - Let `A_S = sum_e alloc_S(e)`. Any unabsorbed substantive remainder `B_S - A_S` is **deterministically burned** and NEVER transferred to Pool `M`.
4. **Phase 2 — Isolated Micro-Task Water-Filling with Quadruple Ceiling:**
   - Compute the hard micro-task pool budget:
     ```text
     B_M_final = min(
         B_M_raw,                       // guarantees A_S + B_M_final <= G
         C_micro_abs,                   // guarantees A_M <= 10.00% of GENESIS_WORK_CAP
         floor(A_S / 9),                // guarantees A_M <= 10.00% of realized minted supply (A_S + A_M)
         floor(A_S * P_M / P_S)         // guarantees Zero Micro-Task Per-Point Premium: A_M/P_M <= A_S/P_S
     )
     ```
   - Run exact heterogeneous integer water-filling of `B_M_final` across `{e : p_M(e) > 0}` with per-entity remaining headroom `cap_M(e) = C_entity - alloc_S(e)`. (By summation over any capped subset `U`, `sum_{e in U} cap_M(e) <= remaining`, guaranteeing underflow-free convergence.)
   - Let `A_M = sum_e alloc_M(e)`, `total_minted = A_S + A_M`, and `total_burned = G - total_minted`.
5. **1-to-1 Entry Leaf Attribution:** Split each entity's `alloc_S(e)` across its substantive entries and `alloc_M(e)` across its micro-task entries via exact `u128` Hamilton rounding (tie-broken by canonical leaf index), preserving exact atomic conservation.
6. **Mandatory Unconditional Post-Condition Gate (`verify_allocation_invariants`):** Executed in both Debug and Release before returning any audit report, checking all 9 invariants (`minted + burned == G`, `A_S + A_M == minted`, `A_M <= 10% * G`, `9 * A_M <= A_S`, `A_M * P_S <= A_S * P_M`, leaf sums == pool totals, and every entity, canonical handle, payout address, and PQ spend key `<= 15% * G`).

**Proven Theorems:**
- **Theorem 1 (Exact Conservation):** `total_minted + total_burned == GENESIS_WORK_CAP`.
- **Theorem 2 (Dual Anti-Farming Ceiling):** For any number of Sybil `T0/T1` accounts (`1` to `10^6+`) and any number of substantive builders (`0` to `10^6+`), `A_M <= 0.10 * G` AND `A_M <= 0.10 * (A_S + A_M)`.
- **Theorem 3 (Zero Micro-Task Per-Point Premium):** Whenever `P_S > 0` and `P_M > 0`, `A_M / P_M <= A_S / P_S`. A `T0/T1` credit point can never earn more coins than a `T2/T3/T4/SR` credit point.
- **Theorem 4 (Zero Weight-Quantization Collapse):** Direct base-unit `u128` allocation guarantees every valid `T1` contributor with `1` point receives `>= floor(B_M_final / P_M)` atomic units (positive up to `P_M <= B_M_final`, i.e., `> 8.75 * 10^11` micro-task points even with a single core builder).

### 3.5 Canonical Sort Order & Position/Cardinality-Bound Genesis Merkle Envelope

To eliminate spec-vs-code Merkle divergence and odd-node-promotion position/cardinality forgery:

1. **Single Canonical Sort Order:** Validated entries are sorted strictly by **`(pr_number ASC, id ASC)`** (identical in both this specification and `crates/genesis-fair-launch/src/lib.rs`). Because `id` is validated globally unique, this defines a strict total order invariant to input JSON permutation.
2. **Domain-Separated Position-Bound Leaf Digest (`0x00`):**
   ```text
   leaf_hash = SHA256(
       0x00 || "PQR-RFC004-GENESIS-LEAF-V1|"
       || u64_be(leaf_index) || u64_be(pr_number)
       || u32_be(len(entry_id))            || entry_id
       || u32_be(len(commit_sha))          || commit_sha
       || u32_be(len(canonical_entity_id)) || canonical_entity_id
       || u32_be(len(canonical_github))    || canonical_github
       || u8(tier_wire_code)               || u64_be(credit_points)
       || pq_pubkey_hash[0..32]
       || u64_be(allocation_base_units)
       || u64_be(cliff_height)             || u64_be(vest_end_height)
   )
   ```
   All variable-length strings are length-prefixed (`u32_be`), eliminating concatenation ambiguity; `u64_be(leaf_index)` binds every leaf cryptographically to its exact canonical index.
3. **Domain-Separated Internal Node (`0x01`):**
   ```text
   node_hash(L, R) = SHA256(0x01 || "PQR-RFC004-GENESIS-NODE-V1|" || L[0..32] || R[0..32])
   ```
   Unpaired trailing nodes at odd levels are promoted unchanged (no duplicate-tail hashing). An empty tree uses `SHA256(0x01 || "PQR-RFC004-GENESIS-EMPTY-V1|")`.
4. **Cardinality & Supply-Bound Root Envelope (`0x02`):**
   ```text
   genesis_merkle_root = SHA256(
       0x02 || "PQR-RFC004-GENESIS-ROOT-V1|"
       || u64_be(leaf_count)
       || u64_be(total_minted_base_units)
       || u64_be(total_burned_base_units)
       || raw_tree_root[0..32]
   )
   ```
   The single 32-byte `genesis_merkle_root` in Block 0 cryptographically commits to `leaf_count`, `total_minted_base_units`, `total_burned_base_units`, and every leaf's `leaf_index`. Proof verification (`verify_genesis_proof`) enforces exact path geometry (`expected_proof_sides(leaf_index, leaf_count)`), leaf-index binding, and root-envelope matching, making `(leaf_index, leaf_count)` forgery impossible even on odd-promoted trees (e.g., leaf `#5` of a 6-leaf tree can never verify under `(3, 4)`, `(9, 10)`, or `(17, 18)`).

### 3.6 Block-Height Linear Timelock Vesting (`P2PQH_CLTV`)

Genesis coins unlock strictly by consensus block height `h` (immune to wall-clock manipulation):

```text
vested(alloc, h) =
    0                                                    if h <= 131_250   (~6-month bootstrap cliff)
    alloc                                                if h >= 1_050_000 (~48-month full vesting)
    floor(alloc * (h - 131_250) / (1_050_000 - 131_250)) otherwise         (918,750-block linear unlock)
```

- **Block `0..131,250` (~6 months):** `0` genesis coins are spendable. By block `131,250`, PoW miners have already mined `1,279,687.50` coins (`2.44x` the entire 4-year `GENESIS_WORK_CAP`), giving miners an uncontested 6-month price-discovery and hardware-amortization window.
- **Blocks `131,251..1,050,000` (~42 months):** Continuous per-block unlock eliminates discrete cliff-dump shocks. Even at 100% cap utilization, maximum genesis unlock flow is `525,000 / 918,750 = 0.5714 coins/block` (`5.86%` of simultaneous Epoch-0 PoW subsidy `9.75 coins/block`).
- **Stateless L1 Claim Mechanics:** At height `h > 131_250`, a contributor submits a genesis-claim input containing `(GenesisLeaf, MerkleProof, SLH-DSA signature matching pq_pubkey_hash)` claiming up to `vested(alloc, h) - previously_claimed(leaf_index)` (or claiming into a deterministic set of `P2PQH_CLTV` UTXOs at fixed height tranches with a 1-bit `leaf_index` spent bitmap). Zero L1 smart contracts or admin keys are required.

### 3.7 120-Second PoW Emission Schedule, Hard Cap & 40-Year SLH-DSA Security Budget

#### Constitutional Rejection of Perpetual Tail Emission

`CONSTITUTION.md §1.2` mandates a **"hard cap fixed at genesis"**. Perpetual tail emission (unbounded asymptotic supply) directly violates §1.2 and weakens the Store-of-Value monetary commitment. Instead, we pair a **strict 21,000,000 hard cap** with a 4-year integer-halving cadence calibrated to `RFC-001`'s `120 s` block spacing and `RFC-003`'s `2 MiB` post-quantum settlement fee market.

#### Exact 120s Parameters & Phase-1 `EmissionSpec.lean` Migration

Phase-0 `lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean` (locked by `Gate G1`) uses Bitcoin's 600s prototype constants (`210,000` blocks × `50` coins). At `T = 120 s`, `210,000` blocks would elapse in only `291.7 days`, collapsing security subsidies 5x too early. Upon ratification of `RFC-001` (`120 s`) and `RFC-004`, Phase 1 updates `EmissionSpec.lean` under maintainer `spec-lock-approved` to:

| Parameter | Value | Justification |
| --- | --- | --- |
| `BLOCK_INTERVAL_SECS` | `120 s` | Aligns with `RFC-001` linear Nakamoto + `aserti3-2d` (`H = 2 days`) |
| `HALVING_INTERVAL_120S` | `1,050,000` blocks | Exact `126,000,000 s` (~3.993 yr) wall-clock halving epoch (`5 * 210,000`) |
| `INITIAL_POW_SUBSIDY_120S` | `975,000,000` base units (`9.75` coins) | Exact geometric ceiling `2 * 1,050,000 * 9.75 = 20,475,000` (`97.50%` of `21M`) |
| `TERMINAL_HALVING_EPOCH_120S` | `30` (`975,000,000 >> 30 == 0`) | ~120 years of non-zero PoW block subsidy |
| `POW_ASYMPTOTIC_SUPPLY` | `20,474,999.86350000` coins | Exact integer right-shift sum (`2,047,499,986,350,000` base units) |
| `GENESIS_WORK_CAP` | `525,000.00000000` coins | Exact `2.50%` ceiling (`52,500,000,000,000` base units) |
| `MAX_POSSIBLE_TOTAL` | `20,999,999.86350000` coins | Strictly `<= 21,000,000.00000000` (`2,100,000,000,000,000` base units) forever |

Why discrete 4-year bit-shift halving (`S_0 >> e`) beats smooth annual decay:
1. Paired with `RFC-001`'s 2-day half-life `aserti3-2d` DAA, a 50% subsidy step adjusts difficulty smoothly within ~48 hours (unlike Bitcoin's 2-week retarget stall).
2. Preserves the exact bit-shift Lean 4 proof architecture in `EmissionProofs.lean` (`initialSubsidy / 2^e`), requiring `< 10` lines of proof updates with zero new axioms.

#### 40-Year Emission & `SLH-DSA-SHA2-128s` Fee-Market Security Budget (Exact CLI Output)

With `RFC-001` `B_max = 2 MiB` (`2,097,152 B`) and `RFC-003` raw 1-in-2-out `SLH-DSA-SHA2-128s` tx size `~8,050 B` (`7,856 B` signature + `194 B` framing), a 50%-full `1 MiB` block settles `130` raw PQ transactions (`~260` at 100% fullness, or `5,000–10,000+` settlements under optional `RFC-003` Mersenne31 STARK witness aggregation):

| Epoch | Years | Block Subsidy (Coins) | Epoch PoW (Coins) | Max Circulating End (Coins) | Start Inflation | 50%-Full `1 MiB` Break-Even (units/B) | Break-Even per `8.05 KB` SLH-DSA Tx (Coins) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | Y00-Y04 | 9.75000000 | 10,237,500.00 | 10,762,500.00 | bootstrap | 929.83 | 0.075000 |
| 1 | Y04-Y08 | 4.87500000 | 5,118,750.00 | 15,881,250.00 | 11.90% | 464.92 | 0.037500 |
| 2 | Y08-Y12 | 2.43750000 | 2,559,375.00 | 18,440,625.00 | 4.03% | 232.46 | 0.018750 |
| 3 | Y12-Y16 | 1.21875000 | 1,279,687.50 | 19,720,312.50 | 1.74% | 116.23 | 0.009375 |
| 4 | Y16-Y20 | 0.60937500 | 639,843.75 | 20,360,156.25 | 0.81% | 58.11 | 0.004687 |
| 5 | Y20-Y24 | 0.30468750 | 319,921.87 | 20,680,078.12 | 0.39% | 29.06 | 0.002343 |
| 6 | Y24-Y28 | 0.15234375 | 159,960.93 | 20,840,039.06 | 0.19% | 14.53 | 0.001171 |
| 7 | Y28-Y32 | 0.07617187 | 79,980.46 | 20,920,019.52 | 0.10% | 7.26 | 0.000585 |
| 8 | Y32-Y36 | 0.03808593 | 39,990.22 | 20,960,009.75 | 0.05% | 3.63 | 0.000292 |
| 9 | Y36-Y40 | 0.01904296 | 19,995.10 | 20,980,004.86 | 0.02% | 1.82 | 0.000146 |
| 10 | Y40-Y44 | 0.00952148 | 9,997.55 | 20,990,002.41 | 0.01% | 0.91 | 0.000073 |

By Year 24 (Epoch 6), matching 100% of the PoW block subsidy requires only `14.53` base units/byte (`0.001171` coins per raw `8.05 KB` PQ vault settlement) at 50% block fullness; by Year 40 (Epoch 10), only `0.91` base units/byte (`0.000073` coins per raw PQ tx). Combined with `RFC-003` optional STARK witness compression (increasing fee-bearing settlement throughput ~`20x–40x` inside the same `2 MiB` weight ceiling), Store-of-Value settlement fees sustain `SHA3-256d` dedicated-ASIC security budgets indefinitely without breaking the `21M` hard cap.

### 3.8 Pre-Mainnet `LEDGER.json` Audit & `SLH-DSA` Key-Binding Ceremony

1. **Phase 0–1 Append-Only Ledger (`Phase0Preview` mode):** Maintainers append verified PRs to `LEDGER.json`. Any contributor can run `cargo run --release --locked -p genesis-fair-launch` at any commit to audit live entity shares, burned surplus, and preview Merkle roots.
2. **30-Day Pre-Genesis Freeze & Public Key Registration (`MainnetStrict` mode):**
   - At `T - 30 days`, `LEDGER.json` freezes new credit entries and enters a public challenge window.
   - Each contributor opens a GitHub PR from their recorded `contributor_github` account registering a 32-byte `SLH-DSA-SHA2-128s` `pq_pubkey_hash` plus a detached `SLH-DSA` proof-of-possession signature over `"PQR-GENESIS-BIND-V1|" || canonical_github || commit_sha`.
   - Any contributor failing to register a valid PQ key before freeze has their entry excluded prior to final `MainnetStrict` compilation (never assigned to a custodian or maintainer).
   - Final `audit_and_build_genesis(..., KeyBindingMode::MainnetStrict)` enforces that every entry has a non-zero `pq_pubkey_hash`, runs Union-Find across all handles, historical USDC addresses, and newly registered PQ keys, verifies all 9 invariants, and emits the canonical 32-byte `genesis_merkle_root` compiled into the Block-0 header across independent client implementations.

---

## 4. Adversarial Threat Model & Trade-Offs

### 4.1 Quantitative Mechanism Comparison (Reproducible via Rust CLI)

Running `cargo run --release --locked -p genesis-fair-launch` executes six deterministic adversarial scenarios comparing a **Naive Single-Pool** baseline (pre-cap 10% micro clamp at `scale = 10,000`, followed by unconstrained single-pool 15% water-filling triggered only at `N >= 20`, normalizing handles without `@`-stripping or PQ-key clustering) against **RFC-004 Joint Two-Pool + Union-Find + Surplus Burn**:

| Threat Scenario | Naive Single-Pool (`T0+T1` % / Attacker % / Zeroed `T1`) | **RFC-004 Joint Two-Pool** (`T0+T1` % Cap / % Minted / Attacker % / Zeroed `T1` / Burned) |
| --- | --- | --- |
| 100 Sybil `T1` (20 pts) vs 1 Core `T3` (500 pts) | **85.00%** / **85.00%** / 0 | **1.67%** / **10.00%** / **1.67%** / **0** / `437,500.00` coins |
| 5 Core `T3` (1,000 pts) + 15 One-Point `T0` Typos | **25.00%** / **25.00%** / 0 | **0.23%** / **0.30%** / **0.23%** / **0** / `130,068.75` coins |
| Whale `@`-Prefix Variants (`whale`, `@whale`, `@@whale`) + 20 Honest `T2` | 0.00% / **45.00%** / 0 | 0.00% / 0.00% / **15.00%** / **0** / `0.00` coins |
| 7 Aliases Sharing 1 `SLH-DSA` Key + 20 Honest `T2` | 0.00% / **77.77%** / 0 | 0.00% / 0.00% / **15.00%** / **0** / `0.00` coins |
| 1 Core `T3` (1 pt) + 1,112 Valid `T1` (1 pt each) | 0.00% / 0.00% / **1,112 zeroed** | **1.67%** / **10.00%** / 0.00% / **0** / `437,500.00` coins |
| 3-Member Early Cartel Launch (`N = 3 < 20`) | 0.00% / **33.33%** each / 0 | 0.00% / 0.00% / **15.00%** each / **0** / `288,750.00` coins |

### 4.2 Attack Surface Analysis

1. **AI-Swarm Micro-Task Farming (`T0`/`T1` Flood):** Even if autonomous agents merge 100 or 10,000 `T0/T1` PRs against a small number of substantive cryptographers, Pool `M` can never capture more than `min(10% * G, A_S / 9, floor(A_S * P_M / P_S))`. Unabsorbable substantive cap surplus is burned instead of flowing into `T0/T1`. Additionally, maintaining `INCENTIVES.md` CI-first gating (`G0`–`G3`) and maintainer-approved issues prevents low-signal PR acceptance before entries ever reach `LEDGER.json`.
2. **Multi-Account Sybil Splitting (Whales & Sockpuppets):**
   - Handle variants (`@`, `@@`, uppercase, whitespace), shared `payout_address_base`, shared `pq_pubkey_hash`, and multi-hop transitive bridges are provably collapsed by Union-Find into a single `15.00%` cap.
   - *Residual Boundary:* An adversary who acquires completely disjoint aged GitHub identities, distinct Base USDC addresses, AND distinct `SLH-DSA` spend keys while legitimately winning separate `T2/T3/T4` substantive engineering bounties cannot be distinguished purely from graph structure. This is mitigated operationally by requiring `T2/T3/T4` work to survive adversarial Red-Team review (`INCENTIVES.md §2.4`) and by the fact that producing multiple independent verified `T3/T4` cryptographic breakthroughs incurs genuine engineering cost proportional to reward.
3. **Early-Launch Cartel Capture (`N < 7`):** Because the `15.00%` per-entity cap applies unconditionally for all `N >= 1` (no `N >= 20` cliff), a 3-person cartel launching prematurely can capture at most `45%` of `GENESIS_WORK_CAP` (`1.125%` of `21M`) while `55%` burns. Fully utilizing the `525,000` coin cap mathematically requires at least `6` independent substantive (`T2+`) entities (plus micro-task contributors) or `7` independent substantive entities.
4. **Merkle Proof Position/Cardinality Replay:** Committing `u64_be(leaf_index)` inside `hash_genesis_leaf` (`0x00`) and `(leaf_count, total_minted, total_burned)` inside `genesis_merkle_root` (`0x02`) eliminates odd-node-promotion replay across every tree cardinality.
5. **Ledger JSON Smuggling & Parser Differentials:** Duplicate object keys, trailing garbage, deeply nested stack-bomb inputs, unrelated sibling arrays (`"revoked_entries"`), and JSON strings containing `{`, `}`, `[`, `]`, or escaped quotes are all strictly handled by the RFC-8259 parser.
6. **Miner Adoption & Block-0 Hostility:** Zero genesis coins unlock for the first 6 months (`131,250` blocks), ensuring PoW miners control 100% of initial liquid float (`1.28M` mined coins before atomic unit #1 of genesis vests) and `>= 97.50%` of lifetime supply.
7. **Regulatory & Bridge Risk Minimization:** No token sale, no fundraising, no ICO, no custodial bridge, and no legal promise prior to open-source community ratification (`INCENTIVES.md §1.2`). Genesis leaves represent deterministic, non-custodial, open-source software recognition compiled directly into the public Block-0 binary by independent node operators; Phase-0 Base USDC micro-bounties settle strictly as completed compute offsets with zero token-purchase consideration.
8. **Quantum & AI-Hyperscaler Alignment:** Zero elliptic curves on L1 (`SLH-DSA-SHA2-128s` keys + SHA-256 Merkle envelopes + `SHA3-256d` PoW). No on-chain treasury or governance exists for AI swarms to capture after genesis.

### 4.3 Intentional Trade-Offs

- **Surplus Burn Over Forced Full Distribution:** If fewer than 6–7 substantive independent entities qualify at freeze time, unabsorbable genesis cap headroom is permanently burned rather than redistributed to insiders or micro-task farmers. We deliberately sacrifice guaranteed 100% cap utilization to guarantee zero cartel capture and zero Sybil leakage.
- **No Perpetual Tail Emission:** We deliberately reject perpetual tail inflation to uphold `CONSTITUTION.md §1.2` strictly, relying on `RFC-001`'s `2 MiB` / `120 s` settlement fee market and `RFC-003`'s optional STARK witness aggregation for post-Year-24 security budgets.
- **No Post-Launch Retroactive Amendments:** Once `genesis_merkle_root` is compiled into Block 0, missed registrations or lost `SLH-DSA` keys cannot be recovered by any maintainer or hard fork—preserving permanent L1 ossification (`CONSTITUTION.md §1.3`).

---

## 5. Verification Artifacts (Benchmarks / Prototypes / Lean 4 Specs)

This PR ships a complete, clean-room, zero-dependency Rust reference implementation and CLI in [`crates/genesis-fair-launch/`](../../crates/genesis-fair-launch/):

- **Crate Architecture (`MIT OR Apache-2.0`, 0 external dependencies, 0 `unsafe`):**
  - `src/sha256.rs` — FIPS 180-4 SHA-256 verified against official NIST CAVP KATs.
  - `src/json.rs` — Strict RFC-8259 recursive-descent JSON parser (duplicate-key, trailing-garbage, escape/surrogate, and nesting-depth hardened).
  - `src/identity.rs` — Canonical GitHub handle validator + transitive Union-Find economic entity clustering across `(canonical_github, payout_address_base, pq_pubkey_hash)`.
  - `src/allocation.rs` — Joint Two-Pool Water-Filling with Deterministic Surplus Burn, exact `u128` Hamilton rounding, unconditional 9-invariant post-condition checker, and block-height linear timelock vesting.
  - `src/merkle.rs` — Canonical `(pr_number ASC, id ASC)` leaf hashing (`0x00`), odd-promotion binary Merkle tree (`0x01`), and cardinality+supply-bound root envelope (`0x02`) + strict proof verifier.
  - `src/emission.rs` — 120s PoW integer-halving schedule (`const` compile-time `<= 21M` cap assertion), 40-year `SLH-DSA` fee-market security budget analyzer, and naive-vs-hardened comparative simulator.
  - `src/main.rs` — Reproducible CLI emitting Markdown or `--json` audit reports.

### Live Repository `LEDGER.json` Audit Snapshot (`Phase0Preview`)

Reproducible via `cargo run --release --locked -p genesis-fair-launch`:

- **Verified Entries (`leaf_count`):** `6` (`3` Union-Find entities: `alexbotlord` 85 `T1` pts, `khanglvm` 100 `T2` pts, `seraphimchyk` 100 `T2` pts)
- **Substantive Allocated:** `157,500.00000000` coins (`78,750.00000000` each to `khanglvm` and `seraphimchyk`, capped at `15.00%`)
- **Micro-Task Allocated:** `17,500.00000000` coins (`alexbotlord`; `3.33%` of cap, exact `10.00%` of minted)
- **Total Minted / Burned:** `175,000.00000000` coins (`33.33%`) minted / `350,000.00000000` coins (`66.67%`) deterministically burned
- **Raw Binary Merkle Root (`0x01`):** `0x54a9be3c391f0b4d2761866d0ef9931d99118d45c8cac7eeca73b94652b7e058`
- **Committed Genesis Root Envelope (`0x02`):** `0x8337615b521d537a20bb632788d90fabc4367299aab68c71a794fffd8a98cd40`

### Test Suite Verification (`RUSTFLAGS="-D warnings" cargo test --workspace --locked`)

All **36 workspace tests** (`26` in `genesis-fair-launch`, `5` in `core-types`, `5` in `pq-bench`) pass in both Debug and Release with zero warnings, covering:
1. NIST FIPS 180-4 SHA-256 KATs (`""`, `"abc"`, multi-block vectors).
2. Live `LEDGER.json` end-to-end audit, all-6-leaf Merkle proof roundtrip, and tamper rejection.
3. 100 Sybil `T1` vs 1 Core `T3` (`<= 10.00%` minted, `1.67%` cap, `437,500` coins burned).
4. 5 Core `T3` + 15 One-Point `T0` Typos (exact `1.000x` per-point parity, zero amplification).
5. Pure `T0/T1` farming with zero substantive work (`0` minted, `100%` burned).
6. `@`-prefix/case aliasing, 7 aliases sharing 1 `SLH-DSA` key, transitive Union-Find chains, `None` non-merging, and mixed-tier entity headroom capping.
7. Small-weight precision stress test (`1,112` valid `T1` contributors: `0` zeroed).
8. Forged `(leaf_index, leaf_count)` and forged supply-envelope rejection on live 6-entry `LEDGER.json` (`(3, 4)`, `(9, 10)`, `(17, 18)`, `(33, 34)`, `(65, 66)`) plus exhaustive tree sizes `N = 1..=17`.
9. Canonical `(pr_number ASC, id ASC)` permutation invariance, RFC-8259 JSON injection/escape/surrogate/duplicate-key/trailing-garbage/depth-limit tests, `MainnetStrict` enforcement, tiny/extreme `u64` boundary caps, vesting monotonicity, and 120s PoW `<= 21M` hard-cap conservation.

### Phase-1 Lean 4 Formalization Scope (Post-Ratification)

Once ratified, Phase 1 formalizes the following frozen theorems in `lean/monetary-invariants` (without touching locked `*Spec.lean` in Phase 0):
- `pow_120s_plus_genesis_le_cap : ∀ h : Nat, genesisWorkCap + cumulativePowSupply120s h ≤ maxSupplyCap`
- `two_pool_micro_dual_bound : totalMicro ≤ microAbsCap ∧ 9 * totalMicro ≤ totalSubstantive`
- `two_pool_zero_micro_premium : P_S > 0 → P_M > 0 → totalMicro * P_S ≤ totalSubstantive * P_M`
- `vested_monotone_and_bounded : ∀ a h1 h2, h1 ≤ h2 → vested a h1 ≤ vested a h2 ∧ vested a h2 ≤ a`
