# RFC Proposal: Standards-Compliant NIST FIPS 205 `SLH-DSA-SHA2-128s`, Transparent UTXO Conservation, and Canonical Anti-Replay L1 Spend Templates

- **Target Open RFC:** `RFC-003`
- **Author(s):** `@moxingddyp`
- **Status:** Draft Proposal
- **Base USDC Payout Address (optional):** `0x74bCC524E9371BaBc267ca0635773c258223E323`

---

## 1. Summary & Core Recommendation

This proposal resolves all three open design questions in [`RFC-003`](../003-pq-cryptography-and-privacy.md) for a permanently ossified, post-quantum, censorship-resistant Store of Value Layer 1 ([`CONSTITUTION.md`](../../CONSTITUTION.md)), and ships a complete, clean-room, zero-external-dependency Rust reference implementation (`crates/slh-dsa-fips205`) verified byte-for-byte against official NIST ACVP FIPS 205 test vectors:

1. **Signature Scheme (Stateless, Hash-Only NIST Standard):** Adopt **NIST FIPS 205 `SLH-DSA-SHA2-128s`** (`n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, lg_w = 4, m = 30`; `32 B` public key, `64 B` secret key, `7,856 B` signature; pure SHA-256 security with zero elliptic-curve, RSA, pairing, or lattice assumptions) as the sole ossified L1 signature scheme. Reject stateful hash-based schemes (WOTS+, XMSS) at L1 because backup/restore state desynchronization causes irreversible key compromise.
2. **Transparent L1 UTXO Supply Auditability + Bounded Phase-2 STARK Deferral:** Mandate **100% transparent UTXO amounts on L1** so every commodity node checks `sum(outputs) <= sum(inputs) + subsidy <= 21,000,000 * 10^8` using checked `u64` arithmetic anchored to `lean/monetary-invariants` and `crates/core-types`. Defer optional per-block **witness-only FRI-over-Mersenne31 STARK signature aggregation** (`lean/mersenne31`) behind a strict Phase-2 formal-verification gate that can never conceal UTXO values, never delay genesis ossification, and never remove raw `SLH-DSA-SHA2-128s` verification fallback.
3. **Four Fixed, Ossified, Anti-Replay L1 Spend Templates (Zero VM/Opcodes):** Support exactly four non-Turing-complete spend templates — `P2PQH`, `P2PQH_CLTV`, `P2PQH_CSV`, and `HTLC_OR_MULTISIG` — under strict `TxCore` vs. `TxWitness` segregated-witness separation and domain-separated `sighash_v1`. The canonical validator in `crates/slh-dsa-fips205/src/templates.rs` enforces strict multisig key uniqueness and monotonic signer indices (`idx[0] < ... < idx[k-1] < n`), explicit HTLC branch domain separation (`0x10` vs. `0x20`) with mandatory receiver authentication, and checked `relative_blocks >= 1` CSV arithmetic, eliminating the entire class of template replay and boundary bugs identified during RFC-003 red-teaming.

---

## 2. Constitutional Compliance Check

- [x] **Zero founder/VC premine:** Cryptographic and template rules apply uniformly to all UTXOs and coinbase outputs without privileged keys or genesis carve-outs.
- [x] **Hard, commodity-verifiable supply cap:** Transparent UTXO conservation enforces `sum(outputs) <= sum(inputs) + subsidy <= MAX_SUPPLY_CAP` (`2,100,000,000,000,000` atomic units from `core_types::emission::MAX_SUPPLY_CAP`) in `O(inputs + outputs)` checked integer additions; zero ZK inflation surface.
- [x] **Zero elliptic-curve / Shor-vulnerable assumptions:** Relies exclusively on FIPS 180-4 SHA-256 (within NIST FIPS 205 `SLH-DSA-SHA2-128s` and domain-separated transaction/template commitments).
- [x] **Zero trusted setup:** Hash-based signatures and optional Phase-2 FRI-based Mersenne31 STARK witness aggregation require zero setup ceremonies or toxic waste.
- [x] **Safe for permanent L1 ossification:** Four fixed spend templates enable cold custody, vaults, atomic swaps, and L2 payment channels indefinitely with zero VM opcodes, zero admin keys, and zero on-chain governance.
- [x] **Permissive license compatibility (`deny.toml`):** `crates/slh-dsa-fips205` is dual-licensed `MIT OR Apache-2.0` with **zero external dependencies** in `Cargo.lock` (passing Gate `G0` with zero transitive crates).

---

## 3. Technical Specification

### 3.1 NIST FIPS 205 `SLH-DSA-SHA2-128s` Profile & Measured Commodity CPU Benchmarks

#### Parameter Set (FIPS 205 Table 2, Category 1 SHA2 "Small")

| Parameter | Symbol | Value | Notes |
| --- | --- | ---: | --- |
| Security parameter (bytes) | `n` | 16 | 128-bit classical / NIST Level 1 PQ security |
| Total hypertree height | `h` | 63 | `2^63` virtual leaf address space (stateless) |
| Hypertree layers | `d` | 7 | Each XMSS subtree has height `h' = h / d = 9` (`512` leaves) |
| FORS tree height | `a` | 12 | `2^12 = 4,096` leaves per FORS tree |
| FORS tree count | `k` | 14 | `k * a = 168` bits (`21` bytes) |
| Winternitz parameter | `w` (`lg_w`) | 16 (`4`) | `len1 = 32`, `len2 = 3`, `len = 35` WOTS+ chains |
| Message digest length | `m` | 30 | `21 B` FORS + `7 B` (`54`-bit) `idx_tree` + `2 B` (`9`-bit) `idx_leaf` |
| Public key size | `PK_BYTES` | **32 B** | `PK.seed (16 B) \|\| PK.root (16 B)` |
| Secret key size | `SK_BYTES` | **64 B** | `SK.seed (16 B) \|\| SK.prf (16 B) \|\| PK.seed (16 B) \|\| PK.root (16 B)` |
| Signature size | `SIG_BYTES` | **7,856 B** | `(1 + 14*13 + 63 + 7*35) * 16 = 491 * 16` |
| External pure-mode prefix | `0x00 \|\| len(ctx) \|\| ctx` | `ctx = "PQR-L1-SIGHASH-V1"` | `17 B <= 255 B` per FIPS 205 §10.2 |

Per FIPS 205 §11.2.1 (Category 1 SHA2), all tweakable primitives (`PRF`, `F`, `H`, `T_l`, `PRF_msg`, `H_msg`) use **SHA-256 exclusively** (no SHA-512), with 22-byte compressed addresses `ADRS^c = ADRS[3] || ADRS[8..16] || ADRS[19] || ADRS[20..32]` and a 64-byte `PK.seed || 0^48` prefix block. Because `PK.seed || 0^48` is exactly one SHA-256 block, precomputing its midstate once per verification eliminates one SHA-256 compression from every `F`, `H`, `PRF`, and `T_l` invocation without altering a single output bit.

#### Empirical Apples-to-Apples Benchmark vs. `crates/pq-bench` Toy-Hypertree

Measured on the **same commodity x86_64 host** (`Intel Core i5-4278U @ 2.60 GHz`, Linux, pure scalar Rust FIPS 180-4 SHA-256 with **zero SHA-NI, zero AVX2/SIMD hashing, and zero external dependencies**):

| Metric | `crates/pq-bench` Toy-Hypertree (`n=32, h=12, d=2, a=6`; NOT FIPS 205) | `crates/slh-dsa-fips205` **NIST FIPS 205 `SLH-DSA-SHA2-128s`** (`n=16, h=63, d=7, h'=9, a=12, k=14`) | Engineering Observation |
| --- | ---: | ---: | --- |
| Public Key (B) | 64 | **32** | 2x smaller (`2 * n` with `n = 16`) |
| Secret Key (B) | 64 | **64** | Exact FIPS 205 layout (`4 * n`) |
| Signature (B) | 7,840 | **7,856** | Exact FIPS 205 length (`122.75x` 64 B ECDSA) |
| NIST ACVP FIPS 205 KATs | 0 (non-KAT) | **66 / 66 PASS** | 10 `keyGen` + 28 `sigGen` + 28 `sigVer` byte-for-byte |
| Keygen (1-core, ms) | 181.70 | **161.51** | Top XMSS layer (`512` WOTS+ leaves, `len = 35`) |
| Sign (1-core, ms) | 238.57 | **1,105.96** | **4.64x heavier than toy** (`7` XMSS layers + `14 * 4,096` FORS leaves) |
| Verify (1-core, ms) | 3.132 | **0.987** | **3.17x faster than toy** (`n = 16`, `len = 35`, 1-block `PK.seed` midstate) |
| Peak Verify Heap (B) | 4,408 | **0** | Pure stack buffers (`224 B` FORS + `560 B` WOTS+ + `104 B` SHA-256) |
| `P2PQH` full tx verify (ms) | — | **1.011** | Full txid, conservation, template hash, `sighash_v1`, and FIPS 205 verify |
| `HTLC_OR_MULTISIG` 2-of-3 verify (ms) | — | **1.809** | Full template + monotonic pre-pass + 2 FIPS 205 verifies |

**Two critical empirical corrections over earlier toy-parameter extrapolations:**
1. **Signing cost is higher than naive toy scaling (`1.11 s` scalar vs. `150–350 ms` prose estimates):** Real `SLH-DSA-SHA2-128s` executes `~2.21M` SHA-256 compressions per signature across 7 XMSS subtrees (`512` leaves each) and 14 FORS trees (`4,096` leaves each). On a 2014 scalar laptop CPU without SHA-NI this takes `1.11 s` (`~0.10–0.25 s` on modern CPUs with SHA-NI / ARMv8 Crypto extensions). For a high-assurance Store-of-Value settlement layer (infrequent L1 spends, cold custody, channel opens/closes), `~1 s` signing is well within acceptable UX bounds, while hardware wallet firmware must budget explicitly for this latency rather than toy estimates.
2. **Verification cost is far lower than naive layer-count scaling (`0.987 ms/sig` with `0 B` heap):** Naive extrapolation from `pq-bench` multiplied 2 layers -> 7 layers and predicted `~2.5–3.5 ms/sig`. In practice, true FIPS 205 `SLH-DSA-SHA2-128s` uses `n = 16` (`len = 35` chains instead of `len = 67`) and §11.2.1 compressed `ADRS^c` + `PK.seed || 0^48` midstates, bringing pure scalar verification down to **`0.987 ms/sig`** (`~2,160` SHA-256 compressions) with **`0 B` heap allocation**.

#### Block-Level Raw Witness & Parallel Verification Budget (600 s Block Interval)

| Inputs / Block | Raw Witness (`7,888 B`/in) | 1-Core Verify (s) | 4-Core Verify (s) | 8-Core Verify (s) | Raw L1 Inputs/s |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 500 | 3.76 MB | 0.494 s | 0.123 s | 0.062 s | 0.83 |
| 1,000 | 7.52 MB | 0.987 s | 0.247 s | 0.123 s | 1.67 |
| 2,000 | 15.05 MB | 1.975 s | 0.494 s | 0.247 s | 3.33 |

Even on a 12-year-old scalar CPU with zero hardware SHA acceleration, verifying a worst-case 2,000-input block takes under `2.0 s` on a single core (`< 0.5 s` on 4 cores, `< 0.25 s` on 8 cores).

---

### 3.2 Segregated Witness (`TxCore` vs. `TxWitness`) & Domain-Separated `sighash_v1`

Every L1 transaction is split into a non-malleable core body and a segregated witness container:

- **`TxCore`** (immutable commitment hashed into `txid`):
  - `version: u32`
  - `lock_time: BlockHeight` (`u64`)
  - `inputs: Vec<TxInputCore>` where `TxInputCore = { prevout: OutPoint { txid: Hash32, vout: u32 }, sequence: u64 }`
  - `outputs: Vec<TxOutput>` where `TxOutput = { amount_atoms: Amount, template_hash: Hash32 }` (`40 B` fixed output commitment; hides unspent public keys until spend time)
  - `txid = SHA-256("PQR-L1-TXID-V1" || canonical_encode(TxCore))`
- **`TxWitness`** (prunable after finality depth; committed separately in block witness root):
  - `input_witnesses: Vec<InputWitness>` (exact 1-to-1 length match with `tx_core.inputs`)
  - `wtxid = SHA-256("PQR-L1-WTXID-V1" || txid || canonical_encode(TxWitness))`
- **Block Merkle Commitment Hygiene:** Block header `txid_root` and `witness_root` Merkle trees MUST enforce distinct 1-byte domain prefixes (`0x00 || leaf` vs. `0x01 || left || right`) and bind exact tree depth in proofs to prevent internal-node / empty-proof second-preimage forgery.
- **Canonical `sighash_v1`:** Every signature across all four templates signs a 32-byte digest under FIPS 205 pure external mode with context `L1_SLH_DSA_CONTEXT = b"PQR-L1-SIGHASH-V1"`:

```text
sighash_v1 = SHA-256(
    "PQR-L1-SIGHASH-V1"      ||  // 17 B domain tag
    tx_core_hash             ||  // 32 B non-malleable txid
    input_index              ||  //  4 B big-endian u32
    prevout.txid             ||  // 32 B spent UTXO txid
    prevout.vout             ||  //  4 B big-endian u32
    spent_amount_atoms       ||  //  8 B big-endian u64 (protects offline signers from fee siphoning)
    template_hash            ||  // 32 B canonical SpendTemplate commitment
    branch_tag               ||  //  1 B explicit spend-branch domain separator
    signer_index_present     ||  //  1 B (0x00 for single-sig/hashlock, 0x01 for multisig)
    signer_index                 //  1 B (0x00 if absent, else slot index in 0..n)
)
```

---

### 3.3 Four Fixed Ossified L1 Spend Templates & Anti-Replay Invariants

Each `TxOutput.template_hash` commits to `SHA-256("PQR-L1-TEMPLATE-V1" || template_tag || canonical_fields)`, where every public key hash is `pubkey_hash(pk) = SHA-256("PQR-L1-PKH-V1" || pk)` (`32 B`):

| Tag | Template | Fields | Witness & Spend Rules |
| --- | --- | --- | --- |
| `0x01` | `P2PQH` | `pubkey_hash: Hash32` | Reveal `pk` matching `pubkey_hash`; verify `SLH-DSA-SHA2-128s` sig over `sighash_v1(..., branch_tag = 0x01, None)`. |
| `0x02` | `P2PQH_CLTV` | `pubkey_hash: Hash32`, `unlock_height: u64` | Require `spend_height >= unlock_height` and `unlock_height <= tx_core.lock_time <= spend_height`; verify `pk` and sig over `branch_tag = 0x02`. |
| `0x03` | `P2PQH_CSV` | `pubkey_hash: Hash32`, `relative_blocks: u64` | **Template invariant:** `relative_blocks >= 1` (`0` invalid). **Spend rule:** `unlock = confirm_height.checked_add(relative_blocks)` (overflow rejected as `TimelockOverflow`); require `spend_height >= unlock` and `input.sequence >= relative_blocks`; verify `pk` and sig over `branch_tag = 0x03`. |
| `0x04` | `HTLC_OR_MULTISIG` | `hash_lock: Hash32`, `receiver_pubkey_hash: Hash32`, `timeout_height: u64`, `threshold_k: u8`, `fallback_pubkey_hashes: Vec<Hash32>` | **Template invariant:** `1 <= threshold_k <= n <= 15` and all `n` entries in `fallback_pubkey_hashes` are **pairwise distinct**. Two mutually domain-separated spend branches below. |

#### Explicit Security Invariants Closing All Known Template Vulnerability Classes

1. **Multisig Replay & Ordering Immunity (`HTLC_OR_MULTISIG`, `branch_tag = 0x20`):**
   - `SpendTemplate::validate()` rejects duplicate public-key hashes inside `fallback_pubkey_hashes` (`DuplicateMultisigPubkeyHash`) and any threshold outside `1 <= k <= n <= 15` (`InvalidMultisigThreshold`).
   - Spend validation enforces `spend_height >= timeout_height` and `timeout_height <= tx_core.lock_time <= spend_height`, exact witness count `signers.len() == k`, and a fast `O(k)` structural pre-pass BEFORE executing any cryptographic signature check:
     - `signer_index < n` (`SignerIndexOutOfBounds`);
     - **Strict monotonic index order:** `idx[0] < idx[1] < ... < idx[k-1]` (`NonMonotonicSignerIndex`);
     - `pubkey_hash(signer.pubkey) == fallback_pubkey_hashes[signer_index]` (`PubkeyHashMismatch`);
     - `signer.signature.len() == 7,856` (`InvalidSignatureLength`).
   - Only after all `k` structural checks pass does the verifier check each signature against `sighash_v1(..., branch_tag = 0x20, Some(signer_index))`. A single keyholder can never repeat `(0, pk0, sig0)` to forge `2-of-3` or `15-of-15`, nor force `k - 1` wasted SLH-DSA verifications on a malformed witness.
2. **HTLC Branch Authorization & Cross-Branch Replay Immunity (`0x10` vs. `0x20`):**
   - The Hashlock branch (`branch_tag = 0x10`) requires BOTH a fixed-length `32 B` preimage satisfying constant-time `SHA-256(preimage) == hash_lock` AND a valid `SLH-DSA-SHA2-128s` signature from `receiver_pubkey` matching `receiver_pubkey_hash` over `sighash_v1(..., branch_tag = 0x10, None)`.
   - Because `0x10 != 0x20` is hashed into `sighash_v1`, a signature generated for the Hashlock branch cannot be replayed on the Timeout Multisig branch (or vice versa), even in the worst case where `receiver_pubkey` is also a member of `fallback_pubkey_hashes`.
3. **CSV Zero-Value & Arithmetic Overflow Immunity (`0x03`):**
   - `relative_blocks == 0` is rejected unconditionally both at UTXO construction and inside `verify_input_spend`.
   - `confirm_height.checked_add(relative_blocks)` eliminates `u64` wraparound in both debug and release builds (`TimelockOverflow`), and off-by-one early spends (`spend_height == confirm_height + relative_blocks - 1`) are deterministically rejected.

---

### 3.4 Transparent UTXO Supply Auditability & Phase-2 Optional STARK Aggregation Gate

#### Mandatory L1 Supply Conservation

Every transaction and block enforces checked integer conservation (`crates/slh-dsa-fips205::templates::verify_transparent_conservation`, aligned with `crates/core-types::emission::MAX_SUPPLY_CAP` and `lean/monetary-invariants`):

```text
sum(inputs)                 <-- checked u64 addition, <= MAX_SUPPLY_ATOMS (21,000,000 * 10^8)
available = sum(inputs) + subsidy  <-- checked u64 addition, <= MAX_SUPPLY_ATOMS
sum(outputs)                <-- checked u64 addition, <= MAX_SUPPLY_ATOMS
sum(outputs) <= available   <-- fee = available - sum(outputs) >= 0
```

Intra-transaction duplicate `OutPoint` references are rejected before signature checks (`DuplicateInputOutPoint`).

#### Phase-2 Optional Witness-Only Mersenne31 STARK Breakeven Analysis

Genesis launches **without** STARK dependency (`Phase 1` = raw `SLH-DSA-SHA2-128s` witnesses). To quantify when an optional `Phase 2` per-block witness-only FRI STARK over `lean/mersenne31` pays for itself, `crates/slh-dsa-fips205` models a conservative `128 KiB` (`131,072 B`) STARK proof with `35.0 ms` single-core verification against our measured `0.987 ms/sig` raw verification:

- **Bandwidth breakeven:** `N >= 17` inputs/block (`17 * 7,888 B = 134,096 B > 131,072 B`).
- **1-core CPU verify breakeven:** `N >= 36` inputs/block (`36 * 0.987 ms = 35.5 ms >= 35.0 ms`).

| Block Inputs (`N`) | Raw Witness (KiB) | Optional STARK Proof (KiB) | Bandwidth Compression | Raw 1-Core Verify (ms) | STARK 1-Core Verify (ms) | Verify Speedup |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 77.0 | 128.0 | 0.60x | 9.9 | 35.0 | 0.28x |
| 20 | 154.1 | 128.0 | 1.20x | 19.7 | 35.0 | 0.56x |
| 50 | 385.2 | 128.0 | 3.01x | 49.4 | 35.0 | 1.41x |
| 100 | 770.3 | 128.0 | 6.02x | 98.7 | 35.0 | 2.82x |
| 500 | 3,851.6 | 128.0 | **30.09x** | 493.6 | 35.0 | **14.10x** |
| 1,000 | 7,703.1 | 128.0 | **60.18x** | 987.3 | 35.0 | **28.21x** |
| 2,000 | 15,406.2 | 128.0 | **120.36x** | 1,974.6 | 35.0 | **56.42x** |

**Hard Phase-2 Deferral Gate (Non-Negotiable):**
1. **No genesis dependency:** Mainnet launches and ossifies cleanly with raw FIPS 205 witnesses only.
2. **Witness-only scope:** A Phase-2 STARK proof may *only* attest to signature validity over already-transparent `TxCore` commitments; it may never hide UTXO amounts or replace `verify_transparent_conservation`.
3. **Permanent raw-signature fallback:** Raw `SLH-DSA-SHA2-128s` witnesses remain valid forever so users are never dependent on specialized STARK provers for censorship resistance.
4. **End-to-end formal verification prerequisite:** Activation requires a zero-`sorry` Lean 4 proof of the SHA-256 AIR and FRI verifier over `lean/mersenne31`, including release-safe canonical field-element range enforcement (`x < 2^31 - 1` checked unconditionally, never via `debug_assert!`).

---

## 4. Adversarial Threat Model & Trade-Offs

### 4.1 Threat Matrix

| Adversary / Failure Mode | Impact Under Alternative Designs | Mitigation Under This Proposal |
| --- | --- | --- |
| **Undetectable ZK Supply Inflation** | A single under-constrained AIR gate in shielded UTXOs enables infinite hidden counterfeiting. | Eliminated at L1: transparent `u64` amounts verified by elementary checked arithmetic proved in `lean/monetary-invariants`. |
| **Quantum Adversary (Shor & Grover)** | Shor breaks ECDSA/Schnorr/BLS completely; algebraic attacks threaten newer lattice assumptions. | Zero elliptic curves or lattices. `SLH-DSA-SHA2-128s` relies solely on SHA-256 security (NIST Category 1 PQ) with 256-bit `P2PQH` and `sighash_v1` commitments. |
| **Wallet Backup / State-Loss Footgun** | Stateful XMSS/WOTS+ leaks the private key upon a single index reuse after backup restore. | Stateless `SLH-DSA-SHA2-128s` supports `2^64` signatures safely with deterministic or hedged `PRF_msg` randomization (`addrnd`). |
| **Multisig Replay / HTLC Cross-Branch / CSV Overflow** | Single signer forges `k-of-n`; Hashlock signature replays on Timeout branch; `relative_blocks = 0` or `u64` wrap bypasses timelocks. | Closed structurally and cryptographically in `templates.rs` with 100% deterministic regression test coverage. |
| **Signature-Flood / Heap-Exhaustion DoS** | Unbounded multisig `k`, heap allocations per verify, or late structural checks enable CPU/RAM DoS. | Hard cap `k <= 15`; `0 B` peak heap per `slh_verify`; `O(k)` pre-pass rejects invalid witnesses before any SHA-256 chain runs; witness fee-per-weight-unit mempool relay rules; post-finality witness pruning. |
| **Release-Mode Arithmetic & Parsing UB** | `debug_assert!`-only preconditions or unchecked integer shifts panic in debug and silently corrupt consensus in `--release`. | Zero `debug_assert!`-only security checks, zero `unwrap()` on untrusted wire data, checked `u64` arithmetic, fixed-length validation, constant-time root/preimage comparison (`ct_eq`). |
| **AI Hyperscaler & Governance Capture** | On-chain governance or upgradeable L1 VMs create capture vectors for well-funded actors. | Permanent L1 ossification: four fixed templates, zero VM opcodes, zero admin keys. |

### 4.2 Intentional Trade-Offs

1. **No base-layer shielded UTXO amounts:** Transaction amounts and spend graphs are publicly auditable on L1. Users requiring transactional privacy compose off-chain CoinJoin/PayJoin or L2 protocols, avoiding existential monetary inflation risk in L1 consensus.
2. **Modest raw L1 throughput (`~1.7–3.3` inputs/s at `7.5–15 MB` raw witnesses per 10-minute block):** L1 is explicitly architected as a high-assurance Store-of-Value settlement base feeding L2 channels (`P2PQH_CSV` + `HTLC_OR_MULTISIG`), with optional Phase-2 STARK witness compression unlocking `30x–120x` witness bandwidth savings once formally verified.
3. **~1.1 s pure-scalar signing latency on older CPUs without SHA-NI:** Accepted explicitly in exchange for minimal `7,856 B` stateless hash-only signatures (`128s` "small" over `128f` "fast" `17,088 B`), reducing permanent chain bandwidth by `2.17x` while keeping commodity verification under `1 ms/sig`.
4. **No general-purpose L1 smart contracts:** Expressive programmable finance belongs strictly off L1.

---

## 5. Verification Artifacts (KATs, Benchmarks, Regression Suite & Lean 4 Scope)

### 5.1 Accompanying Code & Executable Evidence in This PR

1. **[`crates/slh-dsa-fips205`](../../crates/slh-dsa-fips205/README.md):** Zero-external-dependency, `MIT OR Apache-2.0` Rust crate containing:
   - `src/sha256.rs`: Clean-room FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA-256, RFC 8017 MGF1-SHA-256, precomputed `PK.seed || 0^48` midstate, and constant-time equality `ct_eq` (verified against NIST CAVP SHA-256 and RFC 4231 HMAC-SHA-256 KATs).
   - `src/fips205.rs`: Complete NIST FIPS 205 `SLH-DSA-SHA2-128s` implementation (`slh_keygen`, `slh_sign`, `slh_sign_with_randomness`, `slh_verify`, plus internal interfaces `slh_keygen_internal`, `slh_sign_internal`, `slh_verify_internal`) with `0 B` verify heap.
   - `src/templates.rs`: Canonical segregated-witness `TxCore` / `TxWitness`, domain-separated `sighash_v1`, transparent `verify_transparent_conservation`, and all four hardened spend templates.
   - `src/main.rs`: Reproducible benchmark runner (`cargo run --release --locked -p slh-dsa-fips205`) emitting Markdown tables and structured JSON covering single-core latencies, `PeakAlloc` heap tracking, block budgets, and Phase-2 Mersenne31 STARK breakeven points.
2. **Official NIST ACVP FIPS 205 Cross-Verification (`usnistgov/ACVP-Server@c719d09ba78c58c8a2083f0967c23fafb2e088bc`):**
   - Full offline cross-check passed **66 / 66 official `SLH-DSA-SHA2-128s` vectors byte-for-byte**:
     - `SLH-DSA-keyGen-FIPS205` (`tgId=1`): **10 / 10** exact 64 B `sk` + 32 B `pk` matches.
     - `SLH-DSA-sigGen-FIPS205` (`tgId=19, 31, 55, 67`): **28 / 28** exact 7,856-byte signature matches across external pure & internal interfaces, both deterministic and hedged modes.
     - `SLH-DSA-sigVer-FIPS205` (`tgId=19, 31`): **28 / 28** exact matches (4 positive accepts + 24 negative rejects including length 7,855/7,857 B and tampered payloads).
   - Embedded CI test suite `tests/fips205_kat_and_tamper.rs` runs official ACVP `keyGen` (`tcId=1..3`), `sigGen` (`tcId=160, 271, 474, 583`), positive & negative `sigVer` (`tcId=258, 256, 260, 261, 427, 431`), plus exhaustive bit-flip tampering across `R`, all 14 FORS trees, all 7 Hypertree layers, message, context (`255 B` vs. `256 B`), and public key.
3. **Canonical Template Security Regression Suite (`tests/templates_security_regression.rs`):**
   - End-to-end tests with genuine FIPS 205 signatures covering all four templates, segregated-witness non-malleability, multisig tuple replay (`2-of-3` and `15-of-15`), duplicate template pubkeys, non-monotonic indices, HTLC cross-branch signature replay (`0x10 <-> 0x20`), CSV `relative_blocks = 0` and `u64::MAX` overflow, intra-tx duplicate `OutPoint` rejection, and transparent supply conservation.

### 5.2 Existing & Phase 1 Lean 4 Formal-Verification Scope

- **Existing Gate `G2` foundations:** `lean/monetary-invariants` (`conservation_of_value`, `supply_cap_bound`, `no_double_spend`, `cumulative_block_supply_le_cap`) and `lean/mersenne31` (`P = 2^31 - 1` field laws).
- **Phase 1 `*Spec.lean` targets upon RFC-003 ratification:**
  1. `lean/spend-templates/SpendTemplatesSpec.lean`: Formalizes the 4-template state transition predicate, proving `O(k)` (`k <= 15`) bounded signature checks, strict distinctness of satisfied multisig signers (`idx[0] < ... < idx[k-1] < n` + pairwise distinct pubkeys => `k` distinct keyholders), disjointness of HTLC branch digests (`0x10 != 0x20`), CSV overflow-free monotonicity (`relative_blocks >= 1`), and `txid` invariance under witness mutation.
  2. `lean/fips205-core/Fips205CoreSpec.lean`: Formalizes FIPS 205 `SLH-DSA-SHA2-128s` WOTS+ checksum monotonicity (no forgery without preimage/collision on `F`), FORS/XMSS Merkle authentication-path root reconstruction soundness, and `base_2b` bit-extraction totality.
