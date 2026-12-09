//! Executable Tier T4 Red-Team Verification Harness for `RFC-004` (PR #40 @ `2837122`).
//!
//! Demonstrates five deterministic security, economic, and soundness breaks in PR #40's
//! `crates/launch-audit/src/merkle.rs`:
//!
//! 1. **Break 1A — Non-Adjacent Duplicate Commit Bypass (`merkle.rs:236, 256`):**
//!    Sorting by `(pr_number, id)` and checking only `sorted[i - 1]` lets duplicate
//!    `(pr_number, commit_sha)` entries separated by any intermediate `id` mint double genesis share.
//! 2. **Break 1B — Hex-Case Duplicate Commit Bypass (`merkle.rs:244, 256`):**
//!    Accepting uppercase/lowercase ASCII hex (`is_ascii_hexdigit()`) while deduplicating with
//!    case-sensitive `==` lets the exact same 40-char git SHA claim genesis allocation `2^k` times.
//! 3. **Break 2 — Dead-Code 15% Anti-Concentration Ceiling (`merkle.rs:14-16`):**
//!    `SINGLE_CONTRIBUTOR_MAX_BPS = 1_500` and `CONCENTRATION_CAP_MIN_CONTRIBUTORS = 20` are
//!    declared publicly and advertised in RFC-004 but never enforced in `audit_and_build_genesis`;
//!    in a 25-contributor set, one handle captures `97.66%` (`512,695` coins) of `GENESIS_WORK_CAP`.
//! 4. **Break 3 — `u128` Multiplication Overflow in Anti-Farming Clamp (`merkle.rs:285-286`):**
//!    Valid `u64` credit points (`major_raw = 2^60`, `T1 = 2^60`) overflow `(pts * micro_budget)`
//!    in `u128`, panicking in debug builds and silently wrapping effective weights in release builds.
//! 5. **Break 4 — Merkle Verifier Accepts Internal Nodes & Depth-0 Root (`merkle.rs:198-211`):**
//!    `verify_merkle_proof` accepts raw `[u8; 32]` without enforcing `LEAF_DOMAIN (0x00)` hashing
//!    or tree cardinality bounds, returning `true` for internal node `N01` and for `(root, &[], root)`.
//!
//! Zero external dependencies (`MIT OR Apache-2.0`, Gate G0 compliant).

use pq_bench::sha256::{sha256, Sha256};
use std::collections::{HashMap, HashSet};

pub const BASE_UNITS_PER_COIN: u64 = 100_000_000;
pub const MAX_SUPPLY_CAP: u64 = 21_000_000 * BASE_UNITS_PER_COIN;
pub const GENESIS_WORK_CAP: u64 = 525_000 * BASE_UNITS_PER_COIN;

pub const LEAF_DOMAIN: u8 = 0x00;
pub const NODE_DOMAIN: u8 = 0x01;
pub const MICRO_TASK_POOL_MAX_BPS: u64 = 1_000;
pub const SINGLE_CONTRIBUTOR_MAX_BPS: u64 = 1_500;
pub const CONCENTRATION_CAP_MIN_CONTRIBUTORS: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tier {
    T0,
    T1,
    T2,
    T3,
    T4,
    SR,
}

impl Tier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::T0 => "T0",
            Self::T1 => "T1",
            Self::T2 => "T2",
            Self::T3 => "T3",
            Self::T4 => "T4",
            Self::SR => "SR",
        }
    }

    pub fn is_micro_task(&self) -> bool {
        matches!(self, Self::T0 | Self::T1)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntry {
    pub id: String,
    pub pr_number: u64,
    pub commit_sha: String,
    pub tier: Tier,
    pub contributor_github: String,
    pub credit_points: u64,
    pub pq_pubkey_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisLeaf {
    pub entry_id: String,
    pub pr_number: u64,
    pub commit_sha: String,
    pub contributor_github: String,
    pub tier: Tier,
    pub raw_credit_points: u64,
    pub effective_credit_points: u64,
    pub allocated_base_units: u64,
    pub pq_pubkey_hash: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofSide {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerkleStep {
    pub side: ProofSide,
    pub sibling: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisAuditReport {
    pub entry_count: usize,
    pub total_raw_points: u64,
    pub micro_task_clamped: bool,
    pub total_allocated_base_units: u64,
    pub unallocated_burned_base_units: u64,
    pub merkle_root: [u8; 32],
    pub leaves: Vec<GenesisLeaf>,
}

pub fn hash_genesis_leaf(leaf: &GenesisLeaf) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&[LEAF_DOMAIN]);
    h.update(b"PQR-RFC004-GENESIS-LEAF-V1|");
    h.update(&(leaf.entry_id.len() as u32).to_be_bytes());
    h.update(leaf.entry_id.as_bytes());
    h.update(&leaf.pr_number.to_be_bytes());
    h.update(&(leaf.commit_sha.len() as u32).to_be_bytes());
    h.update(leaf.commit_sha.as_bytes());
    h.update(&(leaf.contributor_github.len() as u32).to_be_bytes());
    h.update(leaf.contributor_github.as_bytes());
    h.update(leaf.tier.as_str().as_bytes());
    h.update(&leaf.effective_credit_points.to_be_bytes());
    h.update(&leaf.allocated_base_units.to_be_bytes());
    h.update(&leaf.pq_pubkey_hash);
    h.finalize()
}

pub fn hash_internal_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&[NODE_DOMAIN]);
    h.update(left);
    h.update(right);
    h.finalize()
}

pub fn compute_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    if leaf_hashes.is_empty() {
        return sha256(b"PQR-RFC004-EMPTY-GENESIS");
    }
    let mut level = leaf_hashes.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(hash_internal_node(&level[i], &level[i + 1]));
            } else {
                next.push(level[i]);
            }
            i += 2;
        }
        level = next;
    }
    level[0]
}

pub fn build_merkle_proof(leaf_hashes: &[[u8; 32]], mut index: usize) -> Option<Vec<MerkleStep>> {
    if index >= leaf_hashes.len() {
        return None;
    }
    let mut proof = Vec::new();
    let mut level = leaf_hashes.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                if i == index {
                    proof.push(MerkleStep {
                        side: ProofSide::Right,
                        sibling: level[i + 1],
                    });
                } else if i + 1 == index {
                    proof.push(MerkleStep {
                        side: ProofSide::Left,
                        sibling: level[i],
                    });
                }
                next.push(hash_internal_node(&level[i], &level[i + 1]));
            } else {
                next.push(level[i]);
            }
            i += 2;
        }
        index /= 2;
        level = next;
    }
    Some(proof)
}

/// Verbatim reproduction of PR #40 (`2837122`) `crates/launch-audit/src/merkle.rs:198-338`.
pub mod pr40_vulnerable {
    use super::*;

    /// Verbatim PR #40 `verify_merkle_proof` (`merkle.rs:198-211`).
    /// BUG 4: Accepts raw 32-byte digest with no `LEAF_DOMAIN` enforcement or cardinality check.
    pub fn verify_merkle_proof(
        leaf_hash: [u8; 32],
        proof: &[MerkleStep],
        expected_root: [u8; 32],
    ) -> bool {
        let mut current = leaf_hash;
        for step in proof {
            current = match step.side {
                ProofSide::Left => hash_internal_node(&step.sibling, &current),
                ProofSide::Right => hash_internal_node(&current, &step.sibling),
            };
        }
        current == expected_root
    }

    /// Verbatim PR #40 `audit_and_build_genesis` (`merkle.rs:221-338`).
    pub fn audit_and_build_genesis(
        entries: &[LedgerEntry],
        target_pool_base_units: u64,
    ) -> Result<GenesisAuditReport, String> {
        if target_pool_base_units > GENESIS_WORK_CAP {
            return Err("exceeds GENESIS_WORK_CAP".to_string());
        }
        if entries.is_empty() {
            return Err("empty ledger".to_string());
        }

        // BUG 1A: Sorts by (pr_number, id), not (pr_number, commit_sha).
        let mut sorted = entries.to_vec();
        sorted.sort_by(|a, b| a.pr_number.cmp(&b.pr_number).then_with(|| a.id.cmp(&b.id)));

        for i in 0..sorted.len() {
            let e = &sorted[i];
            if e.contributor_github.trim().is_empty() {
                return Err("empty contributor_github".to_string());
            }
            // BUG 1B: Accepts mixed-case hex, then compares case-sensitively against sorted[i - 1].
            if e.commit_sha.len() != 40 || !e.commit_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("non-canonical commit_sha".to_string());
            }
            if e.pr_number == 0 || e.credit_points == 0 {
                return Err("invalid pr_number or credit_points".to_string());
            }
            if i > 0
                && sorted[i - 1].pr_number == e.pr_number
                && sorted[i - 1].commit_sha == e.commit_sha
            {
                return Err("duplicate merged work entry".to_string());
            }
        }

        let mut micro_raw: u128 = 0;
        let mut major_raw: u128 = 0;
        for e in &sorted {
            if e.tier.is_micro_task() {
                micro_raw += e.credit_points as u128;
            } else {
                major_raw += e.credit_points as u128;
            }
        }
        let total_raw_points = u64::try_from(micro_raw + major_raw).map_err(|_| "raw overflow")?;

        let scale_factor: u128 = 10_000;
        let micro_task_clamped = major_raw > 0 && micro_raw * 9 > major_raw;

        // BUG 3: `(e.credit_points as u128) * micro_budget` overflows u128 for large valid u64 inputs!
        // BUG 2: SINGLE_CONTRIBUTOR_MAX_BPS (15%) is never enforced anywhere below!
        let mut eff_weights: Vec<u128> = Vec::with_capacity(sorted.len());
        for e in &sorted {
            let w = if micro_task_clamped && e.tier.is_micro_task() {
                let micro_budget = (major_raw * scale_factor) / 9;
                ((e.credit_points as u128) * micro_budget) / micro_raw
            } else {
                (e.credit_points as u128) * scale_factor
            };
            eff_weights.push(w);
        }

        let total_eff: u128 = eff_weights.iter().sum();
        let mut leaves = Vec::with_capacity(sorted.len());
        let mut total_allocated: u64 = 0;

        for (e, &w) in sorted.iter().zip(eff_weights.iter()) {
            let alloc_u128 = ((target_pool_base_units as u128) * w) / total_eff;
            let alloc = u64::try_from(alloc_u128).map_err(|_| "alloc overflow")?;
            total_allocated = total_allocated.checked_add(alloc).ok_or("total overflow")?;
            leaves.push(GenesisLeaf {
                entry_id: e.id.clone(),
                pr_number: e.pr_number,
                commit_sha: e.commit_sha.clone(),
                contributor_github: e.contributor_github.clone(),
                tier: e.tier.clone(),
                raw_credit_points: e.credit_points,
                effective_credit_points: u64::try_from(w / scale_factor).unwrap_or(0),
                allocated_base_units: alloc,
                pq_pubkey_hash: e.pq_pubkey_hash,
            });
        }

        let leaf_hashes: Vec<[u8; 32]> = leaves.iter().map(hash_genesis_leaf).collect();
        let merkle_root = compute_merkle_root(&leaf_hashes);

        Ok(GenesisAuditReport {
            entry_count: leaves.len(),
            total_raw_points,
            micro_task_clamped,
            total_allocated_base_units: total_allocated,
            unallocated_burned_base_units: GENESIS_WORK_CAP - total_allocated,
            merkle_root,
            leaves,
        })
    }
}

/// Hardened reference implementation resolving all 5 PR #40 defects.
pub mod fixed_reference {
    use super::*;

    /// Enforces `LEAF_DOMAIN` leaf hashing internally and rejects empty proofs when `leaf_count > 1`.
    pub fn verify_genesis_leaf_proof(
        leaf: &GenesisLeaf,
        proof: &[MerkleStep],
        expected_root: [u8; 32],
        leaf_count: usize,
    ) -> bool {
        if leaf_count == 0 {
            return false;
        }
        if leaf_count > 1 && proof.is_empty() {
            return false;
        }
        let max_depth = (usize::BITS - (leaf_count - 1).leading_zeros()) as usize;
        if proof.len() > max_depth {
            return false;
        }
        let mut current = hash_genesis_leaf(leaf);
        for step in proof {
            current = match step.side {
                ProofSide::Left => hash_internal_node(&step.sibling, &current),
                ProofSide::Right => hash_internal_node(&current, &step.sibling),
            };
        }
        current == expected_root
    }

    /// Overflow-free, case-normalized, globally deduplicated, 15%-concentration-capped audit builder.
    pub fn audit_and_build_genesis(
        entries: &[LedgerEntry],
        target_pool_base_units: u64,
    ) -> Result<GenesisAuditReport, String> {
        if target_pool_base_units > GENESIS_WORK_CAP {
            return Err("exceeds GENESIS_WORK_CAP".to_string());
        }
        if entries.is_empty() {
            return Err("empty ledger".to_string());
        }

        let mut sorted = entries.to_vec();
        sorted.sort_by(|a, b| a.pr_number.cmp(&b.pr_number).then_with(|| a.id.cmp(&b.id)));

        // Fix 1A & 1B: Require canonical lowercase 40-char hex AND global commit_sha deduplication.
        let mut seen_commits: HashSet<String> = HashSet::with_capacity(sorted.len());
        let mut distinct_handles: HashSet<String> = HashSet::new();
        let mut micro_raw: u128 = 0;
        let mut major_raw: u128 = 0;

        for e in &sorted {
            let handle = e.contributor_github.trim().to_ascii_lowercase();
            if handle.is_empty() {
                return Err("empty contributor_github".to_string());
            }
            if e.commit_sha.len() != 40
                || !e
                    .commit_sha
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(format!(
                    "non-canonical lowercase hex commit_sha '{}'",
                    e.commit_sha
                ));
            }
            if e.pr_number == 0 || e.credit_points == 0 {
                return Err("invalid pr_number or credit_points".to_string());
            }
            if !seen_commits.insert(e.commit_sha.clone()) {
                return Err(format!("duplicate commit_sha {}", e.commit_sha));
            }
            distinct_handles.insert(handle);
            if e.tier.is_micro_task() {
                micro_raw += e.credit_points as u128;
            } else {
                major_raw += e.credit_points as u128;
            }
        }

        let total_raw_u128 = micro_raw + major_raw;
        let total_raw_points = u64::try_from(total_raw_u128).map_err(|_| "raw overflow")?;

        // Fix 3: Partition target pool directly without `credit_points * major_raw * scale_factor`
        // multiplication. Since `target_pool <= 5.25e13 < 2^46` and `pts < 2^64`, every product is
        // `< 2^110 << 2^128` (provably overflow-free for ALL u64 inputs).
        let micro_task_clamped = major_raw > 0 && micro_raw * 9 > major_raw;
        let (micro_pool, major_pool): (u128, u128) = if micro_task_clamped {
            let mp = ((target_pool_base_units as u128) * (MICRO_TASK_POOL_MAX_BPS as u128)) / 10_000;
            (mp, (target_pool_base_units as u128) - mp)
        } else {
            let mp = ((target_pool_base_units as u128) * micro_raw) / total_raw_u128;
            (mp, (target_pool_base_units as u128) - mp)
        };

        // Compute uncapped per-entry allocations first.
        let mut raw_allocs: Vec<u64> = Vec::with_capacity(sorted.len());
        for e in &sorted {
            let a = if e.tier.is_micro_task() {
                if micro_raw == 0 {
                    0
                } else {
                    ((e.credit_points as u128) * micro_pool) / micro_raw
                }
            } else if major_raw == 0 {
                0
            } else {
                ((e.credit_points as u128) * major_pool) / major_raw
            };
            raw_allocs.push(u64::try_from(a).map_err(|_| "alloc overflow")?);
        }

        // Fix 2: Enforce 15% single-contributor concentration cap once >= 20 distinct handles exist.
        // Excess above 15% is permanently burned (never redistributed to insiders).
        if distinct_handles.len() >= CONCENTRATION_CAP_MIN_CONTRIBUTORS {
            let per_handle_cap = ((target_pool_base_units as u128)
                * (SINGLE_CONTRIBUTOR_MAX_BPS as u128)
                / 10_000) as u64;
            let mut used_by_handle: HashMap<String, u64> = HashMap::new();
            for (e, alloc) in sorted.iter().zip(raw_allocs.iter_mut()) {
                let key = e.contributor_github.trim().to_ascii_lowercase();
                let used = used_by_handle.entry(key).or_insert(0);
                let remaining = per_handle_cap.saturating_sub(*used);
                if *alloc > remaining {
                    *alloc = remaining;
                }
                *used += *alloc;
            }
        }

        let mut leaves = Vec::with_capacity(sorted.len());
        let mut total_allocated: u64 = 0;
        for (e, alloc) in sorted.iter().zip(raw_allocs.into_iter()) {
            total_allocated = total_allocated.checked_add(alloc).ok_or("total overflow")?;
            leaves.push(GenesisLeaf {
                entry_id: e.id.clone(),
                pr_number: e.pr_number,
                commit_sha: e.commit_sha.clone(),
                contributor_github: e.contributor_github.clone(),
                tier: e.tier.clone(),
                raw_credit_points: e.credit_points,
                effective_credit_points: e.credit_points,
                allocated_base_units: alloc,
                pq_pubkey_hash: e.pq_pubkey_hash,
            });
        }

        let leaf_hashes: Vec<[u8; 32]> = leaves.iter().map(hash_genesis_leaf).collect();
        let merkle_root = compute_merkle_root(&leaf_hashes);

        Ok(GenesisAuditReport {
            entry_count: leaves.len(),
            total_raw_points,
            micro_task_clamped,
            total_allocated_base_units: total_allocated,
            unallocated_burned_base_units: GENESIS_WORK_CAP - total_allocated,
            merkle_root,
            leaves,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(id: &str, pr: u64, sha: &str, tier: Tier, handle: &str, pts: u64) -> LedgerEntry {
        LedgerEntry {
            id: id.to_string(),
            pr_number: pr,
            commit_sha: sha.to_string(),
            tier,
            contributor_github: handle.to_string(),
            credit_points: pts,
            pq_pubkey_hash: [0x11; 32],
        }
    }

    #[test]
    fn break_1a_pr40_accepts_non_adjacent_duplicate_commit_while_fix_rejects() {
        let sha = "5d89a233322d397a73fdc228c64503750b8d0fca";
        let entries = vec![
            mk("PAY-0001", 19, sha, Tier::T2, "attacker", 100),
            mk("PAY-0002", 19, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Tier::T2, "honest", 100),
            mk("PAY-0003", 19, sha, Tier::T2, "attacker", 100),
        ];

        // PR #40 accepts the duplicate commit and mints 2x allocation (35T out of 52.5T base units)!
        let vuln = pr40_vulnerable::audit_and_build_genesis(&entries, GENESIS_WORK_CAP)
            .expect("reproduces PR #40 non-adjacent duplicate bypass");
        assert_eq!(vuln.leaves[0].allocated_base_units, 17_500_000_000_000);
        assert_eq!(vuln.leaves[2].allocated_base_units, 17_500_000_000_000);

        // Fixed reference rejects the duplicate commit SHA.
        assert!(fixed_reference::audit_and_build_genesis(&entries, GENESIS_WORK_CAP).is_err());
    }

    #[test]
    fn break_1b_pr40_accepts_uppercase_hex_duplicate_commit_while_fix_rejects() {
        let entries = vec![
            mk("PAY-0001", 19, "5d89a233322d397a73fdc228c64503750b8d0fca", Tier::T2, "attacker", 100),
            mk("PAY-0002", 19, "5D89A233322D397A73FDC228C64503750B8D0FCA", Tier::T2, "attacker", 100),
        ];

        // PR #40 accepts both lowercase and uppercase copies of the exact same git commit!
        let vuln = pr40_vulnerable::audit_and_build_genesis(&entries, GENESIS_WORK_CAP)
            .expect("reproduces PR #40 hex-case duplicate bypass");
        assert_eq!(vuln.entry_count, 2);

        // Fixed reference rejects non-canonical uppercase commit SHA.
        assert!(fixed_reference::audit_and_build_genesis(&entries, GENESIS_WORK_CAP).is_err());
    }

    #[test]
    fn break_2_pr40_ignores_15pct_single_contributor_cap_while_fix_enforces_it() {
        let mut entries = vec![mk(
            "PAY-0001",
            100,
            "1000000000000000000000000000000000000001",
            Tier::T3,
            "whale",
            10_000,
        )];
        for i in 2..=25u64 {
            entries.push(mk(
                &format!("PAY-{i:04}"),
                100 + i,
                &format!("{i:040x}"),
                Tier::T2,
                &format!("dev-{i}"),
                10,
            ));
        }
        assert!(entries.len() >= CONCENTRATION_CAP_MIN_CONTRIBUTORS);
        let max_allowed =
            ((GENESIS_WORK_CAP as u128) * (SINGLE_CONTRIBUTOR_MAX_BPS as u128) / 10_000) as u64;

        // PR #40 allocates 51,269,531,250,000 (97.66%) to 'whale' despite 15% cap constant!
        let vuln = pr40_vulnerable::audit_and_build_genesis(&entries, GENESIS_WORK_CAP).unwrap();
        let vuln_whale: u64 = vuln
            .leaves
            .iter()
            .filter(|l| l.contributor_github == "whale")
            .map(|l| l.allocated_base_units)
            .sum();
        assert_eq!(vuln_whale, 51_269_531_250_000);
        assert!(vuln_whale > max_allowed);

        // Fixed reference strictly enforces <= 15.00% (7,875,000,000,000 base units).
        let fixed = fixed_reference::audit_and_build_genesis(&entries, GENESIS_WORK_CAP).unwrap();
        let fixed_whale: u64 = fixed
            .leaves
            .iter()
            .filter(|l| l.contributor_github == "whale")
            .map(|l| l.allocated_base_units)
            .sum();
        assert_eq!(fixed_whale, max_allowed);
    }

    #[test]
    fn break_3_pr40_overflows_u128_in_micro_task_clamp_debug_panic_release_corruption() {
        let entries = vec![
            mk("PAY-0001", 1, "1111111111111111111111111111111111111111", Tier::T2, "alice", 1u64 << 60),
            mk("PAY-0002", 2, "2222222222222222222222222222222222222222", Tier::T1, "bob", 1u64 << 60),
        ];

        // Fixed reference computes exact 90% / 10% split with zero overflow!
        let fixed = fixed_reference::audit_and_build_genesis(&entries, GENESIS_WORK_CAP).unwrap();
        assert!(fixed.micro_task_clamped);
        assert_eq!(fixed.leaves[0].allocated_base_units, 47_250_000_000_000); // exact 90%
        assert_eq!(fixed.leaves[1].allocated_base_units, 5_250_000_000_000); // exact 10%

        let res = std::panic::catch_unwind(|| {
            pr40_vulnerable::audit_and_build_genesis(&entries, GENESIS_WORK_CAP)
        });
        if cfg!(debug_assertions) {
            assert!(res.is_err(), "expected u128 multiplication overflow panic in debug build");
        } else {
            let wrapped = res.expect("release wraps without panic").unwrap();
            // Silent wrap corrupts T1 bob's allocation far away from exact 10% (5,250,000,000,000)!
            assert_ne!(
                wrapped.leaves[1].allocated_base_units,
                fixed.leaves[1].allocated_base_units
            );
        }
    }

    #[test]
    fn break_4_pr40_merkle_verifier_accepts_internal_nodes_and_empty_proof_root() {
        let entries = vec![
            mk("PAY-0001", 1, "1111111111111111111111111111111111111111", Tier::T2, "a", 100),
            mk("PAY-0002", 2, "2222222222222222222222222222222222222222", Tier::T2, "b", 100),
            mk("PAY-0003", 3, "3333333333333333333333333333333333333333", Tier::T2, "c", 100),
            mk("PAY-0004", 4, "4444444444444444444444444444444444444444", Tier::T2, "d", 100),
        ];
        let report = fixed_reference::audit_and_build_genesis(&entries, GENESIS_WORK_CAP).unwrap();
        let lh: Vec<[u8; 32]> = report.leaves.iter().map(hash_genesis_leaf).collect();
        let root = report.merkle_root;

        // PR #40 accepts internal node N01 and raw root with empty proof!
        let n01 = hash_internal_node(&lh[0], &lh[1]);
        let n23 = hash_internal_node(&lh[2], &lh[3]);
        assert!(pr40_vulnerable::verify_merkle_proof(
            n01,
            &[MerkleStep { side: ProofSide::Right, sibling: n23 }],
            root
        ));
        assert!(pr40_vulnerable::verify_merkle_proof(root, &[], root));

        // Fixed leaf-bound verifier accepts genuine leaves with valid proofs and rejects empty proofs.
        let valid_proof = build_merkle_proof(&lh, 0).unwrap();
        assert!(fixed_reference::verify_genesis_leaf_proof(
            &report.leaves[0],
            &valid_proof,
            root,
            lh.len()
        ));
        assert!(!fixed_reference::verify_genesis_leaf_proof(
            &report.leaves[0],
            &[],
            root,
            lh.len()
        ));
    }
}
