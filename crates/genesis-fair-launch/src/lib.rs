//! RFC-004 Clean-Room Reference Implementation:
//! Sybil-Proof Two-Pool Genesis Merkle Auditor, Union-Find Entity Cap Engine,
//! and 120-Second PoW Integer-Halving Emission Analyzer.
//!
//! Zero external dependencies (`Cargo.lock` Gate G0 clean) and `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

pub mod allocation;
pub mod emission;
pub mod identity;
pub mod json;
pub mod merkle;
pub mod sha256;

use std::collections::BTreeSet;

use allocation::{
    compute_joint_two_pool_allocation, AllocationEntryInput, AllocationOutcome, EntityAllocation,
    Tier, GENESIS_VEST_CLIFF_HEIGHT, GENESIS_VEST_END_HEIGHT, GENESIS_WORK_CAP,
};
use identity::{
    canonicalize_commit_sha, canonicalize_github_handle, cluster_economic_entities,
    parse_payout_address, parse_pq_pubkey_hash, phase0_unbound_pubkey_placeholder, EconomicEntity,
    IdentityAnchor,
};
use json::{parse_json, JsonValue};
use merkle::{
    build_merkle_proof, compute_genesis_root_envelope, compute_raw_merkle_root, hash_genesis_leaf,
    verify_genesis_proof, GenesisLeaf, GenesisRootEnvelope, MerkleStep,
};

/// Key-binding strictness mode separating Phase-0 live `LEDGER.json` previews from
/// Phase-1 mainnet genesis finalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyBindingMode {
    /// Allows `pq_pubkey_hash: None` (assigning a non-spendable domain-separated preview
    /// commitment derived from the *canonical* GitHub handle). Never merges `None` keys.
    Phase0Preview,
    /// Requires every entry to carry an explicit non-zero 32-byte `SLH-DSA-SHA2-128s`
    /// public-key hash (`pq_pubkey_hash: Some(...)`).
    MainnetStrict,
}

/// Validated `LEDGER.json` entry ready for deterministic genesis auditing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntry {
    pub id: String,
    pub date_utc: String,
    pub pr_number: u64,
    pub commit_sha: String,
    pub issue_or_rfc: String,
    pub tier: Tier,
    pub contributor_github: String,
    pub assisted_by: Option<String>,
    pub payout_address_base: Option<[u8; 20]>,
    pub pq_pubkey_hash: Option<[u8; 32]>,
    pub usdc_paid: String,
    pub base_tx_hash: Option<String>,
    pub credit_points: u64,
}

/// Complete deterministic genesis audit output and Merkle root envelope.
#[derive(Debug, Clone)]
pub struct GenesisAuditReport {
    pub genesis_cap_base_units: u64,
    pub mode: KeyBindingMode,
    pub entities: Vec<EconomicEntity>,
    pub entity_allocations: Vec<EntityAllocation>,
    pub leaves: Vec<GenesisLeaf>,
    pub leaf_hashes: Vec<[u8; 32]>,
    pub root_envelope: GenesisRootEnvelope,
    pub outcome: AllocationOutcome,
}

impl GenesisAuditReport {
    /// Generates a Merkle inclusion proof for canonical `leaf_index`.
    pub fn proof_for(&self, leaf_index: usize) -> Option<Vec<MerkleStep>> {
        build_merkle_proof(&self.leaf_hashes, leaf_index)
    }

    /// Verifies an inclusion proof against this report's committed `genesis_merkle_root`.
    pub fn verify_leaf_proof(&self, leaf: &GenesisLeaf, proof: &[MerkleStep]) -> bool {
        verify_genesis_proof(
            leaf,
            leaf.leaf_index,
            self.root_envelope.leaf_count,
            self.root_envelope.total_minted_base_units,
            self.root_envelope.total_burned_base_units,
            proof,
            self.root_envelope.genesis_merkle_root,
        )
    }
}

fn req_str<'a>(obj: &'a JsonValue, key: &str, ctx: &str) -> Result<&'a str, String> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| format!("{ctx}: missing or non-string field '{key}'"))
}

fn opt_str<'a>(obj: &'a JsonValue, key: &str, ctx: &str) -> Result<Option<&'a str>, String> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("{ctx}: field '{key}' must be string or null")),
    }
}

fn req_u64(obj: &JsonValue, key: &str, ctx: &str) -> Result<u64, String> {
    obj.get(key)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| format!("{ctx}: missing or invalid unsigned integer field '{key}'"))
}

/// Strictly parses `LEDGER.json` using our zero-dependency RFC-8259 parser.
///
/// Only reads the top-level `"entries"` array (completely immune to unrelated sibling arrays
/// like `"revoked_entries"`, braces/quotes inside string fields, duplicate keys, or trailing garbage).
pub fn parse_ledger_json(raw: &str) -> Result<Vec<LedgerEntry>, String> {
    let root = parse_json(raw)?;
    if root.as_object().is_none() {
        return Err("ledger JSON root must be an object".to_string());
    }
    let entries_arr = root
        .get("entries")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "ledger JSON missing top-level 'entries' array".to_string())?;

    let mut parsed = Vec::with_capacity(entries_arr.len());
    let mut seen_ids = BTreeSet::new();

    for (i, item) in entries_arr.iter().enumerate() {
        let ctx = format!("entries[{i}]");
        if item.as_object().is_none() {
            return Err(format!("{ctx}: entry must be a JSON object"));
        }

        let id = req_str(item, "id", &ctx)?.trim().to_string();
        if id.is_empty() {
            return Err(format!("{ctx}: 'id' must not be empty"));
        }
        if !seen_ids.insert(id.clone()) {
            return Err(format!("{ctx}: duplicate ledger entry id '{id}'"));
        }

        let date_utc = opt_str(item, "date_utc", &ctx)?
            .unwrap_or("")
            .to_string();
        let pr_number = req_u64(item, "pr_number", &ctx)?;
        if pr_number == 0 {
            return Err(format!("{ctx} ({id}): 'pr_number' must be >= 1"));
        }
        let commit_sha = canonicalize_commit_sha(req_str(item, "commit_sha", &ctx)?)?;
        let issue_or_rfc = opt_str(item, "issue_or_rfc", &ctx)?
            .unwrap_or("")
            .to_string();
        let tier = Tier::parse(req_str(item, "tier", &ctx)?)?;
        let contributor_github =
            canonicalize_github_handle(req_str(item, "contributor_github", &ctx)?)?;
        let assisted_by = opt_str(item, "assisted_by", &ctx)?.map(str::to_string);

        let payout_address_base = match opt_str(item, "payout_address_base", &ctx)? {
            Some(s) if !s.trim().is_empty() => Some(parse_payout_address(s)?),
            _ => None,
        };
        let pq_pubkey_hash = match opt_str(item, "pq_pubkey_hash", &ctx)? {
            Some(s) if !s.trim().is_empty() => Some(parse_pq_pubkey_hash(s)?),
            _ => None,
        };
        let usdc_paid = opt_str(item, "usdc_paid", &ctx)?
            .unwrap_or("0.00")
            .to_string();
        let base_tx_hash = opt_str(item, "base_tx_hash", &ctx)?.map(str::to_string);

        let credit_points = req_u64(item, "credit_points", &ctx)?;
        if credit_points == 0 {
            return Err(format!("{ctx} ({id}): 'credit_points' must be >= 1"));
        }

        parsed.push(LedgerEntry {
            id,
            date_utc,
            pr_number,
            commit_sha,
            issue_or_rfc,
            tier,
            contributor_github,
            assisted_by,
            payout_address_base,
            pq_pubkey_hash,
            usdc_paid,
            base_tx_hash,
            credit_points,
        });
    }

    Ok(parsed)
}

/// Audits validated ledger entries and deterministically builds the RFC-004 Genesis Merkle Root.
///
/// Pipeline:
/// 1. Re-validates & canonicalizes every entry (defense-in-depth for direct Rust API callers).
/// 2. Sorts canonically by `(pr_number ASC, id ASC)` (exact match with RFC-004 §3.4).
/// 3. Clusters economic entities via Union-Find across `(canonical_github, payout_address_base, pq_pubkey_hash)`.
/// 4. Runs Joint Two-Pool Water-Filling with Deterministic Surplus Burn + unconditional 9-invariant check.
/// 5. Builds position-bound `GenesisLeaf` records (`0x00`), odd-promotion Merkle tree (`0x01`),
///    and cardinality+supply-bound `GenesisRootEnvelope` (`0x02`).
pub fn audit_and_build_genesis(
    raw_entries: &[LedgerEntry],
    genesis_cap: u64,
    mode: KeyBindingMode,
) -> Result<GenesisAuditReport, String> {
    let mut entries = Vec::with_capacity(raw_entries.len());
    let mut seen_ids = BTreeSet::new();

    for e in raw_entries {
        let id = e.id.trim().to_string();
        if id.is_empty() {
            return Err("entry 'id' must not be empty".to_string());
        }
        if !seen_ids.insert(id.clone()) {
            return Err(format!("duplicate entry id '{id}'"));
        }
        if e.pr_number == 0 {
            return Err(format!("entry '{id}': pr_number must be >= 1"));
        }
        if e.credit_points == 0 {
            return Err(format!("entry '{id}': credit_points must be >= 1"));
        }
        let canonical_github = canonicalize_github_handle(&e.contributor_github)?;
        let commit_sha = canonicalize_commit_sha(&e.commit_sha)?;
        if let Some(addr) = e.payout_address_base {
            if addr == [0u8; 20] {
                return Err(format!("entry '{id}': zero payout address is forbidden"));
            }
        }
        if let Some(pk) = e.pq_pubkey_hash {
            if pk == [0u8; 32] {
                return Err(format!("entry '{id}': all-zero pq_pubkey_hash is forbidden"));
            }
        } else if mode == KeyBindingMode::MainnetStrict {
            return Err(format!(
                "entry '{id}' (@{canonical_github}): missing pq_pubkey_hash in MainnetStrict mode"
            ));
        }

        let mut clean = e.clone();
        clean.id = id;
        clean.contributor_github = canonical_github;
        clean.commit_sha = commit_sha;
        entries.push(clean);
    }

    // Canonical RFC-004 §3.4 total order: strictly `(pr_number ASC, id ASC)`.
    // Because `id` is validated globally unique above, this order is strictly unique and deterministic.
    entries.sort_by(|a, b| a.pr_number.cmp(&b.pr_number).then_with(|| a.id.cmp(&b.id)));

    // Union-Find economic entity clustering across all non-null identity anchors.
    let anchors: Vec<IdentityAnchor> = entries
        .iter()
        .map(|e| IdentityAnchor {
            canonical_github: e.contributor_github.clone(),
            payout_address_base: e.payout_address_base,
            pq_pubkey_hash: e.pq_pubkey_hash,
        })
        .collect();
    let (entities, entry_to_entity) = cluster_economic_entities(&anchors);

    // Joint Two-Pool Water-Filling with Deterministic Surplus Burn + unconditional post-checks.
    let alloc_inputs: Vec<AllocationEntryInput> = entries
        .iter()
        .enumerate()
        .map(|(idx, e)| AllocationEntryInput {
            entity_idx: entry_to_entity[idx],
            tier: e.tier,
            credit_points: e.credit_points,
        })
        .collect();
    let outcome = compute_joint_two_pool_allocation(&entities, &alloc_inputs, genesis_cap)?;

    // Build position-bound leaves & cardinality+supply-bound root envelope.
    let mut leaves = Vec::with_capacity(entries.len());
    let mut leaf_hashes = Vec::with_capacity(entries.len());
    for (idx, e) in entries.iter().enumerate() {
        let entity_id = entities[entry_to_entity[idx]].entity_id.clone();
        let pq_pubkey_hash = e
            .pq_pubkey_hash
            .unwrap_or_else(|| phase0_unbound_pubkey_placeholder(&e.contributor_github));
        let leaf = GenesisLeaf {
            leaf_index: idx as u64,
            entry_id: e.id.clone(),
            pr_number: e.pr_number,
            commit_sha: e.commit_sha.clone(),
            canonical_entity_id: entity_id,
            canonical_github: e.contributor_github.clone(),
            tier: e.tier,
            credit_points: e.credit_points,
            pq_pubkey_hash,
            allocation_base_units: outcome.entry_allocations[idx],
            cliff_height: GENESIS_VEST_CLIFF_HEIGHT,
            vest_end_height: GENESIS_VEST_END_HEIGHT,
        };
        leaf_hashes.push(hash_genesis_leaf(&leaf));
        leaves.push(leaf);
    }

    let raw_tree_root = compute_raw_merkle_root(&leaf_hashes);
    let root_envelope = compute_genesis_root_envelope(
        leaves.len() as u64,
        outcome.total_minted_base_units,
        outcome.total_burned_base_units,
        raw_tree_root,
    );

    Ok(GenesisAuditReport {
        genesis_cap_base_units: genesis_cap,
        mode,
        entities,
        entity_allocations: outcome.entity_allocations.clone(),
        leaves,
        leaf_hashes,
        root_envelope,
        outcome,
    })
}

/// Convenience wrapper auditing live repository `LEDGER.json` bytes with canonical `GENESIS_WORK_CAP`.
pub fn audit_ledger_json(raw: &str, mode: KeyBindingMode) -> Result<GenesisAuditReport, String> {
    let entries = parse_ledger_json(raw)?;
    audit_and_build_genesis(&entries, GENESIS_WORK_CAP, mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allocation::{
        vested_base_units, ENTITY_CAP_BASE_UNITS, MAX_SUPPLY_CAP, MICRO_POOL_ABS_CAP_BASE_UNITS,
    };
    use crate::emission::{
        cumulative_pow_block_supply, cumulative_pow_epoch_supply, generate_emission_schedule,
        pow_block_subsidy, pow_epoch_subsidy, simulate_naive_single_pool, HALVING_INTERVAL_120S,
        INITIAL_POW_SUBSIDY_120S, POW_ASYMPTOTIC_SUPPLY, TERMINAL_HALVING_EPOCH_120S,
    };
    use crate::merkle::{expected_proof_sides, verify_genesis_proof, SiblingSide};
    use crate::sha256::{hex_encode, sha256};

    const LIVE_LEDGER_JSON: &str = include_str!("../../../LEDGER.json");

    fn make_entry(
        id: &str,
        pr_number: u64,
        github: &str,
        tier: Tier,
        credit_points: u64,
        payout: Option<[u8; 20]>,
        pq_key: Option<[u8; 32]>,
    ) -> LedgerEntry {
        LedgerEntry {
            id: id.to_string(),
            date_utc: "2026-12-09T00:00:00Z".to_string(),
            pr_number,
            commit_sha: format!("{pr_number:040x}"),
            issue_or_rfc: "RFC-004".to_string(),
            tier,
            contributor_github: github.to_string(),
            assisted_by: None,
            payout_address_base: payout,
            pq_pubkey_hash: pq_key,
            usdc_paid: "0.00".to_string(),
            base_tx_hash: None,
            credit_points,
        }
    }

    // 1. Official NIST FIPS 180-4 SHA-256 Known-Answer Tests.
    #[test]
    fn sha256_matches_nist_cavp_vectors() {
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_encode(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            hex_encode(&sha256(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            )),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
    }

    // 2. Live repository LEDGER.json full audit, exact conservation & all-leaf proof verification.
    #[test]
    fn live_ledger_audit_and_all_merkle_proofs_pass() {
        let report = audit_ledger_json(LIVE_LEDGER_JSON, KeyBindingMode::Phase0Preview)
            .expect("live LEDGER.json must audit cleanly");

        assert_eq!(report.leaves.len(), 6);
        assert_eq!(report.entities.len(), 3);
        assert_eq!(report.outcome.total_substantive_points, 200);
        assert_eq!(report.outcome.total_micro_points, 85);
        // 2 substantive entities capped at 15% each = 30% (157,500 coins);
        // micro pool bounded by floor(A_S / 9) = 17,500 coins (exact 10.00% of minted 175,000 coins).
        assert_eq!(report.outcome.total_substantive_base_units, 15_750_000_000_000);
        assert_eq!(report.outcome.total_micro_base_units, 1_750_000_000_000);
        assert_eq!(report.outcome.total_minted_base_units, 17_500_000_000_000);
        assert_eq!(report.outcome.total_burned_base_units, 35_000_000_000_000);

        // Verify all 6 leaves & proofs round-trip and tamper detection works.
        for (idx, leaf) in report.leaves.iter().enumerate() {
            assert_eq!(leaf.leaf_index, idx as u64);
            let proof = report.proof_for(idx).expect("proof must exist");
            assert!(report.verify_leaf_proof(leaf, &proof));

            let mut tampered = leaf.clone();
            tampered.allocation_base_units = tampered.allocation_base_units.wrapping_add(1);
            assert!(!report.verify_leaf_proof(&tampered, &proof));
        }
    }

    // 3. CRITICAL ANTI-SYBIL TEST: 100 Sybil T1 (20 pts each) vs 1 Core T3 (500 pts).
    // Naive single-pool leaks 85.00% (446,250 coins) to Sybils; our Joint Two-Pool locks Sybils
    // strictly <= 10.00% of minted supply (1.67% of cap = 8,750 coins) and burns unabsorbable surplus.
    #[test]
    fn sybil_100_t1_vs_1_core_t3_strictly_capped_and_surplus_burned() {
        let mut entries = vec![make_entry(
            "CORE-1",
            1,
            "core-cryptographer",
            Tier::T3,
            500,
            None,
            None,
        )];
        for i in 1..=100u64 {
            entries.push(make_entry(
                &format!("SYB-{i:03}"),
                i + 1,
                &format!("sybil-bot-{i:03}"),
                Tier::T1,
                20,
                None,
                None,
            ));
        }

        let report =
            audit_and_build_genesis(&entries, GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview)
                .expect("audit must succeed");

        assert_eq!(report.outcome.total_substantive_base_units, ENTITY_CAP_BASE_UNITS); // 78,750 coins (15.00%)
        assert_eq!(report.outcome.total_micro_base_units, ENTITY_CAP_BASE_UNITS / 9); // 8,750 coins (1.67% of cap, 10.00% of minted)
        assert!(report.outcome.total_micro_base_units <= MICRO_POOL_ABS_CAP_BASE_UNITS);
        assert!(
            9u128 * (report.outcome.total_micro_base_units as u128)
                <= report.outcome.total_substantive_base_units as u128
        );
        assert_eq!(
            report.outcome.total_minted_base_units + report.outcome.total_burned_base_units,
            GENESIS_WORK_CAP
        );

        // Contrast against naive single-pool simulation to prove our comparative table reproduces 85.00% capture.
        let sub_sim = [("core-cryptographer", 500u64, false)];
        let syb_names: Vec<String> = (1..=100).map(|i| format!("sybil-bot-{i:03}")).collect();
        let mic_sim: Vec<(&str, u64, bool)> = syb_names.iter().map(|s| (s.as_str(), 20u64, true)).collect();
        let naive = simulate_naive_single_pool(&sub_sim, &mic_sim, GENESIS_WORK_CAP);
        assert_eq!(naive.micro_share_bps_of_cap, 8_500); // 85.00% leaked in naive single-pool!
    }

    // 4. CRITICAL ANTI-AMPLIFICATION TEST: 5 Core T3 (1,000 pts) + 15 One-Point T0 Typos (1 pt).
    // Naive single-pool amplifies 15 typos by 83.3x into 25.00%; ours gives exact 1.000x raw ratio
    // (0.2991% of minted supply = 1,181.25 coins total, zero per-point premium!).
    #[test]
    fn fifteen_one_point_t0_typos_never_amplified_by_core_capping() {
        let mut entries = Vec::new();
        for i in 1..=5u64 {
            entries.push(make_entry(
                &format!("CORE-{i}"),
                i,
                &format!("core-dev-{i}"),
                Tier::T3,
                1_000,
                None,
                None,
            ));
        }
        for i in 1..=15u64 {
            entries.push(make_entry(
                &format!("TYPO-{i:02}"),
                100 + i,
                &format!("typo-bot-{i:02}"),
                Tier::T0,
                1,
                None,
                None,
            ));
        }

        let report =
            audit_and_build_genesis(&entries, GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview)
                .expect("audit must succeed");

        // 5 core devs capped at 15% each = 75.00% (393,750 coins).
        assert_eq!(report.outcome.total_substantive_base_units, 5 * ENTITY_CAP_BASE_UNITS);
        // Zero-premium bound: floor(393,750 * 15 / 5000) = 1,181.25 coins = 118,125,000,000 base units.
        assert_eq!(report.outcome.total_micro_base_units, 118_125_000_000);
        // Exact per-point parity: T0 coin/pt == T3 coin/pt (never amplified!).
        assert_eq!(
            report.outcome.total_micro_base_units as u128 * 5_000,
            report.outcome.total_substantive_base_units as u128 * 15
        );
    }

    // 5. Pure T0/T1 farming with zero substantive contributors earns strictly 0 coins (100% burned).
    #[test]
    fn zero_substantive_work_burns_entire_genesis_pool() {
        let entries: Vec<LedgerEntry> = (1..=50u64)
            .map(|i| make_entry(&format!("M-{i}"), i, &format!("farmer-{i}"), Tier::T1, 40, None, None))
            .collect();
        let report =
            audit_and_build_genesis(&entries, GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview)
                .expect("audit must succeed");
        assert_eq!(report.outcome.total_minted_base_units, 0);
        assert_eq!(report.outcome.total_burned_base_units, GENESIS_WORK_CAP);
        assert!(report.leaves.iter().all(|l| l.allocation_base_units == 0));
    }

    // 6. `@`-prefix & mixed-case handle variants collapse into one entity capped at <= 15.00%.
    #[test]
    fn at_prefix_and_case_variants_collapse_under_single_15pct_cap() {
        let mut entries = vec![
            make_entry("W-1", 1, "whale", Tier::T3, 500, None, None),
            make_entry("W-2", 2, "@Whale", Tier::T3, 500, None, None),
            make_entry("W-3", 3, "@@WHALE", Tier::T3, 500, None, None),
            make_entry("W-4", 4, "  @whale  ", Tier::T3, 500, None, None),
        ];
        for i in 1..=20u64 {
            entries.push(make_entry(
                &format!("H-{i:02}"),
                10 + i,
                &format!("honest-{i:02}"),
                Tier::T2,
                50,
                None,
                None,
            ));
        }

        let report =
            audit_and_build_genesis(&entries, GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview)
                .expect("audit must succeed");

        assert_eq!(report.entities.len(), 21); // 1 whale + 20 honest
        let whale_alloc = report
            .entity_allocations
            .iter()
            .find(|e| e.entity_id == "whale")
            .expect("whale entity must exist");
        assert_eq!(whale_alloc.total_base_units, ENTITY_CAP_BASE_UNITS);
        // All 4 whale leaves store canonical "whale" (never raw "@@WHALE").
        for leaf in report.leaves.iter().filter(|l| l.entry_id.starts_with("W-")) {
            assert_eq!(leaf.canonical_github, "whale");
            assert_eq!(leaf.canonical_entity_id, "whale");
        }
    }

    // 7. Seven distinct GitHub aliases sharing ONE SLH-DSA `pq_pubkey_hash` are unified by Union-Find
    // and strictly capped at <= 15.00% combined.
    #[test]
    fn shared_pq_pubkey_hash_across_7_aliases_strictly_capped_at_15pct() {
        let shared_pk = [0xABu8; 32];
        let mut entries = Vec::new();
        for i in 1..=7u64 {
            entries.push(make_entry(
                &format!("ALIAS-{i}"),
                i,
                &format!("sybil-whale-{i}"),
                Tier::T3,
                500,
                None,
                Some(shared_pk),
            ));
        }
        for i in 1..=10u64 {
            let mut pk = [0u8; 32];
            pk[0] = i as u8;
            entries.push(make_entry(
                &format!("HON-{i:02}"),
                100 + i,
                &format!("honest-builder-{i:02}"),
                Tier::T2,
                100,
                None,
                Some(pk),
            ));
        }

        let report =
            audit_and_build_genesis(&entries, GENESIS_WORK_CAP, KeyBindingMode::MainnetStrict)
                .expect("MainnetStrict audit must succeed");

        assert_eq!(report.entities.len(), 11); // 1 merged whale + 10 honest
        let merged = report
            .entities
            .iter()
            .find(|e| e.entity_id == "sybil-whale-1")
            .expect("merged entity must exist");
        assert_eq!(merged.github_handles.len(), 7);

        let whale_sum: u64 = report
            .leaves
            .iter()
            .filter(|l| l.pq_pubkey_hash == shared_pk)
            .map(|l| l.allocation_base_units)
            .sum();
        assert_eq!(whale_sum, ENTITY_CAP_BASE_UNITS); // Strictly 15.00%, not 99.98%!
    }

    // 8. Transitive Union-Find chain: (alice, addrA, pk1) -- (bob, addrA, pk2) -- (carol, addrB, pk2).
    // All three collapse into ONE economic entity capped at 15.00%.
    #[test]
    fn transitive_union_find_merges_payout_address_and_pq_key_bridges() {
        let addr_a = [0x11u8; 20];
        let addr_b = [0x22u8; 20];
        let pk_1 = [0x01u8; 32];
        let pk_2 = [0x02u8; 32];
        let entries = vec![
            make_entry("E-1", 1, "alice", Tier::T3, 500, Some(addr_a), Some(pk_1)),
            make_entry("E-2", 2, "bob", Tier::T3, 500, Some(addr_a), Some(pk_2)),
            make_entry("E-3", 3, "carol", Tier::T3, 500, Some(addr_b), Some(pk_2)),
        ];

        let report =
            audit_and_build_genesis(&entries, GENESIS_WORK_CAP, KeyBindingMode::MainnetStrict)
                .expect("audit must succeed");

        assert_eq!(report.entities.len(), 1);
        assert_eq!(report.entities[0].entity_id, "alice");
        assert_eq!(report.entities[0].github_handles, vec!["alice", "bob", "carol"]);
        assert_eq!(report.outcome.total_minted_base_units, ENTITY_CAP_BASE_UNITS);
        assert_eq!(
            report.outcome.total_burned_base_units,
            GENESIS_WORK_CAP - ENTITY_CAP_BASE_UNITS
        );
    }

    // 9. None payout_address_base & None pq_pubkey_hash NEVER falsely merge distinct contributors!
    #[test]
    fn null_payout_and_null_pq_keys_never_falsely_cluster() {
        let entries: Vec<LedgerEntry> = (1..=8u64)
            .map(|i| {
                make_entry(
                    &format!("CO-{i}"),
                    i,
                    &format!("credit-only-{i}"),
                    Tier::T2,
                    100,
                    None,
                    None,
                )
            })
            .collect();
        let report =
            audit_and_build_genesis(&entries, GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview)
                .expect("audit must succeed");
        assert_eq!(report.entities.len(), 8);
        assert_eq!(report.outcome.total_minted_base_units, GENESIS_WORK_CAP);
        assert_eq!(report.outcome.total_burned_base_units, 0);
    }

    // 10. Mixed-tier entity (T3 + T1 on same entity) obeys total entity cap <= 15.00%.
    #[test]
    fn mixed_tier_entity_cannot_exceed_15pct_across_both_pools() {
        let mut entries = vec![
            make_entry("MIX-S", 1, "power-dev", Tier::T3, 1_000, None, None),
            make_entry("MIX-M", 2, "power-dev", Tier::T1, 500, None, None),
        ];
        for i in 1..=8u64 {
            entries.push(make_entry(
                &format!("DEV-{i}"),
                10 + i,
                &format!("other-dev-{i}"),
                Tier::T2,
                100,
                None,
                None,
            ));
        }

        let report =
            audit_and_build_genesis(&entries, GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview)
                .expect("audit must succeed");

        let power = report
            .entity_allocations
            .iter()
            .find(|e| e.entity_id == "power-dev")
            .unwrap();
        assert_eq!(power.total_base_units, ENTITY_CAP_BASE_UNITS);
        assert_eq!(power.micro_base_units, 0); // Substantive phase already saturated 15%, so headroom=0
    }

    // 11. Small-weight precision stress test: 1 Core T3 (1 pt) + 1,112 valid T1 (1 pt each).
    // Naive scale_factor=10_000 collapses all 1,112 T1 contributors to 0 coins; our direct u128
    // Hamilton engine gives every single one of all 1,112 valid T1 contributors positive coins!
    #[test]
    fn small_weight_1112_valid_t1_contributors_never_collapse_to_zero() {
        let mut entries = vec![make_entry("CORE-1", 1, "core-1", Tier::T3, 1, None, None)];
        for i in 1..=1_112u64 {
            entries.push(make_entry(
                &format!("T1-{i:04}"),
                i + 1,
                &format!("contrib-{i:04}"),
                Tier::T1,
                1,
                None,
                None,
            ));
        }

        let report =
            audit_and_build_genesis(&entries, GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview)
                .expect("audit must succeed");

        assert_eq!(report.outcome.total_substantive_base_units, ENTITY_CAP_BASE_UNITS);
        assert_eq!(report.outcome.total_micro_base_units, ENTITY_CAP_BASE_UNITS / 9);
        let t1_leaves: Vec<&GenesisLeaf> = report
            .leaves
            .iter()
            .filter(|l| l.tier == Tier::T1)
            .collect();
        assert_eq!(t1_leaves.len(), 1_112);
        assert!(t1_leaves.iter().all(|l| l.allocation_base_units >= 786_870_503));
        assert_eq!(
            t1_leaves.iter().map(|l| l.allocation_base_units).sum::<u64>(),
            ENTITY_CAP_BASE_UNITS / 9
        );
    }

    // 12. CRITICAL MERKLE BINDING TEST (Finding R2-3):
    // On live 6-entry LEDGER.json, leaf #5 has expected_proof_sides(5, 6) == [Left, Left],
    // which matches (3, 4), (9, 10), (17, 18), (33, 34). ALL forged (leaf_index, leaf_count)
    // and forged (total_minted, total_burned) tuples MUST be rejected!
    #[test]
    fn merkle_proof_rejects_all_forged_index_cardinality_and_supply_tuples_on_live_ledger() {
        let report = audit_ledger_json(LIVE_LEDGER_JSON, KeyBindingMode::Phase0Preview).unwrap();
        let leaf5 = &report.leaves[5];
        let proof5 = report.proof_for(5).unwrap();
        assert_eq!(
            expected_proof_sides(5, 6),
            Some(vec![SiblingSide::Left, SiblingSide::Left])
        );
        assert!(report.verify_leaf_proof(leaf5, &proof5));

        let env = report.root_envelope;
        // Same-side forged (leaf_index, leaf_count) pairs:
        for &(fake_idx, fake_count) in &[(3u64, 4u64), (9, 10), (17, 18), (33, 34), (65, 66)] {
            assert_eq!(
                expected_proof_sides(fake_idx, fake_count),
                Some(vec![SiblingSide::Left, SiblingSide::Left])
            );
            // Attempt 1: original leaf with forged claimed index/count.
            assert!(!verify_genesis_proof(
                leaf5,
                fake_idx,
                fake_count,
                env.total_minted_base_units,
                env.total_burned_base_units,
                &proof5,
                env.genesis_merkle_root,
            ));
            // Attempt 2: mutate leaf.leaf_index to match fake_idx.
            let mut forged_leaf = leaf5.clone();
            forged_leaf.leaf_index = fake_idx;
            assert!(!verify_genesis_proof(
                &forged_leaf,
                fake_idx,
                fake_count,
                env.total_minted_base_units,
                env.total_burned_base_units,
                &proof5,
                env.genesis_merkle_root,
            ));
        }

        // Forged supply totals must also fail envelope verification:
        assert!(!verify_genesis_proof(
            leaf5,
            5,
            6,
            env.total_minted_base_units + 1,
            env.total_burned_base_units - 1,
            &proof5,
            env.genesis_merkle_root,
        ));
    }

    // 13. Canonical sort order `(pr_number ASC, id ASC)` & permutation invariance (Finding R2-4).
    #[test]
    fn canonical_sort_order_is_pr_then_id_and_permutation_invariant() {
        let mut e1 = make_entry("PAY-0001", 19, "alice", Tier::T2, 100, None, None);
        e1.commit_sha = "ffffffffffffffffffffffffffffffffffffffff".to_string();
        let mut e2 = make_entry("PAY-0002", 19, "bob", Tier::T2, 100, None, None);
        e2.commit_sha = "1111111111111111111111111111111111111111".to_string();

        let r_ab = audit_and_build_genesis(&[e1.clone(), e2.clone()], GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview).unwrap();
        let r_ba = audit_and_build_genesis(&[e2, e1], GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview).unwrap();

        assert_eq!(r_ab.leaves[0].entry_id, "PAY-0001");
        assert_eq!(r_ab.leaves[1].entry_id, "PAY-0002");
        assert_eq!(
            r_ab.root_envelope.genesis_merkle_root,
            r_ba.root_envelope.genesis_merkle_root
        );
    }

    // 14. JSON security test (Finding R2-5a): unrelated trailing JSON arrays (e.g. `"revoked_entries"`)
    // MUST NEVER be ingested into `"entries"`.
    #[test]
    fn json_parser_ignores_trailing_revoked_entries_array() {
        let raw = r#"{
            "entries": [
                {
                    "id": "PAY-0001",
                    "pr_number": 10,
                    "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "tier": "T2",
                    "contributor_github": "alice",
                    "credit_points": 100
                }
            ],
            "revoked_entries": [
                {
                    "id": "PAY-9999",
                    "pr_number": 99,
                    "commit_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "tier": "T3",
                    "contributor_github": "attacker",
                    "credit_points": 500
                }
            ]
        }"#;
        let parsed = parse_ledger_json(raw).expect("valid JSON must parse");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].id, "PAY-0001");
    }

    // 15. JSON security test (Finding R2-5b): braces, brackets, and escaped quotes/unicode inside string values
    // parse accurately without breaking entry boundaries.
    #[test]
    fn json_parser_handles_braces_brackets_and_escapes_inside_strings() {
        let raw = r#"{
            "entries": [
                {
                    "id": "PAY-0001",
                    "pr_number": 10,
                    "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "tier": "T2",
                    "contributor_github": "alice",
                    "assisted_by": "note: see {section} [1] \"quoted\" \\path \u007d \uD83D\uDE80 }",
                    "credit_points": 100
                }
            ]
        }"#;
        let parsed = parse_ledger_json(raw).expect("strings with braces/escapes must parse");
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0].assisted_by.as_deref(),
            Some("note: see {section} [1] \"quoted\" \\path } 🚀 }")
        );
    }

    // 16. JSON security hardening: rejects duplicate object keys and trailing garbage.
    #[test]
    fn json_parser_rejects_duplicate_keys_and_trailing_garbage() {
        let dup = r#"{
            "entries": [
                {
                    "id": "PAY-0001",
                    "pr_number": 10,
                    "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "tier": "T2",
                    "contributor_github": "alice",
                    "credit_points": 10,
                    "credit_points": 9999
                }
            ]
        }"#;
        assert!(parse_ledger_json(dup).is_err());

        let trailing = r#"{"entries": []} trailing_garbage"#;
        assert!(parse_ledger_json(trailing).is_err());
    }

    // 17. Rejects illegal GitHub handles, zero addresses, all-zero PQ keys, duplicate IDs, and 0 points.
    #[test]
    fn validation_rejects_malformed_handles_keys_ids_and_zero_points() {
        for bad in ["", "@", "@@", "-bad", "bad-", "bad--user", "bad_user", "user with space"] {
            assert!(
                canonicalize_github_handle(bad).is_err(),
                "expected handle '{bad}' to be rejected"
            );
        }
        assert!(parse_payout_address("0x0000000000000000000000000000000000000000").is_err());
        assert!(parse_payout_address("not-an-address").is_err());
        assert!(parse_pq_pubkey_hash(&"0".repeat(64)).is_err());

        let e_zero = make_entry("Z-1", 1, "alice", Tier::T2, 0, None, None);
        assert!(audit_and_build_genesis(&[e_zero], GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview).is_err());

        let e_dup1 = make_entry("DUP-1", 1, "alice", Tier::T2, 10, None, None);
        let e_dup2 = make_entry("DUP-1", 2, "bob", Tier::T2, 10, None, None);
        assert!(audit_and_build_genesis(&[e_dup1, e_dup2], GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview).is_err());
    }

    // 18. MainnetStrict mode rejects unbound entries lacking `pq_pubkey_hash`.
    #[test]
    fn mainnet_strict_mode_requires_explicit_pq_pubkey_hash() {
        let e = make_entry("E-1", 1, "alice", Tier::T2, 100, None, None);
        assert!(audit_and_build_genesis(&[e], GENESIS_WORK_CAP, KeyBindingMode::MainnetStrict).is_err());
    }

    // 19. Empty ledger produces a well-defined domain-separated empty root & burns 100% of cap.
    #[test]
    fn empty_ledger_produces_deterministic_empty_root_and_burns_cap() {
        let report = audit_and_build_genesis(&[], GENESIS_WORK_CAP, KeyBindingMode::MainnetStrict).unwrap();
        assert_eq!(report.leaves.len(), 0);
        assert_eq!(report.outcome.total_minted_base_units, 0);
        assert_eq!(report.outcome.total_burned_base_units, GENESIS_WORK_CAP);
        assert!(report.proof_for(0).is_none());
    }

    // 20. Block-height linear timelock vesting invariants (6-month cliff + 42-month linear unlock).
    #[test]
    fn vesting_schedule_is_zero_through_cliff_monotone_and_bounded() {
        let alloc = ENTITY_CAP_BASE_UNITS;
        assert_eq!(vested_base_units(alloc, 0), 0);
        assert_eq!(vested_base_units(alloc, GENESIS_VEST_CLIFF_HEIGHT), 0);
        assert!(vested_base_units(alloc, GENESIS_VEST_CLIFF_HEIGHT + 1) > 0);
        let mid = (GENESIS_VEST_CLIFF_HEIGHT + GENESIS_VEST_END_HEIGHT) / 2;
        let mid_v = vested_base_units(alloc, mid);
        assert!((mid_v as i128 - (alloc / 2) as i128).abs() <= 1);
        assert_eq!(vested_base_units(alloc, GENESIS_VEST_END_HEIGHT), alloc);
        assert_eq!(vested_base_units(alloc, u64::MAX), alloc);

        // Check monotonicity across 100 sample points.
        let mut prev = 0u64;
        for step in 0..=100u64 {
            let h = (GENESIS_VEST_END_HEIGHT * step) / 100;
            let cur = vested_base_units(alloc, h);
            assert!(cur >= prev && cur <= alloc);
            prev = cur;
        }
    }

    // 21. Exact 120s PoW emission schedule invariants & strict 21,000,000 hard supply cap forever.
    #[test]
    fn pow_120s_emission_plus_genesis_cap_never_exceeds_21m_hard_cap() {
        assert_eq!(HALVING_INTERVAL_120S, 1_050_000);
        assert_eq!(INITIAL_POW_SUBSIDY_120S, 975_000_000); // 9.75 coins/block
        assert_eq!(pow_epoch_subsidy(0), 975_000_000);
        assert_eq!(pow_epoch_subsidy(1), 487_500_000);
        assert_eq!(pow_epoch_subsidy(TERMINAL_HALVING_EPOCH_120S - 1), 1);
        assert_eq!(pow_epoch_subsidy(TERMINAL_HALVING_EPOCH_120S), 0);
        assert_eq!(pow_block_subsidy(u64::MAX), 0);

        // Strict constitutional hard-cap check across all epochs and extreme block heights:
        assert!(POW_ASYMPTOTIC_SUPPLY <= MAX_SUPPLY_CAP - GENESIS_WORK_CAP);
        assert!(GENESIS_WORK_CAP + POW_ASYMPTOTIC_SUPPLY <= MAX_SUPPLY_CAP);
        assert_eq!(cumulative_pow_block_supply(u64::MAX), POW_ASYMPTOTIC_SUPPLY);
        assert_eq!(
            cumulative_pow_epoch_supply(100),
            POW_ASYMPTOTIC_SUPPLY
        );

        // Verify 40-year schedule rows remain monotone and under MAX_SUPPLY_CAP.
        let rows = generate_emission_schedule(11);
        assert_eq!(rows.len(), 11);
        for w in rows.windows(2) {
            assert!(w[1].block_subsidy_units <= w[0].block_subsidy_units);
            assert!(w[1].cumulative_pow_end_units >= w[0].cumulative_pow_end_units);
            assert!(w[1].max_circulating_end_units <= MAX_SUPPLY_CAP);
        }
        // At cliff height (131,250 blocks), PoW miners have already mined 1,279,687.5 coins (> 2.4x genesis cap).
        let mined_at_cliff = cumulative_pow_block_supply(GENESIS_VEST_CLIFF_HEIGHT);
        assert_eq!(mined_at_cliff, 127_968_750_000_000);
        assert!(mined_at_cliff > 2 * GENESIS_WORK_CAP);
    }

    // 22. Healthy decentralized launch (10 T3 builders + 20 T1 builders) achieves 100.00% cap utilization
    // with 0 burned and exact per-point proportionality across both pools.
    #[test]
    fn healthy_decentralized_launch_achieves_full_utilization_and_zero_burn() {
        let mut entries = Vec::new();
        for i in 1..=10u64 {
            entries.push(make_entry(
                &format!("SUB-{i:02}"),
                i,
                &format!("builder-{i:02}"),
                Tier::T3,
                500,
                None,
                None,
            ));
        }
        for i in 1..=20u64 {
            entries.push(make_entry(
                &format!("MIC-{i:02}"),
                100 + i,
                &format!("helper-{i:02}"),
                Tier::T1,
                20,
                None,
                None,
            ));
        }
        let report =
            audit_and_build_genesis(&entries, GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview)
                .unwrap();
        assert_eq!(report.outcome.total_minted_base_units, GENESIS_WORK_CAP);
        assert_eq!(report.outcome.total_burned_base_units, 0);
        assert!(!report.outcome.entity_cap_triggered);
        assert!(!report.outcome.micro_pool_clamped);
    }

    // 23. Large-point overflow protection: extreme u64::MAX / 2 credit_points never panics.
    #[test]
    fn extreme_credit_points_never_panic_on_overflow() {
        let entries = vec![
            make_entry("BIG-1", 1, "alice", Tier::T3, u64::MAX / 4, None, None),
            make_entry("BIG-2", 2, "bob", Tier::T3, u64::MAX / 4, None, None),
            make_entry("BIG-3", 3, "carol", Tier::T1, u64::MAX / 4, None, None),
        ];
        let report =
            audit_and_build_genesis(&entries, GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview)
                .expect("checked u128 arithmetic must handle large credit points without panic");
        assert_eq!(report.outcome.total_substantive_base_units, 2 * ENTITY_CAP_BASE_UNITS);
        assert_eq!(report.outcome.total_micro_base_units, (2 * ENTITY_CAP_BASE_UNITS) / 9);
    }

    // 24. Merkle proof verification across every tree size N in 1..=17 (all odd/even/power-of-two shapes).
    #[test]
    fn merkle_proofs_verify_and_reject_index_swap_for_all_tree_sizes_1_to_17() {
        for n in 1..=17usize {
            let entries: Vec<LedgerEntry> = (0..n)
                .map(|i| {
                    make_entry(
                        &format!("E-{i:02}"),
                        (i + 1) as u64,
                        &format!("dev-{i:02}"),
                        Tier::T2,
                        100,
                        None,
                        None,
                    )
                })
                .collect();
            let report = audit_and_build_genesis(
                &entries,
                GENESIS_WORK_CAP,
                KeyBindingMode::Phase0Preview,
            )
            .unwrap();
            for idx in 0..n {
                let proof = report.proof_for(idx).unwrap();
                assert!(report.verify_leaf_proof(&report.leaves[idx], &proof));
                if n > 1 {
                    let other = (idx + 1) % n;
                    assert!(!report.verify_leaf_proof(&report.leaves[other], &proof));
                }
            }
        }
    }

    // 25. JSON parser DoS hardening: rejects excessive nesting depth (> MAX_JSON_DEPTH).
    #[test]
    fn json_parser_rejects_excessive_nesting_depth() {
        let deep = format!("{}{}", "[".repeat(40), "]".repeat(40));
        assert!(crate::json::parse_json(&deep).is_err());
    }

    // 26. Tiny & non-round genesis caps (`0`, `1`, `17`, `9999`) preserve all 9 conservation/cap invariants.
    #[test]
    fn tiny_and_zero_genesis_caps_preserve_all_invariants() {
        let entries = vec![
            make_entry("E1", 1, "alice", Tier::T3, 100, None, None),
            make_entry("E2", 2, "bob", Tier::T2, 100, None, None),
            make_entry("E3", 3, "carol", Tier::T1, 50, None, None),
        ];
        for cap in [0u64, 1, 17, 9_999, 10_000] {
            let report = audit_and_build_genesis(&entries, cap, KeyBindingMode::Phase0Preview)
                .expect("tiny cap must pass all invariants");
            assert_eq!(
                report.outcome.total_minted_base_units + report.outcome.total_burned_base_units,
                cap
            );
        }
    }
}
