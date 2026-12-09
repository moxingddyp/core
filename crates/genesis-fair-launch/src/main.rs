//! Deterministic RFC-004 Audit, Adversarial Comparison, and 40-Year Emission CLI.
//!
//! Usage:
//!   cargo run --release --locked -p genesis-fair-launch
//!   cargo run --release --locked -p genesis-fair-launch -- --json
//!   cargo run --release --locked -p genesis-fair-launch -- --ledger path/to/LEDGER.json

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

use genesis_fair_launch::allocation::{
    Tier, ENTITY_CAP_BASE_UNITS, GENESIS_VEST_CLIFF_HEIGHT, GENESIS_VEST_END_HEIGHT,
    GENESIS_WORK_CAP, MAX_SUPPLY_CAP, MICRO_POOL_ABS_CAP_BASE_UNITS,
};
use genesis_fair_launch::emission::{
    format_coins, generate_emission_schedule, simulate_naive_single_pool, BLOCK_INTERVAL_SECS,
    HALVING_INTERVAL_120S, INITIAL_POW_SUBSIDY_120S, POW_ASYMPTOTIC_SUPPLY,
    TERMINAL_HALVING_EPOCH_120S,
};
use genesis_fair_launch::sha256::hex_encode;
use genesis_fair_launch::{
    audit_and_build_genesis, audit_ledger_json, GenesisAuditReport, KeyBindingMode, LedgerEntry,
};

struct ScenarioComparison {
    name: &'static str,
    naive_micro_bps: u64,
    naive_attacker_bps: u64,
    naive_zero_t1: usize,
    hardened_micro_bps_of_cap: u64,
    hardened_micro_bps_of_minted: u64,
    hardened_attacker_bps_of_cap: u64,
    hardened_zero_t1: usize,
    hardened_burned_coins: String,
}

fn make_sim_entry(
    id: &str,
    pr: u64,
    github: &str,
    tier: Tier,
    pts: u64,
    pq_key: Option<[u8; 32]>,
) -> LedgerEntry {
    LedgerEntry {
        id: id.to_string(),
        date_utc: "2026-12-09T00:00:00Z".to_string(),
        pr_number: pr,
        commit_sha: format!("{pr:040x}"),
        issue_or_rfc: "RFC-004".to_string(),
        tier,
        contributor_github: github.to_string(),
        assisted_by: None,
        payout_address_base: None,
        pq_pubkey_hash: pq_key,
        usdc_paid: "0.00".to_string(),
        base_tx_hash: None,
        credit_points: pts,
    }
}

fn run_adversarial_comparisons() -> Vec<ScenarioComparison> {
    let mut out = Vec::new();

    // Scenario 1: 100 Sybil T1 (20 pts each) vs 1 Core T3 (500 pts) — RFC-004 §4.1 Threat Model.
    {
        let mut entries = vec![make_sim_entry("C1", 1, "core-1", Tier::T3, 500, None)];
        let syb_names: Vec<String> = (1..=100).map(|i| format!("sybil-{i:03}")).collect();
        for (idx, name) in syb_names.iter().enumerate() {
            entries.push(make_sim_entry(
                &format!("S{}", idx + 1),
                (idx + 2) as u64,
                name,
                Tier::T1,
                20,
                None,
            ));
        }
        let rep =
            audit_and_build_genesis(&entries, GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview)
                .unwrap();
        let mic_sim: Vec<(&str, u64, bool)> = syb_names.iter().map(|s| (s.as_str(), 20, true)).collect();
        let naive = simulate_naive_single_pool(&[("core-1", 500, false)], &mic_sim, GENESIS_WORK_CAP);
        let atk_hardened = rep.outcome.total_micro_base_units;
        out.push(ScenarioComparison {
            name: "100 Sybil T1 (20 pts) vs 1 Core T3 (500 pts)",
            naive_micro_bps: naive.micro_share_bps_of_cap,
            naive_attacker_bps: naive.max_attacker_share_bps_of_cap,
            naive_zero_t1: naive.zero_alloc_valid_t1_count,
            hardened_micro_bps_of_cap: bps_rounded(rep.outcome.total_micro_base_units, GENESIS_WORK_CAP),
            hardened_micro_bps_of_minted: bps_rounded(rep.outcome.total_micro_base_units, rep.outcome.total_minted_base_units),
            hardened_attacker_bps_of_cap: bps_rounded(atk_hardened, GENESIS_WORK_CAP),
            hardened_zero_t1: rep.leaves.iter().filter(|l| l.tier.is_micro() && l.allocation_base_units == 0).count(),
            hardened_burned_coins: format_coins(rep.outcome.total_burned_base_units, 2),
        });
    }

    // Scenario 2: 5 Core T3 (1,000 pts) + 15 One-Point T0 Typos (1 pt).
    {
        let mut entries = Vec::new();
        let core_names: Vec<String> = (1..=5).map(|i| format!("core-{i}")).collect();
        let typo_names: Vec<String> = (1..=15).map(|i| format!("typo-{i:02}")).collect();
        for (i, name) in core_names.iter().enumerate() {
            entries.push(make_sim_entry(&format!("C{}", i + 1), (i + 1) as u64, name, Tier::T3, 1_000, None));
        }
        for (i, name) in typo_names.iter().enumerate() {
            entries.push(make_sim_entry(&format!("T{}", i + 1), 100 + i as u64, name, Tier::T0, 1, None));
        }
        let rep =
            audit_and_build_genesis(&entries, GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview)
                .unwrap();
        let sub_sim: Vec<(&str, u64, bool)> = core_names.iter().map(|s| (s.as_str(), 1_000, false)).collect();
        let mic_sim: Vec<(&str, u64, bool)> = typo_names.iter().map(|s| (s.as_str(), 1, true)).collect();
        let naive = simulate_naive_single_pool(&sub_sim, &mic_sim, GENESIS_WORK_CAP);
        out.push(ScenarioComparison {
            name: "5 Core T3 (1,000 pts) + 15 One-Point T0 Typos",
            naive_micro_bps: naive.micro_share_bps_of_cap,
            naive_attacker_bps: naive.max_attacker_share_bps_of_cap,
            naive_zero_t1: naive.zero_alloc_valid_t1_count,
            hardened_micro_bps_of_cap: bps_rounded(rep.outcome.total_micro_base_units, GENESIS_WORK_CAP),
            hardened_micro_bps_of_minted: bps_rounded(rep.outcome.total_micro_base_units, rep.outcome.total_minted_base_units),
            hardened_attacker_bps_of_cap: bps_rounded(rep.outcome.total_micro_base_units, GENESIS_WORK_CAP),
            hardened_zero_t1: rep.leaves.iter().filter(|l| l.tier.is_micro() && l.allocation_base_units == 0).count(),
            hardened_burned_coins: format_coins(rep.outcome.total_burned_base_units, 2),
        });
    }

    // Scenario 3: `@`-Prefix Aliasing (`whale`, `@whale`, `@@whale`) + 20 Honest Builders.
    {
        let mut entries = vec![
            make_sim_entry("W1", 1, "whale", Tier::T3, 500, None),
            make_sim_entry("W2", 2, "@whale", Tier::T3, 500, None),
            make_sim_entry("W3", 3, "@@whale", Tier::T3, 500, None),
        ];
        let honest_names: Vec<String> = (1..=20).map(|i| format!("honest-{i:02}")).collect();
        for (i, name) in honest_names.iter().enumerate() {
            entries.push(make_sim_entry(&format!("H{}", i + 1), 10 + i as u64, name, Tier::T2, 50, None));
        }
        let rep =
            audit_and_build_genesis(&entries, GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview)
                .unwrap();
        let mut sub_sim: Vec<(&str, u64, bool)> = vec![
            ("whale", 500, true),
            ("@whale", 500, true),
            ("@@whale", 500, true),
        ];
        for s in &honest_names {
            sub_sim.push((s.as_str(), 50, false));
        }
        let naive = simulate_naive_single_pool(&sub_sim, &[], GENESIS_WORK_CAP);
        let whale_units = rep
            .entity_allocations
            .iter()
            .find(|e| e.entity_id == "whale")
            .unwrap()
            .total_base_units;
        out.push(ScenarioComparison {
            name: "Whale @-Prefix Variants (3x) + 20 Honest T2",
            naive_micro_bps: naive.micro_share_bps_of_cap,
            naive_attacker_bps: naive.max_attacker_share_bps_of_cap,
            naive_zero_t1: naive.zero_alloc_valid_t1_count,
            hardened_micro_bps_of_cap: 0,
            hardened_micro_bps_of_minted: 0,
            hardened_attacker_bps_of_cap: ((whale_units as u128 * 10_000) / GENESIS_WORK_CAP as u128) as u64,
            hardened_zero_t1: 0,
            hardened_burned_coins: format_coins(rep.outcome.total_burned_base_units, 2),
        });
    }

    // Scenario 4: 7 Aliases Sharing 1 `SLH-DSA` Spend Key + 20 Honest Builders.
    {
        let shared_pk = [0xEEu8; 32];
        let mut entries = Vec::new();
        let alias_names: Vec<String> = (1..=7).map(|i| format!("alias-{i}")).collect();
        let honest_names: Vec<String> = (1..=20).map(|i| format!("honest-{i:02}")).collect();
        for (i, name) in alias_names.iter().enumerate() {
            entries.push(make_sim_entry(&format!("A{}", i + 1), (i + 1) as u64, name, Tier::T3, 500, Some(shared_pk)));
        }
        for (i, name) in honest_names.iter().enumerate() {
            let mut pk = [0u8; 32];
            pk[0] = (i + 1) as u8;
            entries.push(make_sim_entry(&format!("H{}", i + 1), 100 + i as u64, name, Tier::T2, 50, Some(pk)));
        }
        let rep =
            audit_and_build_genesis(&entries, GENESIS_WORK_CAP, KeyBindingMode::MainnetStrict)
                .unwrap();
        let mut sub_sim: Vec<(&str, u64, bool)> = alias_names.iter().map(|s| (s.as_str(), 500, true)).collect();
        for s in &honest_names {
            sub_sim.push((s.as_str(), 50, false));
        }
        let naive = simulate_naive_single_pool(&sub_sim, &[], GENESIS_WORK_CAP);
        let whale_units: u64 = rep
            .leaves
            .iter()
            .filter(|l| l.pq_pubkey_hash == shared_pk)
            .map(|l| l.allocation_base_units)
            .sum();
        out.push(ScenarioComparison {
            name: "7 Aliases Sharing 1 SLH-DSA Key + 20 Honest T2",
            naive_micro_bps: naive.micro_share_bps_of_cap,
            naive_attacker_bps: naive.max_attacker_share_bps_of_cap,
            naive_zero_t1: naive.zero_alloc_valid_t1_count,
            hardened_micro_bps_of_cap: 0,
            hardened_micro_bps_of_minted: 0,
            hardened_attacker_bps_of_cap: ((whale_units as u128 * 10_000) / GENESIS_WORK_CAP as u128) as u64,
            hardened_zero_t1: 0,
            hardened_burned_coins: format_coins(rep.outcome.total_burned_base_units, 2),
        });
    }

    // Scenario 5: 1 Core T3 (1 pt) + 1,112 Valid T1 Contributors (1 pt each) — Precision Stress.
    {
        let mut entries = vec![make_sim_entry("C1", 1, "core-1", Tier::T3, 1, None)];
        let t1_names: Vec<String> = (1..=1_112).map(|i| format!("t1-{i:04}")).collect();
        for (i, name) in t1_names.iter().enumerate() {
            entries.push(make_sim_entry(&format!("M{}", i + 1), (i + 2) as u64, name, Tier::T1, 1, None));
        }
        let rep =
            audit_and_build_genesis(&entries, GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview)
                .unwrap();
        let mic_sim: Vec<(&str, u64, bool)> = t1_names.iter().map(|s| (s.as_str(), 1, false)).collect();
        let naive = simulate_naive_single_pool(&[("core-1", 1, false)], &mic_sim, GENESIS_WORK_CAP);
        out.push(ScenarioComparison {
            name: "1 Core T3 (1 pt) + 1,112 Valid T1 (1 pt each)",
            naive_micro_bps: naive.micro_share_bps_of_cap,
            naive_attacker_bps: naive.max_attacker_share_bps_of_cap,
            naive_zero_t1: naive.zero_alloc_valid_t1_count,
            hardened_micro_bps_of_cap: bps_rounded(rep.outcome.total_micro_base_units, GENESIS_WORK_CAP),
            hardened_micro_bps_of_minted: bps_rounded(rep.outcome.total_micro_base_units, rep.outcome.total_minted_base_units),
            hardened_attacker_bps_of_cap: 0,
            hardened_zero_t1: rep.leaves.iter().filter(|l| l.tier.is_micro() && l.allocation_base_units == 0).count(),
            hardened_burned_coins: format_coins(rep.outcome.total_burned_base_units, 2),
        });
    }

    // Scenario 6: 3-Member Early Cartel Launch (3 T3 builders, 0 others) — Zero N<20 Loophole.
    {
        let entries = vec![
            make_sim_entry("K1", 1, "cartel-1", Tier::T3, 500, None),
            make_sim_entry("K2", 2, "cartel-2", Tier::T3, 500, None),
            make_sim_entry("K3", 3, "cartel-3", Tier::T3, 500, None),
        ];
        let rep =
            audit_and_build_genesis(&entries, GENESIS_WORK_CAP, KeyBindingMode::Phase0Preview)
                .unwrap();
        let naive = simulate_naive_single_pool(
            &[("cartel-1", 500, true), ("cartel-2", 500, false), ("cartel-3", 500, false)],
            &[],
            GENESIS_WORK_CAP,
        );
        let single_cartel = rep.entity_allocations[0].total_base_units;
        out.push(ScenarioComparison {
            name: "3-Member Early Cartel Launch (N = 3 < 20)",
            naive_micro_bps: naive.micro_share_bps_of_cap,
            naive_attacker_bps: naive.max_attacker_share_bps_of_cap,
            naive_zero_t1: 0,
            hardened_micro_bps_of_cap: 0,
            hardened_micro_bps_of_minted: 0,
            hardened_attacker_bps_of_cap: ((single_cartel as u128 * 10_000) / GENESIS_WORK_CAP as u128) as u64,
            hardened_zero_t1: 0,
            hardened_burned_coins: format_coins(rep.outcome.total_burned_base_units, 2),
        });
    }

    out
}

fn bps_rounded(num: u64, den: u64) -> u64 {
    if den == 0 {
        return 0;
    }
    (((num as u128) * 10_000 + (den as u128) / 2) / (den as u128)) as u64
}

fn fmt_bps(bps: u64) -> String {
    format!("{}.{:02}%", bps / 100, bps % 100)
}

fn fmt_centi(centi: u64) -> String {
    format!("{}.{:02}", centi / 100, centi % 100)
}

fn print_markdown(report: &GenesisAuditReport, ledger_path: &str) {
    let env = report.root_envelope;
    let out = &report.outcome;
    let minted_bps = bps_rounded(out.total_minted_base_units, GENESIS_WORK_CAP);
    let burned_bps = bps_rounded(out.total_burned_base_units, GENESIS_WORK_CAP);
    let micro_cap_bps = bps_rounded(out.total_micro_base_units, GENESIS_WORK_CAP);
    let micro_mint_bps = bps_rounded(out.total_micro_base_units, out.total_minted_base_units);

    println!("# RFC-004 Deterministic Genesis Audit & 120s Emission Report");
    println!();
    println!("- **Ledger Source:** `{ledger_path}`");
    println!("- **Audit Mode:** `{:?}`", report.mode);
    println!("- **Max Supply Cap:** `{}` coins (`{MAX_SUPPLY_CAP}` base units)", format_coins(MAX_SUPPLY_CAP, 2));
    println!("- **Genesis Work Cap (2.50%):** `{}` coins (`{GENESIS_WORK_CAP}` base units)", format_coins(GENESIS_WORK_CAP, 2));
    println!("- **Unconditional Entity Cap (15.00%):** `{}` coins (`{ENTITY_CAP_BASE_UNITS}` base units)", format_coins(ENTITY_CAP_BASE_UNITS, 2));
    println!("- **Micro-Task Pool Cap (`T0+T1`, 10.00%):** `<= {}` coins (`{MICRO_POOL_ABS_CAP_BASE_UNITS}` base units) AND `<= 10.00%` of minted supply", format_coins(MICRO_POOL_ABS_CAP_BASE_UNITS, 2));
    println!("- **Timelock Schedule:** 0% unlocked through cliff block `{GENESIS_VEST_CLIFF_HEIGHT}` (~6 mo), then continuous linear unlock through block `{GENESIS_VEST_END_HEIGHT}` (~48 mo)");
    println!();
    println!("## 1. Live `LEDGER.json` Genesis Merkle Envelope");
    println!();
    println!("| Metric | Value |");
    println!("| --- | --- |");
    println!("| Verified Entries (`leaf_count`) | `{}` |", env.leaf_count);
    println!("| Union-Find Economic Entities | `{}` |", report.entities.len());
    println!("| Substantive Points (`T2/T3/T4/SR`) | `{}` |", out.total_substantive_points);
    println!("| Micro-Task Points (`T0/T1`) | `{}` |", out.total_micro_points);
    println!("| Substantive Allocated | `{} coins` (`{}` base units) |", format_coins(out.total_substantive_base_units, 8), out.total_substantive_base_units);
    println!("| Micro-Task Allocated | `{} coins` (`{}` base units; {} of cap, {} of minted) |", format_coins(out.total_micro_base_units, 8), out.total_micro_base_units, fmt_bps(micro_cap_bps as u64), fmt_bps(micro_mint_bps as u64));
    println!("| Total Minted Genesis | `{} coins` (`{}` base units; {}) |", format_coins(out.total_minted_base_units, 8), out.total_minted_base_units, fmt_bps(minted_bps as u64));
    println!("| Deterministically Burned Surplus | `{} coins` (`{}` base units; {}) |", format_coins(out.total_burned_base_units, 8), out.total_burned_base_units, fmt_bps(burned_bps as u64));
    println!("| Raw Binary Merkle Root (`0x01`) | `0x{}` |", hex_encode(&env.raw_tree_root));
    println!("| **Committed Genesis Root Envelope (`0x02`)** | **`0x{}`** |", hex_encode(&env.genesis_merkle_root));
    println!();
    println!("### Per-Entity Summary (Union-Find Clustered)");
    println!();
    println!("| Entity ID | Sub Pts | Micro Pts | Total Allocation (Coins) | % of Cap | % of Minted | Capped (15%) |");
    println!("| --- | ---: | ---: | ---: | ---: | ---: | :---: |");
    for ent in &report.entity_allocations {
        let cap_bps = (ent.total_base_units as u128 * 10_000) / GENESIS_WORK_CAP as u128;
        let mint_bps = if out.total_minted_base_units > 0 {
            (ent.total_base_units as u128 * 10_000) / out.total_minted_base_units as u128
        } else {
            0
        };
        println!(
            "| `{}` | {} | {} | {} | {} | {} | {} |",
            ent.entity_id,
            ent.substantive_points,
            ent.micro_points,
            format_coins(ent.total_base_units, 8),
            fmt_bps(cap_bps as u64),
            fmt_bps(mint_bps as u64),
            if ent.capped_at_entity_limit { "YES" } else { "no" }
        );
    }
    println!();
    println!("### Canonical Genesis Leaves (`(pr_number ASC, id ASC)`)");
    println!();
    println!("| Idx | Entry ID | PR | Entity | Tier | Pts | Allocation (Coins) | Leaf Digest Prefix |");
    println!("| ---: | --- | ---: | --- | :---: | ---: | ---: | --- |");
    for (leaf, hash) in report.leaves.iter().zip(report.leaf_hashes.iter()) {
        println!(
            "| {} | `{}` | #{} | `{}` | {} | {} | {} | `0x{}...` |",
            leaf.leaf_index,
            leaf.entry_id,
            leaf.pr_number,
            leaf.canonical_entity_id,
            leaf.tier.as_str(),
            leaf.credit_points,
            format_coins(leaf.allocation_base_units, 8),
            &hex_encode(hash)[..16]
        );
    }

    println!();
    println!("## 2. Adversarial Mechanism Comparison: Naive Single-Pool vs. Joint Two-Pool + Union-Find");
    println!();
    println!("| Threat Scenario | Naive Single-Pool (`T0+T1` % / Attacker % / Zeroed `T1`) | RFC-004 Joint Two-Pool (`T0+T1` % Cap / % Minted / Attacker % / Zeroed `T1` / Burned) |");
    println!("| --- | --- | --- |");
    for c in run_adversarial_comparisons() {
        println!(
            "| {} | {} / {} / {} | {} / {} / {} / {} / {} coins |",
            c.name,
            fmt_bps(c.naive_micro_bps),
            fmt_bps(c.naive_attacker_bps),
            c.naive_zero_t1,
            fmt_bps(c.hardened_micro_bps_of_cap),
            fmt_bps(c.hardened_micro_bps_of_minted),
            fmt_bps(c.hardened_attacker_bps_of_cap),
            c.hardened_zero_t1,
            c.hardened_burned_coins,
        );
    }

    println!();
    println!("## 3. 40-Year 120s PoW Emission & SLH-DSA Large-Block Fee Security Budget");
    println!();
    println!(
        "- **Parameters:** `T = {BLOCK_INTERVAL_SECS} s`, `HALVING_INTERVAL = {HALVING_INTERVAL_120S}` blocks (~3.993 yr), `INITIAL_POW_SUBSIDY = {}` coins, `TERMINAL_EPOCH = {TERMINAL_HALVING_EPOCH_120S}`, `POW_ASYMPTOTIC_SUPPLY = {}` coins, `MAX_POSSIBLE_TOTAL = {}` coins (`<= 21,000,000.00000000` EXACT).",
        format_coins(INITIAL_POW_SUBSIDY_120S, 2),
        format_coins(POW_ASYMPTOTIC_SUPPLY, 8),
        format_coins(GENESIS_WORK_CAP + POW_ASYMPTOTIC_SUPPLY, 8),
    );
    println!();
    println!("| Epoch | Years | Block Subsidy (Coins) | Epoch PoW (Coins) | Max Circulating End (Coins) | Start Inflation | 50%-Full `1 MiB` Break-Even (units/B) | Break-Even per `8.05 KB` SLH-DSA Tx (Coins) |");
    println!("| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |");
    for row in generate_emission_schedule(11) {
        let infl = if row.epoch == 0 {
            "bootstrap".to_string()
        } else {
            fmt_bps(row.annual_inflation_bps)
        };
        println!(
            "| {} | Y{:02}-Y{:02} | {} | {} | {} | {} | {} | {} |",
            row.epoch,
            row.approx_start_year,
            row.approx_start_year + 4,
            format_coins(row.block_subsidy_units, 8),
            format_coins(row.epoch_pow_units, 2),
            format_coins(row.max_circulating_end_units, 2),
            infl,
            fmt_centi(row.breakeven_centi_units_per_byte_half_block),
            format_coins(row.breakeven_units_per_slh_tx_half_block, 6),
        );
    }
}

fn print_json(report: &GenesisAuditReport) {
    let env = report.root_envelope;
    let out = &report.outcome;
    println!("{{");
    println!("  \"schema\": \"pqr-rfc004-audit-v1\",");
    println!("  \"max_supply_cap_base_units\": {MAX_SUPPLY_CAP},");
    println!("  \"genesis_work_cap_base_units\": {GENESIS_WORK_CAP},");
    println!("  \"pow_asymptotic_supply_base_units\": {POW_ASYMPTOTIC_SUPPLY},");
    println!("  \"leaf_count\": {},", env.leaf_count);
    println!("  \"entity_count\": {},", report.entities.len());
    println!("  \"total_substantive_base_units\": {},", out.total_substantive_base_units);
    println!("  \"total_micro_base_units\": {},", out.total_micro_base_units);
    println!("  \"total_minted_base_units\": {},", out.total_minted_base_units);
    println!("  \"total_burned_base_units\": {},", out.total_burned_base_units);
    println!("  \"raw_tree_root\": \"0x{}\",", hex_encode(&env.raw_tree_root));
    println!("  \"genesis_merkle_root\": \"0x{}\",", hex_encode(&env.genesis_merkle_root));
    println!("  \"entities\": [");
    for (i, e) in report.entity_allocations.iter().enumerate() {
        let comma = if i + 1 < report.entity_allocations.len() { "," } else { "" };
        println!(
            "    {{\"entity_id\": \"{}\", \"substantive_points\": {}, \"micro_points\": {}, \"total_base_units\": {}, \"capped\": {}}}{comma}",
            e.entity_id, e.substantive_points, e.micro_points, e.total_base_units, e.capped_at_entity_limit
        );
    }
    println!("  ]");
    println!("}}");
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut json_mode = false;
    let mut ledger_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--ledger" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --ledger requires a file path");
                    process::exit(2);
                }
                ledger_path = Some(PathBuf::from(&args[i]));
            }
            other => {
                eprintln!("error: unknown argument '{other}'");
                process::exit(2);
            }
        }
        i += 1;
    }

    let path = ledger_path.unwrap_or_else(|| PathBuf::from("LEDGER.json"));
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read '{}': {e}", path.display());
            process::exit(1);
        }
    };

    let report = match audit_ledger_json(&raw, KeyBindingMode::Phase0Preview) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: genesis audit failed: {e}");
            process::exit(1);
        }
    };

    if json_mode {
        print_json(&report);
    } else {
        print_markdown(&report, &path.display().to_string());
    }
}
