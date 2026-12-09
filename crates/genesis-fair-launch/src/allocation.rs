//! Joint Two-Pool Water-Filling Allocation Engine with Deterministic Surplus Burn
//! and Block-Height Linear Timelock Vesting.
//!
//! Core guarantees (verified both algebraically and by unconditional runtime post-condition checks):
//! 1. `total_minted + total_burned == GENESIS_WORK_CAP` (exact conservation).
//! 2. `total_micro <= 10.00% * GENESIS_WORK_CAP` AND `total_micro <= 10.00% * total_minted` (`9 * A_M <= A_S`).
//! 3. Zero micro-task per-point premium: `A_M / P_M <= A_S / P_S` whenever `P_S > 0 && P_M > 0`.
//! 4. Unconditional `<= 15.00% * GENESIS_WORK_CAP` cap per Union-Find economic entity
//!    (across canonical GitHub handles, Base payout addresses, and PQ spend keys),
//!    at EVERY contributor count `N >= 1` (zero `N < 20` cartel launch loophole).
//! 5. Unabsorbable substantive cap surplus is deterministically BURNED, never spilled into `T0/T1`.
//! 6. Direct `u128` Hamilton Largest-Remainder allocation in atomic base units eliminates
//!    fixed-point weight quantization collapse even across 10,000+ valid small `T1` contributors.

use std::collections::BTreeMap;

use crate::identity::EconomicEntity;

/// Atomic base units per whole coin (`10^8`).
pub const BASE_UNITS_PER_COIN: u64 = 100_000_000;

/// Hard supply cap in atomic base units (`21,000,000` coins).
pub const MAX_SUPPLY_CAP: u64 = 2_100_000_000_000_000;

/// Hard cap on work-earned pre-mainnet genesis allocation (`2.50%` of `MAX_SUPPLY_CAP` = `525,000` coins).
pub const GENESIS_WORK_CAP: u64 = 52_500_000_000_000;

/// Maximum share of `GENESIS_WORK_CAP` any single economic entity may receive (`15.00%` = `1,500 bps`).
pub const ENTITY_CAP_BPS: u64 = 1_500;

/// Maximum atomic base units per economic entity (`78,750` coins = `15.00%` of `GENESIS_WORK_CAP`).
pub const ENTITY_CAP_BASE_UNITS: u64 = (GENESIS_WORK_CAP / 10_000) * ENTITY_CAP_BPS;

/// Maximum share of `GENESIS_WORK_CAP` (and of realized minted genesis supply) for `T0+T1` (`10.00%` = `1,000 bps`).
pub const MICRO_POOL_MAX_BPS: u64 = 1_000;

/// Maximum absolute atomic base units for the `T0+T1` micro-task pool (`52,500` coins).
pub const MICRO_POOL_ABS_CAP_BASE_UNITS: u64 = (GENESIS_WORK_CAP / 10_000) * MICRO_POOL_MAX_BPS;

/// Genesis timelock cliff height (`131,250` blocks @ `120 s` = ~6 months = `1/8` of Epoch 0).
/// Strictly 0 genesis coins are spendable for `height <= GENESIS_VEST_CLIFF_HEIGHT`,
/// ensuring 100% miner-only liquid supply during initial PoW bootstrap and price discovery.
pub const GENESIS_VEST_CLIFF_HEIGHT: u64 = 131_250;

/// Genesis timelock full-vesting height (`1,050,000` blocks @ `120 s` = 1 full 4-year halving epoch).
/// Continuous linear per-block unlock over `(131,250, 1,050,000]` (918,750 blocks ≈ 42 months).
pub const GENESIS_VEST_END_HEIGHT: u64 = 1_050_000;

/// Contribution reward tier defined by `INCENTIVES.md` and `LEDGER.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    T0,
    T1,
    T2,
    T3,
    T4,
    SR,
}

impl Tier {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "T0" => Ok(Tier::T0),
            "T1" => Ok(Tier::T1),
            "T2" => Ok(Tier::T2),
            "T3" => Ok(Tier::T3),
            "T4" => Ok(Tier::T4),
            "SR" => Ok(Tier::SR),
            other => Err(format!("unknown contribution tier '{other}'")),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Tier::T0 => "T0",
            Tier::T1 => "T1",
            Tier::T2 => "T2",
            Tier::T3 => "T3",
            Tier::T4 => "T4",
            Tier::SR => "SR",
        }
    }

    pub const fn wire_code(self) -> u8 {
        match self {
            Tier::T0 => 0,
            Tier::T1 => 1,
            Tier::T2 => 2,
            Tier::T3 => 3,
            Tier::T4 => 4,
            Tier::SR => 5,
        }
    }

    /// Returns `true` for low-complexity micro-task tiers (`T0`, `T1`) isolated into the 10% sub-pool.
    pub const fn is_micro(self) -> bool {
        matches!(self, Tier::T0 | Tier::T1)
    }

    /// Returns `true` for substantive engineering/cryptography/review tiers (`T2`, `T3`, `T4`, `SR`).
    pub const fn is_substantive(self) -> bool {
        !self.is_micro()
    }
}

/// Computes cumulative vested (spendable) atomic base units at consensus `height` for an allocation.
/// Uses exact `u128` arithmetic, monotone non-decreasing in `height`, bounded in `[0, allocation]`.
pub const fn vested_base_units(allocation: u64, height: u64) -> u64 {
    if height <= GENESIS_VEST_CLIFF_HEIGHT {
        return 0;
    }
    if height >= GENESIS_VEST_END_HEIGHT {
        return allocation;
    }
    let elapsed = (height - GENESIS_VEST_CLIFF_HEIGHT) as u128;
    let duration = (GENESIS_VEST_END_HEIGHT - GENESIS_VEST_CLIFF_HEIGHT) as u128;
    ((allocation as u128 * elapsed) / duration) as u64
}

/// Per-entry input tuple needed by the allocation engine (already sorted canonically).
#[derive(Debug, Clone)]
pub struct AllocationEntryInput {
    pub entity_idx: usize,
    pub tier: Tier,
    pub credit_points: u64,
}

/// Per-entity allocation summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityAllocation {
    pub entity_id: String,
    pub substantive_points: u128,
    pub micro_points: u128,
    pub substantive_base_units: u64,
    pub micro_base_units: u64,
    pub total_base_units: u64,
    pub capped_at_entity_limit: bool,
}

/// Result of Joint Two-Pool Water-Filling allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocationOutcome {
    pub entry_allocations: Vec<u64>,
    pub entity_allocations: Vec<EntityAllocation>,
    pub total_substantive_points: u128,
    pub total_micro_points: u128,
    pub total_substantive_base_units: u64,
    pub total_micro_base_units: u64,
    pub total_minted_base_units: u64,
    pub total_burned_base_units: u64,
    pub micro_pool_clamped: bool,
    pub entity_cap_triggered: bool,
}

/// Weighted participant for exact heterogeneous integer water-filling.
#[derive(Debug, Clone)]
struct WaterFillItem {
    idx: usize,
    weight: u128,
    cap: u64,
    tie_key: String,
}

/// Exact integer water-filling with heterogeneous per-item caps and deterministic
/// Hamilton (Largest-Remainder) rounding in `u128`.
///
/// Guarantees:
/// - `alloc[i] <= cap[i]` for every item `i`.
/// - `sum(alloc) <= budget`.
/// - `budget - sum(alloc) > 0` if and only if EVERY item with `weight > 0` reached its exact `cap[i]`.
fn water_fill_exact(budget: u64, items: &[WaterFillItem]) -> Result<(Vec<u64>, u64, bool), String> {
    let mut allocs = vec![0u64; items.len()];
    if budget == 0 || items.is_empty() {
        return Ok((allocs, budget, false));
    }

    let mut active: Vec<usize> = items
        .iter()
        .enumerate()
        .filter(|(_, it)| it.weight > 0 && it.cap > 0)
        .map(|(pos, _)| pos)
        .collect();

    let mut remaining: u64 = budget;
    let mut any_capped = false;

    while !active.is_empty() && remaining > 0 {
        let mut active_weight: u128 = 0;
        for &pos in &active {
            active_weight = active_weight
                .checked_add(items[pos].weight)
                .ok_or_else(|| "overflow summing active water-fill weights".to_string())?;
        }
        if active_weight == 0 {
            break;
        }

        let mut capped_now = Vec::new();
        for &pos in &active {
            let lhs = (remaining as u128)
                .checked_mul(items[pos].weight)
                .ok_or_else(|| "overflow computing water-fill numerator".to_string())?;
            let rhs = (items[pos].cap as u128)
                .checked_mul(active_weight)
                .ok_or_else(|| "overflow computing water-fill cap product".to_string())?;
            if lhs >= rhs {
                capped_now.push(pos);
            }
        }

        if !capped_now.is_empty() {
            any_capped = true;
            let mut capped_sum: u64 = 0;
            for &pos in &capped_now {
                allocs[pos] = items[pos].cap;
                capped_sum = capped_sum
                    .checked_add(items[pos].cap)
                    .ok_or_else(|| "overflow summing capped allocations".to_string())?;
            }
            remaining = remaining
                .checked_sub(capped_sum)
                .ok_or_else(|| "internal water-fill underflow".to_string())?;
            active.retain(|pos| !capped_now.contains(pos));
            continue;
        }

        // Strict inequality `remaining * weight < cap * active_weight` holds for every active item,
        // so `floor(remaining * weight / active_weight) <= cap - 1`.
        // Adding at most +1 via Hamilton Largest-Remainder can never exceed `cap`.
        let mut base_sum: u64 = 0;
        let mut remainders: Vec<(usize, u128)> = Vec::with_capacity(active.len());
        for &pos in &active {
            let num = (remaining as u128)
                .checked_mul(items[pos].weight)
                .ok_or_else(|| "overflow in Hamilton allocation".to_string())?;
            let base = (num / active_weight) as u64;
            let rem = num % active_weight;
            allocs[pos] = base;
            base_sum = base_sum
                .checked_add(base)
                .ok_or_else(|| "overflow summing Hamilton floors".to_string())?;
            remainders.push((pos, rem));
        }

        let dust = remaining
            .checked_sub(base_sum)
            .ok_or_else(|| "Hamilton floor sum exceeded remaining budget".to_string())?;

        remainders.sort_by(|&(pa, ra), &(pb, rb)| {
            rb.cmp(&ra)
                .then_with(|| items[pb].weight.cmp(&items[pa].weight))
                .then_with(|| items[pa].tie_key.cmp(&items[pb].tie_key))
                .then_with(|| items[pa].idx.cmp(&items[pb].idx))
        });

        for &(pos, _) in remainders.iter().take(dust as usize) {
            allocs[pos] = allocs[pos]
                .checked_add(1)
                .ok_or_else(|| "overflow distributing Hamilton dust".to_string())?;
        }
        remaining = 0;
        break;
    }

    Ok((allocs, remaining, any_capped))
}

/// Splits an entity's pool allocation across its individual entries in that pool using
/// exact `u128` Hamilton Largest-Remainder (deterministic tie-break by canonical entry index).
fn split_across_entries(
    entity_budget: u64,
    entry_weights: &[(usize, u64)],
) -> Result<Vec<(usize, u64)>, String> {
    if entry_weights.is_empty() {
        return Ok(Vec::new());
    }
    if entity_budget == 0 {
        return Ok(entry_weights.iter().map(|&(idx, _)| (idx, 0)).collect());
    }

    let mut total_w: u128 = 0;
    for &(_, w) in entry_weights {
        total_w = total_w
            .checked_add(w as u128)
            .ok_or_else(|| "overflow summing entity entry weights".to_string())?;
    }
    if total_w == 0 {
        return Ok(entry_weights.iter().map(|&(idx, _)| (idx, 0)).collect());
    }

    let mut out = Vec::with_capacity(entry_weights.len());
    let mut rems = Vec::with_capacity(entry_weights.len());
    let mut sum_base: u64 = 0;
    for (local_i, &(entry_idx, w)) in entry_weights.iter().enumerate() {
        let num = (entity_budget as u128)
            .checked_mul(w as u128)
            .ok_or_else(|| "overflow splitting entity allocation".to_string())?;
        let base = (num / total_w) as u64;
        let rem = num % total_w;
        sum_base = sum_base
            .checked_add(base)
            .ok_or_else(|| "overflow summing split floors".to_string())?;
        out.push((entry_idx, base));
        rems.push((local_i, rem, w, entry_idx));
    }

    let dust = entity_budget
        .checked_sub(sum_base)
        .ok_or_else(|| "entry split floor exceeded entity budget".to_string())?;

    rems.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)).then_with(|| a.3.cmp(&b.3)));
    for &(local_i, _, _, _) in rems.iter().take(dust as usize) {
        out[local_i].1 = out[local_i]
            .1
            .checked_add(1)
            .ok_or_else(|| "overflow distributing entry split dust".to_string())?;
    }
    Ok(out)
}

/// Runs Joint Two-Pool Water-Filling with Deterministic Surplus Burn over Union-Find entities.
pub fn compute_joint_two_pool_allocation(
    entities: &[EconomicEntity],
    entries: &[AllocationEntryInput],
    genesis_cap: u64,
) -> Result<AllocationOutcome, String> {
    let entity_cap = ((genesis_cap as u128 * ENTITY_CAP_BPS as u128) / 10_000) as u64;
    let micro_abs_cap = ((genesis_cap as u128 * MICRO_POOL_MAX_BPS as u128) / 10_000) as u64;

    let mut sub_pts_per_entity = vec![0u128; entities.len()];
    let mut mic_pts_per_entity = vec![0u128; entities.len()];
    let mut sub_entries_by_entity: Vec<Vec<(usize, u64)>> = vec![Vec::new(); entities.len()];
    let mut mic_entries_by_entity: Vec<Vec<(usize, u64)>> = vec![Vec::new(); entities.len()];

    let mut total_sub_pts: u128 = 0;
    let mut total_mic_pts: u128 = 0;

    for (entry_idx, e) in entries.iter().enumerate() {
        if e.tier.is_substantive() {
            sub_pts_per_entity[e.entity_idx] = sub_pts_per_entity[e.entity_idx]
                .checked_add(e.credit_points as u128)
                .ok_or_else(|| "overflow summing substantive points".to_string())?;
            total_sub_pts = total_sub_pts
                .checked_add(e.credit_points as u128)
                .ok_or_else(|| "overflow summing global substantive points".to_string())?;
            sub_entries_by_entity[e.entity_idx].push((entry_idx, e.credit_points));
        } else {
            mic_pts_per_entity[e.entity_idx] = mic_pts_per_entity[e.entity_idx]
                .checked_add(e.credit_points as u128)
                .ok_or_else(|| "overflow summing micro points".to_string())?;
            total_mic_pts = total_mic_pts
                .checked_add(e.credit_points as u128)
                .ok_or_else(|| "overflow summing global micro points".to_string())?;
            mic_entries_by_entity[e.entity_idx].push((entry_idx, e.credit_points));
        }
    }

    // Case 0: Zero substantive work -> burn 100% of genesis pool. Pure micro-task farming yields 0.
    if total_sub_pts == 0 {
        let entity_allocations = entities
            .iter()
            .enumerate()
            .map(|(i, ent)| EntityAllocation {
                entity_id: ent.entity_id.clone(),
                substantive_points: 0,
                micro_points: mic_pts_per_entity[i],
                substantive_base_units: 0,
                micro_base_units: 0,
                total_base_units: 0,
                capped_at_entity_limit: false,
            })
            .collect();
        return Ok(AllocationOutcome {
            entry_allocations: vec![0u64; entries.len()],
            entity_allocations,
            total_substantive_points: 0,
            total_micro_points: total_mic_pts,
            total_substantive_base_units: 0,
            total_micro_base_units: 0,
            total_minted_base_units: 0,
            total_burned_base_units: genesis_cap,
            micro_pool_clamped: total_mic_pts > 0,
            entity_cap_triggered: false,
        });
    }

    let total_all_pts = total_sub_pts
        .checked_add(total_mic_pts)
        .ok_or_else(|| "overflow summing total points".to_string())?;

    // Raw pre-cap micro budget, bounded strictly by `micro_abs_cap` (10% of `genesis_cap`).
    let raw_prop_micro: u64 = if total_mic_pts == 0 {
        0
    } else {
        let num = (genesis_cap as u128)
            .checked_mul(total_mic_pts)
            .ok_or_else(|| "overflow computing raw proportional micro share".to_string())?;
        (num / total_all_pts) as u64
    };
    let b_m_raw = raw_prop_micro.min(micro_abs_cap);
    let b_s_target = genesis_cap - b_m_raw;

    // Phase 1: Isolated Substantive Pool (`T2/T3/T4/SR`) Water-Filling.
    // Unabsorbable substantive cap surplus is NEVER redirected to `T0/T1`; it is burned.
    let sub_items: Vec<WaterFillItem> = entities
        .iter()
        .enumerate()
        .map(|(i, ent)| WaterFillItem {
            idx: i,
            weight: sub_pts_per_entity[i],
            cap: entity_cap,
            tie_key: ent.entity_id.clone(),
        })
        .collect();

    let (sub_allocs, _sub_unabsorbed_burn, sub_any_capped) =
        water_fill_exact(b_s_target, &sub_items)?;
    let a_s: u64 = sub_allocs.iter().copied().sum();

    // Phase 2: Isolated Micro-Task Pool (`T0/T1`) Water-Filling.
    // Budget is the minimum of:
    //   1. `b_m_raw` (raw proportional share capped at `10% * G`), ensuring `A_S + B_M_final <= G`,
    //   2. `micro_abs_cap` (`10% * G`),
    //   3. `a_s / 9` (guarantees `A_M <= 10.00%` of realized minted supply `A_S + A_M`),
    //   4. `floor(a_s * P_M / P_S)` (guarantees zero micro-task per-point premium over substantive).
    let b_m_final: u64 = if total_mic_pts == 0 {
        0
    } else {
        let rel_10pct_cap = a_s / 9;
        let zero_premium_cap: u64 = match (a_s as u128).checked_mul(total_mic_pts) {
            Some(prod) => {
                let q = prod / total_sub_pts;
                if q > u64::MAX as u128 {
                    u64::MAX
                } else {
                    q as u64
                }
            }
            None => u64::MAX,
        };
        b_m_raw
            .min(micro_abs_cap)
            .min(rel_10pct_cap)
            .min(zero_premium_cap)
    };

    let mic_items: Vec<WaterFillItem> = entities
        .iter()
        .enumerate()
        .map(|(i, ent)| WaterFillItem {
            idx: i,
            weight: mic_pts_per_entity[i],
            cap: entity_cap.saturating_sub(sub_allocs[i]),
            tie_key: ent.entity_id.clone(),
        })
        .collect();

    let (mic_allocs, _mic_unabsorbed_burn, mic_any_capped) =
        water_fill_exact(b_m_final, &mic_items)?;
    let a_m: u64 = mic_allocs.iter().copied().sum();

    let total_minted = a_s
        .checked_add(a_m)
        .ok_or_else(|| "overflow summing minted allocations".to_string())?;
    let total_burned = genesis_cap
        .checked_sub(total_minted)
        .ok_or_else(|| "minted allocations exceeded genesis cap".to_string())?;

    // Split each entity's substantive and micro allocations back across its canonical entries.
    let mut entry_allocations = vec![0u64; entries.len()];
    let mut entity_allocations = Vec::with_capacity(entities.len());

    for (i, ent) in entities.iter().enumerate() {
        for (entry_idx, amt) in split_across_entries(sub_allocs[i], &sub_entries_by_entity[i])? {
            entry_allocations[entry_idx] = amt;
        }
        for (entry_idx, amt) in split_across_entries(mic_allocs[i], &mic_entries_by_entity[i])? {
            entry_allocations[entry_idx] = amt;
        }
        let ent_total = sub_allocs[i] + mic_allocs[i];
        entity_allocations.push(EntityAllocation {
            entity_id: ent.entity_id.clone(),
            substantive_points: sub_pts_per_entity[i],
            micro_points: mic_pts_per_entity[i],
            substantive_base_units: sub_allocs[i],
            micro_base_units: mic_allocs[i],
            total_base_units: ent_total,
            capped_at_entity_limit: ent_total >= entity_cap,
        });
    }

    let micro_pool_clamped =
        total_mic_pts > 0 && (raw_prop_micro > micro_abs_cap || a_m < raw_prop_micro);
    let entity_cap_triggered = sub_any_capped || mic_any_capped;

    let outcome = AllocationOutcome {
        entry_allocations,
        entity_allocations,
        total_substantive_points: total_sub_pts,
        total_micro_points: total_mic_pts,
        total_substantive_base_units: a_s,
        total_micro_base_units: a_m,
        total_minted_base_units: total_minted,
        total_burned_base_units: total_burned,
        micro_pool_clamped,
        entity_cap_triggered,
    };

    // Mandatory unconditional post-condition invariant verification (active in Debug & Release).
    verify_allocation_invariants(entities, entries, &outcome, genesis_cap)?;
    Ok(outcome)
}

/// Unconditional runtime post-condition verifier enforcing every constitutional and anti-Sybil bound.
pub fn verify_allocation_invariants(
    entities: &[EconomicEntity],
    entries: &[AllocationEntryInput],
    outcome: &AllocationOutcome,
    genesis_cap: u64,
) -> Result<(), String> {
    let entity_cap = ((genesis_cap as u128 * ENTITY_CAP_BPS as u128) / 10_000) as u64;
    let micro_abs_cap = ((genesis_cap as u128 * MICRO_POOL_MAX_BPS as u128) / 10_000) as u64;

    if outcome.entry_allocations.len() != entries.len() {
        return Err("invariant violation: entry_allocations length mismatch".to_string());
    }
    if outcome.total_minted_base_units + outcome.total_burned_base_units != genesis_cap {
        return Err("invariant violation: minted + burned != genesis_cap".to_string());
    }
    if outcome.total_minted_base_units > genesis_cap {
        return Err("invariant violation: total_minted > genesis_cap".to_string());
    }
    if outcome.total_substantive_base_units + outcome.total_micro_base_units
        != outcome.total_minted_base_units
    {
        return Err("invariant violation: substantive + micro != minted".to_string());
    }
    if outcome.total_micro_base_units > micro_abs_cap {
        return Err(format!(
            "invariant violation: micro_alloc {} exceeds absolute 10% cap {}",
            outcome.total_micro_base_units, micro_abs_cap
        ));
    }
    if 9u128 * (outcome.total_micro_base_units as u128)
        > outcome.total_substantive_base_units as u128
    {
        return Err(format!(
            "invariant violation: micro_alloc {} exceeds 10% of minted supply (sub={})",
            outcome.total_micro_base_units, outcome.total_substantive_base_units
        ));
    }
    if outcome.total_substantive_points > 0 && outcome.total_micro_points > 0 {
        let lhs = (outcome.total_micro_base_units as u128)
            .checked_mul(outcome.total_substantive_points);
        let rhs = (outcome.total_substantive_base_units as u128)
            .checked_mul(outcome.total_micro_points);
        if let (Some(l), Some(r)) = (lhs, rhs) {
            if l > r {
                return Err(
                    "invariant violation: micro-task per-point payout exceeded substantive payout"
                        .to_string(),
                );
            }
        }
    }

    // Recompute exact sums from individual entry allocations.
    let mut sum_sub: u64 = 0;
    let mut sum_mic: u64 = 0;
    let mut per_entity = vec![0u64; entities.len()];
    for (entry, &amt) in entries.iter().zip(outcome.entry_allocations.iter()) {
        if entry.tier.is_substantive() {
            sum_sub = sum_sub
                .checked_add(amt)
                .ok_or_else(|| "invariant overflow summing substantive entries".to_string())?;
        } else {
            sum_mic = sum_mic
                .checked_add(amt)
                .ok_or_else(|| "invariant overflow summing micro entries".to_string())?;
        }
        per_entity[entry.entity_idx] = per_entity[entry.entity_idx]
            .checked_add(amt)
            .ok_or_else(|| "invariant overflow summing entity entries".to_string())?;
    }
    if sum_sub != outcome.total_substantive_base_units
        || sum_mic != outcome.total_micro_base_units
    {
        return Err("invariant violation: entry leaf sums diverge from pool totals".to_string());
    }

    let mut per_github: BTreeMap<&str, u64> = BTreeMap::new();
    let mut per_addr: BTreeMap<[u8; 20], u64> = BTreeMap::new();
    let mut per_pq: BTreeMap<[u8; 32], u64> = BTreeMap::new();

    for (i, ent) in entities.iter().enumerate() {
        if per_entity[i] > entity_cap {
            return Err(format!(
                "invariant violation: entity '{}' allocated {} > cap {}",
                ent.entity_id, per_entity[i], entity_cap
            ));
        }
        for h in &ent.github_handles {
            let v = per_github.entry(h.as_str()).or_insert(0);
            *v += per_entity[i];
            if *v > entity_cap {
                return Err(format!(
                    "invariant violation: handle '{}' exceeds cap {}",
                    h, entity_cap
                ));
            }
        }
        for &a in &ent.payout_addresses {
            let v = per_addr.entry(a).or_insert(0);
            *v += per_entity[i];
            if *v > entity_cap {
                return Err("invariant violation: payout address exceeds entity cap".to_string());
            }
        }
        for &pk in &ent.pq_pubkey_hashes {
            let v = per_pq.entry(pk).or_insert(0);
            *v += per_entity[i];
            if *v > entity_cap {
                return Err("invariant violation: PQ spend key exceeds entity cap".to_string());
            }
        }
    }

    Ok(())
}
