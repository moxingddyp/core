//! 120-Second PoW Integer-Halving Emission Schedule, 40-Year SLH-DSA Fee-Market
//! Security Budget Model, and Naive-vs-Hardened Anti-Sybil Comparative Simulator.
//!
//! Aligns RFC-004 strictly with:
//! - CONSTITUTION.md §1.2 (hard supply cap of 21,000,000 coins fixed at genesis; no tail emission),
//! - RFC-001 (`T = 120 s` block spacing, `B_max = 2 MiB = 2,097,152 B` max block weight, ASERT-2d),
//! - RFC-002 (`SHA3-256d` dedicated-ASIC PoW),
//! - RFC-003 (`SLH-DSA-SHA2-128s` `7,856 B` signatures, ~`8,050 B` raw 1-in-2-out tx).

use crate::allocation::{
    BASE_UNITS_PER_COIN, ENTITY_CAP_BPS, GENESIS_WORK_CAP, MAX_SUPPLY_CAP, MICRO_POOL_MAX_BPS,
    vested_base_units,
};

/// Block target spacing from RFC-001 (`120 s` = 5x Bitcoin's 600 s cadence).
pub const BLOCK_INTERVAL_SECS: u64 = 120;

/// Exact 4-year wall-clock halving epoch at `120 s/block`:
/// `1,050,000 * 120 s = 126,000,000 s` (exact same wall-clock duration as Bitcoin's `210,000 * 600 s`).
pub const HALVING_INTERVAL_120S: u64 = 1_050_000;

/// Initial PoW block subsidy (`9.75` coins = `975,000,000` atomic base units).
/// Geometric ceiling: `2 * 1,050,000 * 9.75 = 20,475,000` coins = exact `97.50%` of `MAX_SUPPLY_CAP`.
/// Paired with `GENESIS_WORK_CAP = 525,000` coins (`2.50%`), total supply is strictly `<= 21,000,000`.
pub const INITIAL_POW_SUBSIDY_120S: u64 = 975_000_000;

/// Terminal halving epoch (`975,000,000 >> 30 == 0` since `2^30 = 1,073,741,824 > 975,000,000`).
pub const TERMINAL_HALVING_EPOCH_120S: u64 = 30;

/// Maximum L1 block weight from RFC-001 (`2 MiB = 2,097,152` bytes).
pub const MAX_BLOCK_BYTES_RFC001: u64 = 2 * 1024 * 1024;

/// Representative raw 1-in-2-out `SLH-DSA-SHA2-128s` transaction size (`7,856 B` sig + ~`194 B` overhead).
pub const RAW_SLH_DSA_TX_BYTES_RFC003: u64 = 8_050;

/// Deterministic integer-halving PoW subsidy for epoch `epoch` (`INITIAL_POW_SUBSIDY_120S >> epoch`).
pub const fn pow_epoch_subsidy(epoch: u64) -> u64 {
    if epoch >= TERMINAL_HALVING_EPOCH_120S {
        0
    } else {
        INITIAL_POW_SUBSIDY_120S >> epoch
    }
}

/// PoW block subsidy at 0-indexed block `height`.
pub const fn pow_block_subsidy(height: u64) -> u64 {
    pow_epoch_subsidy(height / HALVING_INTERVAL_120S)
}

/// Cumulative PoW supply emitted across the first `epochs` complete halving epochs.
pub const fn cumulative_pow_epoch_supply(epochs: u64) -> u64 {
    let capped = if epochs > TERMINAL_HALVING_EPOCH_120S {
        TERMINAL_HALVING_EPOCH_120S
    } else {
        epochs
    };
    let mut total: u64 = 0;
    let mut e: u64 = 0;
    while e < capped {
        total += HALVING_INTERVAL_120S * pow_epoch_subsidy(e);
        e += 1;
    }
    total
}

/// Exact asymptotic PoW supply emitted across all halving epochs forever.
pub const POW_ASYMPTOTIC_SUPPLY: u64 = cumulative_pow_epoch_supply(TERMINAL_HALVING_EPOCH_120S);

// Compile-time constitutional supply-cap invariant: genesis cap + asymptotic PoW <= 21,000,000 coins.
const _: () = assert!(GENESIS_WORK_CAP + POW_ASYMPTOTIC_SUPPLY <= MAX_SUPPLY_CAP);

/// Cumulative PoW supply emitted across the first `height` blocks (`0..height`).
pub const fn cumulative_pow_block_supply(height: u64) -> u64 {
    let full_epochs = height / HALVING_INTERVAL_120S;
    let rem_blocks = height % HALVING_INTERVAL_120S;
    if full_epochs >= TERMINAL_HALVING_EPOCH_120S {
        POW_ASYMPTOTIC_SUPPLY
    } else {
        cumulative_pow_epoch_supply(full_epochs) + rem_blocks * pow_epoch_subsidy(full_epochs)
    }
}

/// Summary row for a 4-year halving epoch in the 40+ year emission & fee-security schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochScheduleRow {
    pub epoch: u64,
    pub start_height: u64,
    pub end_height_exclusive: u64,
    pub approx_start_year: u64,
    pub block_subsidy_units: u64,
    pub epoch_pow_units: u64,
    pub cumulative_pow_end_units: u64,
    pub max_vested_genesis_end_units: u64,
    pub max_circulating_end_units: u64,
    /// Annualized inflation rate in basis points (`100 bps = 1.00%`) at start of epoch (vs start-of-epoch max circulating).
    pub annual_inflation_bps: u64,
    /// Break-even fee density in hundredths of atomic base units per byte (`100 = 1.00 unit/B`)
    /// on a 50%-full (`1 MiB`) block to match 100% of block subsidy.
    pub breakeven_centi_units_per_byte_half_block: u64,
    /// Break-even fee per raw 8,050-byte `SLH-DSA-SHA2-128s` transaction (in atomic base units) at 50% block fullness.
    pub breakeven_units_per_slh_tx_half_block: u64,
}

/// Generates the deterministic epoch schedule for epochs `0..num_epochs`.
pub fn generate_emission_schedule(num_epochs: u64) -> Vec<EpochScheduleRow> {
    let half_block_bytes = MAX_BLOCK_BYTES_RFC001 / 2; // 1,048,576 bytes
    let raw_txs_per_half_block = half_block_bytes / RAW_SLH_DSA_TX_BYTES_RFC003; // 130 tx
    let blocks_per_year = 365 * 86_400 / BLOCK_INTERVAL_SECS; // 262,800 blocks/yr

    let mut rows = Vec::with_capacity(num_epochs as usize);
    for epoch in 0..num_epochs {
        let start_height = epoch * HALVING_INTERVAL_120S;
        let end_height_exclusive = (epoch + 1) * HALVING_INTERVAL_120S;
        let subsidy = pow_epoch_subsidy(epoch);
        let epoch_pow = HALVING_INTERVAL_120S * subsidy;
        let cum_pow_start = cumulative_pow_epoch_supply(epoch);
        let cum_pow_end = cumulative_pow_epoch_supply(epoch + 1);
        let vested_start = vested_base_units(GENESIS_WORK_CAP, start_height);
        let vested_end = vested_base_units(GENESIS_WORK_CAP, end_height_exclusive);
        let max_circ_end = cum_pow_end + vested_end;

        let annual_new_pow = blocks_per_year as u128 * subsidy as u128;
        let denom_start = (cum_pow_start + vested_start) as u128;
        let annual_inflation_bps = if denom_start == 0 {
            10_000 // Epoch 0 begins from 0 liquid coins
        } else {
            ((annual_new_pow * 10_000 + denom_start / 2) / denom_start) as u64
        };

        let breakeven_centi_units_per_byte_half_block =
            ((subsidy as u128 * 100 + half_block_bytes as u128 / 2) / half_block_bytes as u128)
                as u64;
        let breakeven_units_per_slh_tx_half_block = subsidy / raw_txs_per_half_block;

        rows.push(EpochScheduleRow {
            epoch,
            start_height,
            end_height_exclusive,
            approx_start_year: epoch * 4,
            block_subsidy_units: subsidy,
            epoch_pow_units: epoch_pow,
            cumulative_pow_end_units: cum_pow_end,
            max_vested_genesis_end_units: vested_end,
            max_circulating_end_units: max_circ_end,
            annual_inflation_bps,
            breakeven_centi_units_per_byte_half_block,
            breakeven_units_per_slh_tx_half_block,
        });
    }
    rows
}

/// Formats atomic base units (`10^8` per coin) as a fixed 8-decimal or 2-decimal string without float drift.
pub fn format_coins(units: u64, decimals: usize) -> String {
    let whole = units / BASE_UNITS_PER_COIN;
    let frac = units % BASE_UNITS_PER_COIN;
    let frac_full = format!("{frac:08}");
    if decimals == 0 {
        format!("{whole}")
    } else {
        let take = decimals.min(8);
        format!("{whole}.{}", &frac_full[..take])
    }
}

/// Simulates a naive single-pool mechanism (pre-cap 10% micro clamp followed by unconstrained
/// single-pool 15% water-filling without micro-pool isolation, handle `@` normalization, or key clustering)
/// for objective comparative threat-model benchmarking in RFC-004 §4.
#[derive(Debug, Clone)]
pub struct NaiveSimResult {
    pub micro_share_bps_of_cap: u64,
    pub max_attacker_share_bps_of_cap: u64,
    pub zero_alloc_valid_t1_count: usize,
    pub minted_base_units: u64,
}

/// Runs the naive single-pool reference baseline on a synthetic threat scenario `(sub_handles, micro_handles)`
/// where each element is `(raw_handle, points, is_attacker_controlled)`.
pub fn simulate_naive_single_pool(
    sub_entries: &[(&str, u64, bool)],
    micro_entries: &[(&str, u64, bool)],
    genesis_cap: u64,
) -> NaiveSimResult {
    // 1. Naive pre-cap micro clamp at scale_factor = 10_000 (mirrors the classic truncation failure).
    const SCALE: u128 = 10_000;
    let major_raw: u128 = sub_entries.iter().map(|e| e.1 as u128).sum();
    let micro_raw: u128 = micro_entries.iter().map(|e| e.1 as u128).sum();
    let micro_budget: u128 = (major_raw * SCALE) / 9;
    let clamp_micro = micro_raw > 0 && major_raw > 0 && micro_raw * SCALE > micro_budget;

    // Aggregate solely by raw lowercase handle (no `@` strip, no PQ key or payout clustering).
    let mut weights: Vec<(String, u128, bool, bool)> = Vec::new(); // (key, weight, is_micro, is_attacker)
    for &(h, pts, atk) in sub_entries {
        let key = h.trim().to_ascii_lowercase();
        let w = (pts as u128) * SCALE;
        if let Some(slot) = weights.iter_mut().find(|x| x.0 == key && !x.2) {
            slot.1 += w;
            slot.3 |= atk;
        } else {
            weights.push((key, w, false, atk));
        }
    }
    let mut zero_t1 = 0usize;
    for &(h, pts, atk) in micro_entries {
        let key = h.trim().to_ascii_lowercase();
        let w = if clamp_micro {
            ((pts as u128) * micro_budget) / micro_raw
        } else {
            (pts as u128) * SCALE
        };
        if w == 0 {
            zero_t1 += 1;
        }
        if let Some(slot) = weights.iter_mut().find(|x| x.0 == key && x.2) {
            slot.1 += w;
            slot.3 |= atk;
        } else {
            weights.push((key, w, true, atk));
        }
    }

    // Group by raw handle only (mixing micro/sub).
    let mut handle_list: Vec<(String, u128, u128, bool)> = Vec::new(); // (key, sub_w, mic_w, atk)
    for (k, w, is_m, atk) in weights {
        if let Some(slot) = handle_list.iter_mut().find(|x| x.0 == k) {
            if is_m {
                slot.2 += w;
            } else {
                slot.1 += w;
            }
            slot.3 |= atk;
        } else if is_m {
            handle_list.push((k, 0, w, atk));
        } else {
            handle_list.push((k, w, 0, atk));
        }
    }

    let n = handle_list.len();
    let cap_per_handle: u64 = if n >= 20 {
        ((genesis_cap as u128 * ENTITY_CAP_BPS as u128) / 10_000) as u64
    } else {
        genesis_cap
    };

    // Unconstrained single-pool water-filling across ALL handles (spilling substantive surplus into T0/T1!).
    let mut allocs = vec![0u64; n];
    let mut active: Vec<usize> = (0..n).filter(|&i| handle_list[i].1 + handle_list[i].2 > 0).collect();
    let mut rem = genesis_cap;
    while !active.is_empty() && rem > 0 {
        let total_w: u128 = active.iter().map(|&i| handle_list[i].1 + handle_list[i].2).sum();
        if total_w == 0 {
            break;
        }
        let mut capped = Vec::new();
        for &i in &active {
            let w = handle_list[i].1 + handle_list[i].2;
            if (rem as u128) * w >= (cap_per_handle as u128) * total_w {
                capped.push(i);
            }
        }
        if !capped.is_empty() {
            for &i in &capped {
                allocs[i] = cap_per_handle;
                rem -= cap_per_handle;
            }
            active.retain(|i| !capped.contains(i));
        } else {
            for &i in &active {
                let w = handle_list[i].1 + handle_list[i].2;
                allocs[i] = (((rem as u128) * w) / total_w) as u64;
            }
            break;
        }
    }

    let mut micro_units: u64 = 0;
    let mut atk_units: u64 = 0;
    let mut minted: u64 = 0;
    for i in 0..n {
        minted += allocs[i];
        let tot_w = handle_list[i].1 + handle_list[i].2;
        if tot_w > 0 {
            let m_part = (((allocs[i] as u128) * handle_list[i].2) / tot_w) as u64;
            micro_units += m_part;
        }
        if handle_list[i].3 {
            atk_units += allocs[i];
        }
    }

    let _ = MICRO_POOL_MAX_BPS;
    NaiveSimResult {
        micro_share_bps_of_cap: ((micro_units as u128 * 10_000) / genesis_cap as u128) as u64,
        max_attacker_share_bps_of_cap: ((atk_units as u128 * 10_000) / genesis_cap as u128) as u64,
        zero_alloc_valid_t1_count: zero_t1,
        minted_base_units: minted,
    }
}
