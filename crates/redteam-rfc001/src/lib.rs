//! Executable Tier T4 Red-Team Verification Harness for `RFC-001` (PR #38 @ `e7a12ea`).
//!
//! Demonstrates three reproducible consensus/soundness defects in PR #38's
//! `crates/core-types/src/consensus_daa.rs` relative to its own Lean 4 formal specification
//! (`lean/consensus-daa/ConsensusDaa/ConsensusDaaSpec.lean`) and `RFC-002` (PR #39):
//!
//! 1. **Rust-vs-Lean4 Consensus Split & Difficulty-Collapse (Instamine):**
//!    When `anchor_target > u128::MAX / 2` and `drift < 0` (blocks mined *faster* than the
//!    120s target), `(anchor_target * asert_poly(x)) / RADIX` overflows `u128` before right-shift.
//!    PR #38 maps `None => max_target`, collapsing difficulty to `max_target` (`u128::MAX`)
//!    instead of tightening it (up to `1,365x+` easier than the Lean 4 spec, shattering DAA
//!    monotonicity even on a 1-second-fast block).
//! 2. **Deterministic Signed Subtraction Overflow Panic (DoS):**
//!    `time_delta - TARGET_SPACING_SECS * (height_delta as i128)` panics on extreme negative
//!    `time_delta` values (e.g., `i128::MIN`, `height_delta = 1`), contradicting the docstring's
//!    claim of total parity across all signed `time_delta` values.
//! 3. **128-bit vs. 256-bit Target Space Incompatibility with `RFC-002`:**
//!    `ConsensusDaaSpec.lean` (`POW2_256 = 2^256`) and `RFC-002` (`BlockHeader144.n_bits` ->
//!    `[u8; 32]`) use 256-bit PoW targets (`~2^224..2^252`), whereas `consensus_daa.rs` narrows
//!    targets to `u128` (implying minimum difficulty `>= 2^128` hashes/block — unmineable at
//!    genesis and incompatible with `RFC-002`).
//!
//! Zero external dependencies (`MIT OR Apache-2.0`, Gate G0 compliant).

pub const TARGET_SPACING_SECS: i128 = 120;
pub const HALF_LIFE_SECS: i128 = 172_800;
pub const RADIX: u128 = 65_536;

/// Verbatim reproduction of PR #38 (`e7a12ea`) `crates/core-types/src/consensus_daa.rs:28-106`.
pub mod pr38_vulnerable {
    use super::{HALF_LIFE_SECS, RADIX, TARGET_SPACING_SECS};

    #[inline]
    pub const fn asert_poly(x: u64) -> u128 {
        let xu = x as u128;
        let x2 = xu * xu;
        let x3 = x2 * xu;
        let num = 195_766_423_245_049u128 * xu
            + 971_821_376u128 * x2
            + 5_127u128 * x3
            + (1u128 << 47);
        RADIX + (num >> 48)
    }

    /// Verbatim PR #38 implementation (`consensus_daa.rs:42-106`).
    pub fn asert_next_target(
        anchor_target: u128,
        height_delta: u64,
        time_delta: i128,
        min_target: u128,
        max_target: u128,
    ) -> u128 {
        assert!(min_target <= max_target, "min_target must not exceed max_target");

        // BUG 2 (line 51): Unchecked subtraction panics on extreme negative `time_delta`.
        let drift: i128 = time_delta - TARGET_SPACING_SECS * (height_delta as i128);
        let q: i128 = drift.div_euclid(HALF_LIFE_SECS);
        let r: u128 = drift.rem_euclid(HALF_LIFE_SECS) as u128;

        let x: u64 = ((r * RADIX) / (HALF_LIFE_SECS as u128)) as u64;
        let poly: u128 = asert_poly(x);

        let q_hi = anchor_target / RADIX;
        let q_lo = anchor_target % RADIX;
        let scaled_opt = q_hi
            .checked_mul(poly)
            .and_then(|a| a.checked_add((q_lo * poly) / RADIX));

        // BUG 1 (line 66): Maps overflow of `scaled` to `max_target` EVEN WHEN `q < 0`!
        let shifted = match scaled_opt {
            None => max_target,
            Some(scaled) => {
                if q >= 0 {
                    if scaled == 0 {
                        0
                    } else if q >= 128 {
                        max_target
                    } else {
                        let shift = q as u32;
                        let max_unshifted = u128::MAX >> shift;
                        if scaled > max_unshifted {
                            max_target
                        } else {
                            scaled << shift
                        }
                    }
                } else {
                    let neg_q = (-q) as u128;
                    if neg_q >= 128 {
                        0
                    } else {
                        scaled >> (neg_q as u32)
                    }
                }
            }
        };

        if shifted < min_target {
            min_target
        } else if shifted > max_target {
            max_target
        } else {
            shifted
        }
    }
}

/// Overflow-free reference implementations matching `ConsensusDaa.asertNextTarget`
/// identically over all `u128` targets (exact 129-bit intermediate) and full 256-bit targets
/// (`[u64; 4]` little-endian limbs, compatible with `RFC-002` `BlockHeader144`).
pub mod fixed_reference {
    use super::pr38_vulnerable::asert_poly;
    use super::{HALF_LIFE_SECS, RADIX, TARGET_SPACING_SECS};

    /// Computes exact `(a * poly) / 2^16` as a 129-bit value `(hi_bit, lo_128)`.
    /// Since `poly < 2 * 2^16 = 2^17`, `(a * poly) / 2^16 < 2 * a < 2^129`, so `hi_bit in {0, 1}`.
    #[inline]
    fn mul_poly_div_radix_u128(a: u128, poly: u128) -> (u128, u128) {
        let a0 = a & 0xffff_ffff_ffff_ffff;
        let a1 = a >> 64;
        let lo_part = a0 * poly; // < 2^81
        let hi_part = a1 * poly + (lo_part >> 64); // < 2^81 + 2^17
        let low_64 = ((lo_part & 0xffff_ffff_ffff_ffff) >> 16) | ((hi_part & 0xffff) << 48);
        let mid_65 = hi_part >> 16;
        let scaled_lo = low_64 | ((mid_65 & 0xffff_ffff_ffff_ffff) << 64);
        let scaled_hi = mid_65 >> 64;
        (scaled_hi, scaled_lo)
    }

    /// Exact overflow-free `u128` ASERT matching `ConsensusDaa.asertNextTarget` for ALL
    /// `anchor_target: u128`, `height_delta: u64`, and `time_delta: i128`.
    pub fn asert_next_target_u128_exact(
        anchor_target: u128,
        height_delta: u64,
        time_delta: i128,
        min_target: u128,
        max_target: u128,
    ) -> u128 {
        assert!(min_target <= max_target, "min_target must not exceed max_target");

        let expected_elapsed = TARGET_SPACING_SECS * (height_delta as i128);
        let drift = match time_delta.checked_sub(expected_elapsed) {
            Some(d) => d,
            // Underflow implies `drift < i128::MIN` (`q < -9.8e32`), so `target >> (-q) == 0`.
            None => return min_target,
        };

        let q = drift.div_euclid(HALF_LIFE_SECS);
        let r = drift.rem_euclid(HALF_LIFE_SECS) as u128;
        let x = ((r * RADIX) / (HALF_LIFE_SECS as u128)) as u64;
        let poly = asert_poly(x);

        let (scaled_hi, scaled_lo) = mul_poly_div_radix_u128(anchor_target, poly);

        let shifted: u128 = if q >= 0 {
            if scaled_hi > 0 {
                max_target
            } else if scaled_lo == 0 {
                0
            } else if q >= 128 {
                max_target
            } else {
                let s = q as u32;
                if scaled_lo > (u128::MAX >> s) {
                    max_target
                } else {
                    scaled_lo << s
                }
            }
        } else {
            let neg_q = (-q) as u128;
            if neg_q >= 129 {
                0
            } else if neg_q == 128 {
                scaled_hi
            } else {
                let s = neg_q as u32;
                (scaled_lo >> s) | (scaled_hi << (128 - s))
            }
        };

        shifted.clamp(min_target, max_target)
    }

    /// Minimal 256-bit unsigned integer (big-endian `[u8; 32]` wire parity with `RFC-002`)
    /// stored as 4 little-endian `u64` limbs.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct U256(pub [u64; 4]);

    impl U256 {
        pub const ZERO: Self = Self([0; 4]);
        pub const MAX: Self = Self([u64::MAX; 4]);

        pub fn from_be_bytes(b: [u8; 32]) -> Self {
            Self([
                u64::from_be_bytes(b[24..32].try_into().unwrap()),
                u64::from_be_bytes(b[16..24].try_into().unwrap()),
                u64::from_be_bytes(b[8..16].try_into().unwrap()),
                u64::from_be_bytes(b[0..8].try_into().unwrap()),
            ])
        }

        pub fn to_be_bytes(self) -> [u8; 32] {
            let mut out = [0u8; 32];
            out[0..8].copy_from_slice(&self.0[3].to_be_bytes());
            out[8..16].copy_from_slice(&self.0[2].to_be_bytes());
            out[16..24].copy_from_slice(&self.0[1].to_be_bytes());
            out[24..32].copy_from_slice(&self.0[0].to_be_bytes());
            out
        }

        pub fn cmp_u256(self, other: Self) -> core::cmp::Ordering {
            for i in (0..4).rev() {
                match self.0[i].cmp(&other.0[i]) {
                    core::cmp::Ordering::Equal => continue,
                    ord => return ord,
                }
            }
            core::cmp::Ordering::Equal
        }

        pub fn is_zero(self) -> bool {
            self.0 == [0; 4]
        }
    }

    /// Exact overflow-free 256-bit ASERT matching `ConsensusDaa.asertNextTarget` for full
    /// 256-bit `RFC-002` targets (`[u8; 32]`).
    pub fn asert_next_target_u256(
        anchor_target: U256,
        height_delta: u64,
        time_delta: i128,
        min_target: U256,
        max_target: U256,
    ) -> U256 {
        assert!(min_target.cmp_u256(max_target) != core::cmp::Ordering::Greater);

        let expected_elapsed = TARGET_SPACING_SECS * (height_delta as i128);
        let drift = match time_delta.checked_sub(expected_elapsed) {
            Some(d) => d,
            None => return min_target,
        };

        let q = drift.div_euclid(HALF_LIFE_SECS);
        let r = drift.rem_euclid(HALF_LIFE_SECS) as u128;
        let x = ((r * RADIX) / (HALF_LIFE_SECS as u128)) as u64;
        let poly = asert_poly(x); // < 2^17

        // Multiply 256-bit anchor by 17-bit poly -> 5-limb (320-bit) product, then >> 16 -> 257-bit value.
        let mut prod = [0u64; 5];
        let mut carry = 0u128;
        for i in 0..4 {
            let v = (anchor_target.0[i] as u128) * poly + carry;
            prod[i] = v as u64;
            carry = v >> 64;
        }
        prod[4] = carry as u64;

        // Exact division by RADIX = 2^16:
        let mut scaled = [0u64; 5];
        for i in 0..4 {
            scaled[i] = (prod[i] >> 16) | (prod[i + 1] << 48);
        }
        scaled[4] = prod[4] >> 16; // 0 or 1

        let raw: U256 = if q >= 0 {
            if scaled[4] != 0 {
                max_target
            } else if scaled[0..4] == [0; 4] {
                U256::ZERO
            } else if q >= 256 {
                max_target
            } else {
                let s = q as usize;
                let word_shift = s / 64;
                let bit_shift = s % 64;
                // Check if any shifted-out high bit is non-zero (overflow above 256 bits).
                let mut overflow = false;
                for i in (4 - word_shift)..4 {
                    if scaled[i] != 0 {
                        overflow = true;
                    }
                }
                if bit_shift > 0 && (scaled[3 - word_shift] >> (64 - bit_shift)) != 0 {
                    overflow = true;
                }
                if overflow {
                    max_target
                } else {
                    let mut out = [0u64; 4];
                    for i in (word_shift..4).rev() {
                        let src = i - word_shift;
                        out[i] = scaled[src] << bit_shift;
                        if bit_shift > 0 && src > 0 {
                            out[i] |= scaled[src - 1] >> (64 - bit_shift);
                        }
                    }
                    U256(out)
                }
            }
        } else {
            let neg_q = (-q) as u128;
            if neg_q >= 257 {
                U256::ZERO
            } else {
                let s = neg_q as usize;
                let word_shift = s / 64;
                let bit_shift = s % 64;
                let mut out = [0u64; 4];
                for i in 0..4 {
                    let src = i + word_shift;
                    if src < 5 {
                        out[i] = scaled[src] >> bit_shift;
                        if bit_shift > 0 && src + 1 < 5 {
                            out[i] |= scaled[src + 1] << (64 - bit_shift);
                        }
                    }
                }
                U256(out)
            }
        };

        if raw.cmp_u256(min_target) == core::cmp::Ordering::Less {
            min_target
        } else if raw.cmp_u256(max_target) == core::cmp::Ordering::Greater {
            max_target
        } else {
            raw
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fixed_reference::{asert_next_target_u128_exact, asert_next_target_u256, U256};
    use super::pr38_vulnerable;
    use super::{HALF_LIFE_SECS, TARGET_SPACING_SECS};

    #[test]
    fn break_1a_pr38_collapses_to_max_target_on_1s_fast_block() {
        let anchor: u128 = (1u128 << 127) + (1u128 << 126); // 0.75 * 2^128
        let min_t: u128 = 1;
        let max_t: u128 = u128::MAX;

        // 1 second ahead of 120s schedule (drift = -1s -> q = -1, r = 172_799).
        let pr38_out = pr38_vulnerable::asert_next_target(anchor, 1, 119, min_t, max_t);
        let spec_out = asert_next_target_u128_exact(anchor, 1, 119, min_t, max_t);

        // Spec tightens target slightly below anchor; PR #38 collapses all the way to u128::MAX!
        assert_eq!(spec_out, 255_209_828_079_381_897_037_170_256_637_702_701_056u128);
        assert!(spec_out < anchor);
        assert_eq!(pr38_out, max_t, "reproduces PR #38 silent collapse to max_target");
        assert_ne!(pr38_out, spec_out, "confirms Rust-vs-Lean4 consensus split");
    }

    #[test]
    fn break_1b_pr38_collapses_1365x_easier_under_hashflood() {
        let anchor: u128 = (1u128 << 127) + (1u128 << 126);
        let min_t: u128 = 1;
        let max_t: u128 = u128::MAX;

        // Sustained hashflood: 10 half-lives + 1s ahead of schedule (q = -11).
        let height_delta = 1_000u64;
        let time_delta = TARGET_SPACING_SECS * (height_delta as i128) - 10 * HALF_LIFE_SECS - 1;

        let pr38_out = pr38_vulnerable::asert_next_target(anchor, height_delta, time_delta, min_t, max_t);
        let spec_out = asert_next_target_u128_exact(anchor, height_delta, time_delta, min_t, max_t);

        assert_eq!(spec_out, 249_228_347_733_771_383_825_361_578_747_756_544u128);
        assert_eq!(pr38_out, max_t);
        // PR #38 is > 1,365x easier than the Lean 4 specification!
        assert!(pr38_out / spec_out == 1_365);
    }

    #[test]
    fn break_1c_pr38_violates_daa_monotonicity_while_fix_is_monotonic() {
        let anchor: u128 = (1u128 << 127) + (1u128 << 126);
        let pr38_on_time = pr38_vulnerable::asert_next_target(anchor, 1, 120, 1, u128::MAX);
        let pr38_1s_fast = pr38_vulnerable::asert_next_target(anchor, 1, 119, 1, u128::MAX);
        // PR #38 makes mining 33.3% EASIER when blocks arrive faster!
        assert!(pr38_1s_fast > pr38_on_time);

        // Fixed reference preserves monotonicity across fast -> on-time -> slow blocks.
        let mut prev = 0u128;
        for dt in [-2 * HALF_LIFE_SECS - 1, -HALF_LIFE_SECS - 1, -HALF_LIFE_SECS, -1, 0, 1, HALF_LIFE_SECS] {
            let cur = asert_next_target_u128_exact(anchor, 1, 120 + dt, 1, u128::MAX);
            assert!(cur >= prev, "monotonicity failed at dt={dt}");
            prev = cur;
        }
    }

    #[test]
    fn break_2_pr38_overflows_on_signed_time_delta_debug_panic_release_wraparound() {
        let fixed = asert_next_target_u128_exact(1_000_000, 1, i128::MIN, 1, u128::MAX);
        assert_eq!(fixed, 1);

        let res = std::panic::catch_unwind(|| {
            pr38_vulnerable::asert_next_target(1_000_000, 1, i128::MIN, 1, u128::MAX)
        });
        if cfg!(debug_assertions) {
            // Debug builds panic at `consensus_daa.rs:51` (`attempt to subtract with overflow`).
            assert!(res.is_err(), "expected subtraction overflow panic in debug build");
        } else {
            // Release builds silently wrap `i128::MIN - 120` to `+i128::MAX - 119` and return `max_target`!
            let wrapped = res.expect("release build wraps without panic");
            assert_eq!(wrapped, u128::MAX);
            assert_ne!(wrapped, fixed, "debug-vs-release and Rust-vs-Lean4 consensus split");
        }
    }

    #[test]
    fn break_3_rfc002_256bit_targets_exceed_u128_and_work_in_u256_reference() {
        // RFC-002 (PR #39) test compact target: n_bits = 0x1f00_ffff -> [0x00, 0x00, 0xff, 0xff, 0, ...]
        let mut rfc002_target_be = [0u8; 32];
        rfc002_target_be[2] = 0xff;
        rfc002_target_be[3] = 0xff;
        let anchor = U256::from_be_bytes(rfc002_target_be);

        // Upper 128 bits are non-zero -> strictly unrepresentable in PR #38's `u128` API!
        assert!(anchor.0[2] != 0 || anchor.0[3] != 0);

        let min_t = U256([1, 0, 0, 0]);
        let max_t = U256::MAX;

        // Exact schedule identity
        assert_eq!(asert_next_target_u256(anchor, 10, 1200, min_t, max_t), anchor);

        // +1 half-life doubles target without overflow
        let doubled = asert_next_target_u256(anchor, 10, 1200 + HALF_LIFE_SECS, min_t, max_t);
        let mut expected_doubled = [0u8; 32];
        expected_doubled[1] = 0x01;
        expected_doubled[2] = 0xff;
        expected_doubled[3] = 0xfe;
        assert_eq!(doubled.to_be_bytes(), expected_doubled);

        // -1 half-life halves target accurately
        let halved = asert_next_target_u256(anchor, 10, 1200 - HALF_LIFE_SECS, min_t, max_t);
        let mut expected_halved = [0u8; 32];
        expected_halved[2] = 0x7f;
        expected_halved[3] = 0xff;
        expected_halved[4] = 0x80;
        assert_eq!(halved.to_be_bytes(), expected_halved);

        // High 256-bit anchor (> 2^255) + 1s fast block MUST NOT collapse to max_target!
        let mut high_be = [0u8; 32];
        high_be[0] = 0xc0; // 0.75 * 2^256
        let high_anchor = U256::from_be_bytes(high_be);
        let high_fast = asert_next_target_u256(high_anchor, 1, 119, min_t, max_t);
        assert_eq!(high_fast.cmp_u256(high_anchor), core::cmp::Ordering::Less);
    }

    #[test]
    fn fixed_u128_matches_pr38_on_safe_small_targets() {
        let anchor: u128 = 1_000_000_000_000_000_000;
        let min_t: u128 = 1_000;
        let max_t: u128 = 1_000_000_000_000_000_000_000_000;
        for dt in [-HALF_LIFE_SECS, -86_400, -1, 0, 1, 86_400, HALF_LIFE_SECS] {
            let p = pr38_vulnerable::asert_next_target(anchor, 10, 1200 + dt, min_t, max_t);
            let f = asert_next_target_u128_exact(anchor, 10, 1200 + dt, min_t, max_t);
            assert_eq!(p, f, "parity mismatch on safe small target at dt={dt}");
        }
    }
}
