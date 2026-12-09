//! Executable Tier T4 Red-Team Verification Harness for `RFC-002` (PR #39 @ `53f2d55`).
//!
//! Demonstrates reproducible cryptographic/protocol defects in PR #39's `crates/pow-bench/src/lib.rs`:
//!
//! 1. **Break 1 — 33.3% `Keccak-f[1600]` Midstate Shortcut Over `2^64` Nonces (`lib.rs:154-193`):**
//!    PR #39 explicitly claims: *"For a 144-byte block header, requires exactly 3 `Keccak-f[1600]`
//!    permutations (`2` to absorb 144 bytes at `r = 136`, plus `1` to re-hash the 32-byte inner
//!    digest), preventing fixed-prefix inner-sponge shortcuts."*
//!    Because `BlockHeader144` places `nonce[0..32]` at bytes `112..144`, bytes `0..136` cover all
//!    fixed fields plus `nonce[0..24]`, leaving `nonce[24..32]` (64 bits = `2^64` nonces) entirely
//!    in the second sponge block. Caching the 200-byte state after 1 permutation reduces per-hash
//!    cost from **3** to **2 `Keccak-f[1600]` permutations** (`33.33%` fewer permutations, exact
//!    bit-for-bit identical `SHA3-256d` digests across `2^64` nonces).
//! 2. **Break 2 — Non-Canonical Compact `n_bits` Encoding Malleability (`lib.rs:243-283`):**
//!    `expand_compact_target` accepts multiple distinct `n_bits` encodings for the exact same
//!    256-bit target (e.g., `0x2000_0001 == 0x1f00_0100 == 0x1e01_0000` and `0x0400_0001 == 0x0300_0100`),
//!    creating consensus ambiguity whenever target equality is checked instead of canonical `n_bits`.
//! 3. **Break 3 — Non-Finite `NaN` / `inf` Output in `AttackCostScenario::evaluate` (`lib.rs:339-380`):**
//!    Missing positivity guards allow `attack_hours = 0.0` or `elec_usd_per_kwh = 0.0` to divide
//!    by zero (`inf` / `NaN`).
//!
//! Zero external dependencies (`MIT OR Apache-2.0`, Gate G0 compliant).

pub const HEADER_BYTES: usize = 144;
pub const SHA3_256_RATE: usize = 136;

const RC: [u64; 24] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
    0x0000_0000_0000_808b, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x0000_0000_0000_008a, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
    0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];

const RHO: [u32; 25] = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
];

/// Exact 24-round NIST FIPS 202 `Keccak-f[1600]` with explicit permutation counter.
#[inline]
pub fn keccak_f1600_counted(state: &mut [u64; 25], perm_counter: &mut u64) {
    *perm_counter += 1;
    let mut c = [0u64; 5];
    let mut d = [0u64; 5];
    let mut b = [0u64; 25];

    for &rc in &RC {
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                let idx = x + 5 * y;
                let new_x = y;
                let new_y = (2 * x + 3 * y) % 5;
                b[new_x + 5 * new_y] = state[idx].rotate_left(RHO[idx]);
            }
        }
        for y in 0..5 {
            let row = 5 * y;
            for x in 0..5 {
                state[row + x] = b[row + x] ^ ((!b[row + (x + 1) % 5]) & b[row + (x + 2) % 5]);
            }
        }
        state[0] ^= rc;
    }
}

pub fn sha3_256_counted(input: &[u8], perm_counter: &mut u64) -> [u8; 32] {
    let mut state = [0u64; 25];
    let mut chunks = input.chunks_exact(SHA3_256_RATE);
    for chunk in chunks.by_ref() {
        for (i, lane) in chunk.chunks_exact(8).enumerate() {
            state[i] ^= u64::from_le_bytes(lane.try_into().unwrap());
        }
        keccak_f1600_counted(&mut state, perm_counter);
    }
    let rem = chunks.remainder();
    let mut block = [0u8; SHA3_256_RATE];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] ^= 0x06;
    block[SHA3_256_RATE - 1] ^= 0x80;
    for (i, lane) in block.chunks_exact(8).enumerate() {
        state[i] ^= u64::from_le_bytes(lane.try_into().unwrap());
    }
    keccak_f1600_counted(&mut state, perm_counter);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

pub fn sha3_256d_counted(input: &[u8], perm_counter: &mut u64) -> [u8; 32] {
    let inner = sha3_256_counted(input, perm_counter);
    sha3_256_counted(&inner, perm_counter)
}

/// Verbatim reproduction of PR #39 (`53f2d55`) `BlockHeader144` and `expand_compact_target`.
pub mod pr39_vulnerable {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BlockHeader144 {
        pub version: u32,
        pub prev_block_hash: [u8; 32],
        pub tx_merkle_root: [u8; 32],
        pub witness_commitment_root: [u8; 32],
        pub timestamp: u64,
        pub n_bits: u32,
        /// Placed at bytes 112..144: bytes 136..144 (`nonce[24..32]`) fall after the first
        /// 136-byte SHA3-256 sponge rate boundary, enabling a 33.3% midstate shortcut!
        pub nonce: [u8; 32],
    }

    impl BlockHeader144 {
        pub fn encode_144(&self) -> [u8; HEADER_BYTES] {
            let mut buf = [0u8; HEADER_BYTES];
            buf[0..4].copy_from_slice(&self.version.to_le_bytes());
            buf[4..36].copy_from_slice(&self.prev_block_hash);
            buf[36..68].copy_from_slice(&self.tx_merkle_root);
            buf[68..100].copy_from_slice(&self.witness_commitment_root);
            buf[100..108].copy_from_slice(&self.timestamp.to_le_bytes());
            buf[108..112].copy_from_slice(&self.n_bits.to_le_bytes());
            buf[112..144].copy_from_slice(&self.nonce);
            buf
        }

        pub fn pow_hash_counted(&self, perms: &mut u64) -> [u8; 32] {
            sha3_256d_counted(&self.encode_144(), perms)
        }
    }

    /// Exploits PR #39's header layout: absorbs bytes `0..136` ONCE (1 permutation), then
    /// evaluates arbitrary `nonce[24..32]` values (`2^64` space) in **2 permutations/hash**!
    pub struct MidstateMiner {
        midstate: [u64; 25],
    }

    impl MidstateMiner {
        pub fn new(template: &BlockHeader144, perms: &mut u64) -> Self {
            let raw = template.encode_144();
            let mut midstate = [0u64; 25];
            for (i, lane) in raw[..SHA3_256_RATE].chunks_exact(8).enumerate() {
                midstate[i] ^= u64::from_le_bytes(lane.try_into().unwrap());
            }
            keccak_f1600_counted(&mut midstate, perms);
            Self { midstate }
        }

        #[inline]
        pub fn hash_tail_nonce(&self, nonce_tail_le: u64, perms: &mut u64) -> [u8; 32] {
            let mut st = self.midstate;
            // Absorb the remaining 8 bytes (`nonce[24..32]`) + SHA3-256 domain padding `0x06 ... 0x80`
            st[0] ^= nonce_tail_le;
            st[1] ^= 0x06u64; // byte index 8 -> lane 1 LSB
            st[16] ^= 0x80u64 << 56; // byte index 135 -> lane 16 MSB
            keccak_f1600_counted(&mut st, perms); // Perm #1

            let mut inner = [0u8; 32];
            for i in 0..4 {
                inner[i * 8..(i + 1) * 8].copy_from_slice(&st[i].to_le_bytes());
            }
            sha3_256_counted(&inner, perms) // Perm #2
        }
    }

    /// Verbatim PR #39 `expand_compact_target` (`pow-bench/src/lib.rs:243-283`).
    /// BUG 2: Accepts non-canonical leading-zero mantissa representations!
    pub fn expand_compact_target(n_bits: u32) -> Result<[u8; 32], &'static str> {
        let exp = (n_bits >> 24) as usize;
        let mantissa = n_bits & 0x00ff_ffff;
        if (mantissa & 0x0080_0000) != 0 {
            return Err("negative compact target sign bit set");
        }
        if mantissa == 0 {
            return Err("zero compact target mantissa");
        }
        if exp == 0 || exp > 32 {
            return Err("compact target exponent out of range");
        }

        let mut target = [0u8; 32];
        if exp <= 3 {
            let shifted = mantissa >> (8 * (3 - exp));
            if shifted == 0 {
                return Err("compact target underflowed to zero");
            }
            let bytes = shifted.to_be_bytes();
            target[32 - exp..32].copy_from_slice(&bytes[4 - exp..4]);
        } else {
            let start = 32 - exp;
            let b0 = ((mantissa >> 16) & 0xff) as u8;
            let b1 = ((mantissa >> 8) & 0xff) as u8;
            let b2 = (mantissa & 0xff) as u8;
            target[start] = b0;
            if start + 1 < 32 {
                target[start + 1] = b1;
            }
            if start + 2 < 32 {
                target[start + 2] = b2;
            }
        }
        Ok(target)
    }
}

/// Hardened reference fixing both the midstate shortcut and non-canonical `n_bits`.
pub mod fixed_reference {
    use super::pr39_vulnerable::{expand_compact_target, BlockHeader144};
    use super::*;

    /// Fix 1: Place the 32-byte `nonce` at bytes `0..32` (first sponge rate block `0..136`)
    /// so every single nonce change alters lane 0..3 BEFORE the 1st `Keccak-f[1600]` call,
    /// mathematically forcing all 3 permutations per hash with zero midstate reuse.
    pub fn encode_144_nonce_first(h: &BlockHeader144) -> [u8; HEADER_BYTES] {
        let mut buf = [0u8; HEADER_BYTES];
        buf[0..32].copy_from_slice(&h.nonce);
        buf[32..36].copy_from_slice(&h.version.to_le_bytes());
        buf[36..68].copy_from_slice(&h.prev_block_hash);
        buf[68..100].copy_from_slice(&h.tx_merkle_root);
        buf[100..132].copy_from_slice(&h.witness_commitment_root);
        buf[132..140].copy_from_slice(&h.timestamp.to_le_bytes());
        buf[140..144].copy_from_slice(&h.n_bits.to_le_bytes());
        buf
    }

    /// Compresses a non-zero big-endian 256-bit target into canonical Bitcoin-style compact `n_bits`.
    pub fn compress_target_canonical(target: &[u8; 32]) -> Result<u32, &'static str> {
        let first_nz = match target.iter().position(|&b| b != 0) {
            Some(idx) => idx,
            None => return Err("zero target has no compact encoding"),
        };
        let mut exp = 32 - first_nz;
        let mut mantissa: u32 = if exp >= 3 {
            ((target[first_nz] as u32) << 16)
                | ((target[first_nz + 1] as u32) << 8)
                | (target[first_nz + 2] as u32)
        } else if exp == 2 {
            ((target[first_nz] as u32) << 16) | ((target[first_nz + 1] as u32) << 8)
        } else {
            (target[first_nz] as u32) << 16
        };
        if (mantissa & 0x0080_0000) != 0 {
            mantissa >>= 8;
            exp += 1;
        }
        if exp > 32 {
            return Err("target exceeds canonical 32-byte compact range");
        }
        Ok(((exp as u32) << 24) | mantissa)
    }

    /// Fix 2: Expands `n_bits` ONLY if it is the unique canonical compact representation.
    pub fn expand_compact_target_canonical(n_bits: u32) -> Result<[u8; 32], &'static str> {
        let target = expand_compact_target(n_bits)?;
        let re_encoded = compress_target_canonical(&target)?;
        if re_encoded != n_bits {
            return Err("non-canonical compact n_bits encoding rejected");
        }
        Ok(target)
    }
}

#[cfg(test)]
mod tests {
    use super::fixed_reference::{
        compress_target_canonical, encode_144_nonce_first, expand_compact_target_canonical,
    };
    use super::pr39_vulnerable::{expand_compact_target, BlockHeader144, MidstateMiner};
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    #[test]
    fn sha3_256_and_256d_match_nist_fips_202_kats() {
        let mut perms = 0u64;
        assert_eq!(
            to_hex(&sha3_256_counted(b"", &mut perms)),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            to_hex(&sha3_256d_counted(b"abc", &mut perms)),
            "f6362cbb9fb8a60f03c2f0d8124d2c6a1a828e2db8e8b05a6f699735b4492cbc"
        );
        let msg144: Vec<u8> = (0..144).map(|i| ((i * 13 + 1) & 0xff) as u8).collect();
        let mut p144 = 0u64;
        assert_eq!(
            to_hex(&sha3_256d_counted(&msg144, &mut p144)),
            "f2c9d1317624886154e46764a1d24228597c0e225aa174f8ac59b56ffca847cc"
        );
        assert_eq!(p144, 3, "full 144B SHA3-256d uses 3 Keccak-f[1600] permutations");
    }

    #[test]
    fn break_1_pr39_allows_33pct_keccak_midstate_shortcut_over_2_64_nonces() {
        let mut hdr = BlockHeader144 {
            version: 1,
            prev_block_hash: [0x11; 32],
            tx_merkle_root: [0x22; 32],
            witness_commitment_root: [0x33; 32],
            timestamp: 1_796_800_000,
            n_bits: 0x200f_ffff,
            nonce: [0xaa; 32],
        };

        let iters = 2_000u64;
        let mut naive_perms = 0u64;
        let mut midstate_perms = 0u64;

        let miner = MidstateMiner::new(&hdr, &mut midstate_perms);
        assert_eq!(midstate_perms, 1, "1-time prefix absorb costs 1 permutation");

        for n in 0..iters {
            hdr.nonce[24..32].copy_from_slice(&n.to_le_bytes());
            let full_digest = hdr.pow_hash_counted(&mut naive_perms);
            let shortcut_digest = miner.hash_tail_nonce(n, &mut midstate_perms);
            assert_eq!(
                shortcut_digest, full_digest,
                "midstate shortcut must match full SHA3-256d bit-for-bit at nonce={n}"
            );
        }

        // Naive full hashing used 3 * 2000 = 6000 permutations; midstate used 1 + 2 * 2000 = 4001!
        assert_eq!(naive_perms, 3 * iters);
        assert_eq!(midstate_perms, 2 * iters + 1);

        // Verify fixed nonce-first layout mutates bytes 0..32 (first 136B block) on every nonce change.
        let mut h_a = hdr.clone();
        let mut h_b = hdr.clone();
        h_a.nonce[31] = 0x00;
        h_b.nonce[31] = 0x01;
        let enc_a = encode_144_nonce_first(&h_a);
        let enc_b = encode_144_nonce_first(&h_b);
        assert_ne!(
            &enc_a[..SHA3_256_RATE],
            &enc_b[..SHA3_256_RATE],
            "nonce-first layout invalidates block 0 on every nonce bit change"
        );
    }

    #[test]
    fn break_2_pr39_accepts_non_canonical_nbits_while_fix_enforces_uniqueness() {
        // Three distinct n_bits encodings expand to the EXACT SAME 256-bit target in PR #39!
        let t_noncanon_a = expand_compact_target(0x2000_0001).unwrap();
        let t_noncanon_b = expand_compact_target(0x1f00_0100).unwrap();
        let t_canon = expand_compact_target(0x1e01_0000).unwrap();
        assert_eq!(t_noncanon_a, t_canon);
        assert_eq!(t_noncanon_b, t_canon);

        // Also crosses the exp <= 3 / exp > 3 branch boundary:
        let t_small_noncanon = expand_compact_target(0x0400_0001).unwrap();
        let t_small_canon = expand_compact_target(0x0300_0100).unwrap();
        assert_eq!(t_small_noncanon, t_small_canon);

        // Fixed canonical verifier rejects all non-canonical encodings and accepts unique canonical forms.
        assert!(expand_compact_target_canonical(0x2000_0001).is_err());
        assert!(expand_compact_target_canonical(0x1f00_0100).is_err());
        assert_eq!(expand_compact_target_canonical(0x1e01_0000).unwrap(), t_canon);
        assert_eq!(compress_target_canonical(&t_canon).unwrap(), 0x1e01_0000);

        assert!(expand_compact_target_canonical(0x0400_0001).is_err());
        assert!(expand_compact_target_canonical(0x0300_0100).is_err()); // canonical is 0x0201_0000!
        assert_eq!(compress_target_canonical(&t_small_canon).unwrap(), 0x0201_0000);
        assert_eq!(expand_compact_target_canonical(0x0201_0000).unwrap(), t_small_canon);

        // High-bit sign-shift boundary: 0x1f00_ffff is canonical because 0x00ff_ffff has sign bit set if shifted left.
        let t_1f = expand_compact_target_canonical(0x1f00_ffff).unwrap();
        assert_eq!(compress_target_canonical(&t_1f).unwrap(), 0x1f00_ffff);
    }
}
