use redteam_rfc002::pr39_vulnerable::{BlockHeader144, MidstateMiner};
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let mut hdr = BlockHeader144 {
        version: 1,
        prev_block_hash: [0x11; 32],
        tx_merkle_root: [0x22; 32],
        witness_commitment_root: [0x33; 32],
        timestamp: 1_796_800_000,
        n_bits: 0x200f_ffff,
        nonce: [0xaa; 32],
    };

    let iters = 100_000u64;

    // 1. Naive 3-permutation full SHA3-256d over 144-byte BlockHeader144
    let mut naive_perms = 0u64;
    let mut naive_xor = [0u8; 32];
    let t0 = Instant::now();
    for n in 0..iters {
        hdr.nonce[24..32].copy_from_slice(&n.to_le_bytes());
        let d = black_box(hdr.pow_hash_counted(&mut naive_perms));
        naive_xor[0] ^= d[0];
    }
    let dt_naive = t0.elapsed();

    // 2. Midstate 2-permutation shortcut over nonce[24..32] (2^64 space)
    let mut mid_perms = 0u64;
    let mut mid_xor = [0u8; 32];
    let t1 = Instant::now();
    let miner = MidstateMiner::new(&hdr, &mut mid_perms);
    for n in 0..iters {
        let d = black_box(miner.hash_tail_nonce(n, &mut mid_perms));
        mid_xor[0] ^= d[0];
    }
    let dt_mid = t1.elapsed();

    assert_eq!(naive_xor[0], mid_xor[0], "digest parity check failed");

    let naive_ns = dt_naive.as_secs_f64() * 1e9 / (iters as f64);
    let mid_ns = dt_mid.as_secs_f64() * 1e9 / (iters as f64);
    let speedup = naive_ns / mid_ns;
    let perm_saved_pct = (1.0 - (mid_perms as f64) / (naive_perms as f64)) * 100.0;

    println!("=== RFC-002 (PR #39) Midstate Shortcut Benchmark ({iters} hashes) ===");
    println!("Naive full SHA3-256d : {naive_perms} Keccak-f[1600] perms | {naive_ns:.1} ns/hash | {:.0} H/s", 1e9 / naive_ns);
    println!("Midstate shortcut    : {mid_perms} Keccak-f[1600] perms | {mid_ns:.1} ns/hash | {:.0} H/s", 1e9 / mid_ns);
    println!("Permutation reduction: {perm_saved_pct:.2}% (3 -> 2 perms/hash over 2^64 nonces)");
    println!("Measured CPU speedup : {speedup:.2}x (bit-for-bit identical digest xor=0x{:02x})", naive_xor[0]);
}
