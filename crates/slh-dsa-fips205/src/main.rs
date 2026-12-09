//! Reproducible commodity CPU benchmark runner for NIST FIPS 205 `SLH-DSA-SHA2-128s`
//! and canonical RFC-003 L1 spend templates.
//!
//! Run with:
//!   `cargo run --release --locked -p slh-dsa-fips205`

use std::hint::black_box;
use std::time::Instant;

use slh_dsa_fips205::alloc_tracker::PeakAlloc;
use slh_dsa_fips205::fips205::{
    slh_keygen, slh_sign, slh_verify, A, D, H, HP, K, LG_W, M, N, PK_BYTES, SIG_BYTES, SK_BYTES,
};
use slh_dsa_fips205::templates::{
    pubkey_hash, sighash_v1, verify_transaction, InputWitness, MultisigSignerWitness, OutPoint,
    SpendTemplate, SpentUtxo, TxCore, TxInputCore, TxOutput, TxWitness, BRANCH_HTLC_TIMEOUT_MULTISIG,
    BRANCH_P2PQH, L1_SLH_DSA_CONTEXT,
};

#[global_allocator]
static ALLOC: PeakAlloc = PeakAlloc;

fn measure_verify_peak<F: FnMut() -> bool>(mut f: F) -> usize {
    let baseline = PeakAlloc::current_bytes();
    PeakAlloc::reset_peak();
    let ok = black_box(f());
    assert!(ok, "verification must succeed during benchmark");
    PeakAlloc::delta_peak_bytes(baseline)
}

fn main() {
    let sk_seed = [0x11u8; 16];
    let sk_prf = [0x22u8; 16];
    let pk_seed = [0x33u8; 16];
    let msg = b"RFC-003 canonical FIPS-205 SLH-DSA-SHA2-128s L1 sighash benchmark payload";

    // 1. Keygen benchmark (average of 5 runs).
    let keygen_iters = 5usize;
    let t_kg = Instant::now();
    let mut last_kp = None;
    for i in 0..keygen_iters {
        let mut s = sk_seed;
        s[0] = s[0].wrapping_add(i as u8);
        last_kp = Some(black_box(slh_keygen(s, sk_prf, pk_seed)));
    }
    let keygen_ms = (t_kg.elapsed().as_secs_f64() * 1_000.0) / keygen_iters as f64;
    let (sk, pk) = last_kp.expect("at least 1 keygen iteration");

    // 2. Deterministic pure-mode signing benchmark (average of 3 runs).
    let sign_iters = 3usize;
    let warmup_sig = slh_sign(msg, L1_SLH_DSA_CONTEXT, &sk).expect("sign must succeed");
    assert!(slh_verify(msg, &warmup_sig, L1_SLH_DSA_CONTEXT, &pk));

    let t_sign = Instant::now();
    for _ in 0..sign_iters {
        let s = slh_sign(black_box(msg), L1_SLH_DSA_CONTEXT, &sk).expect("sign");
        black_box(s);
    }
    let sign_ms = (t_sign.elapsed().as_secs_f64() * 1_000.0) / sign_iters as f64;

    // 3. Exact peak verify heap + pure-mode verification benchmark (200 iterations).
    let peak_verify_heap_bytes =
        measure_verify_peak(|| slh_verify(msg, &warmup_sig, L1_SLH_DSA_CONTEXT, &pk));

    let verify_iters = 200usize;
    let t_ver = Instant::now();
    for _ in 0..verify_iters {
        assert!(black_box(slh_verify(
            black_box(msg),
            black_box(&warmup_sig),
            L1_SLH_DSA_CONTEXT,
            black_box(&pk)
        )));
    }
    let verify_ms = (t_ver.elapsed().as_secs_f64() * 1_000.0) / verify_iters as f64;

    // 4. End-to-end L1 template verification benchmarks (P2PQH and 2-of-3 HTLC timeout multisig).
    let (sk2, pk2) = slh_keygen([0x44u8; 16], [0x55u8; 16], [0x66u8; 16]);
    let (_, pk3) = slh_keygen([0x77u8; 16], [0x88u8; 16], [0x99u8; 16]);

    let p2pqh_tpl = SpendTemplate::P2Pqh {
        pubkey_hash: pubkey_hash(&pk),
    };
    let outpoint = OutPoint {
        txid: [0xABu8; 32],
        vout: 0,
    };
    let utxo_p2pqh = SpentUtxo::new(outpoint, 50_000_000, 100, p2pqh_tpl).expect("valid utxo");
    let tx_p2pqh = TxCore {
        version: 1,
        lock_time: 105,
        inputs: vec![TxInputCore {
            prevout: outpoint,
            sequence: 0,
        }],
        outputs: vec![TxOutput {
            amount_atoms: 49_990_000,
            template_hash: utxo_p2pqh.template_hash,
        }],
    };
    let p2pqh_digest = sighash_v1(
        &tx_p2pqh.txid(),
        0,
        &outpoint,
        utxo_p2pqh.amount_atoms,
        &utxo_p2pqh.template_hash,
        BRANCH_P2PQH,
        None,
    );
    let p2pqh_sig = slh_sign(&p2pqh_digest, L1_SLH_DSA_CONTEXT, &sk)
        .expect("p2pqh sign")
        .to_vec();
    let p2pqh_wit = TxWitness {
        input_witnesses: vec![InputWitness::P2Pqh {
            pubkey: pk,
            signature: p2pqh_sig,
        }],
    };

    let tpl_iters = 50usize;
    let t_p2pqh = Instant::now();
    for _ in 0..tpl_iters {
        assert!(verify_transaction(&tx_p2pqh, &p2pqh_wit, &[utxo_p2pqh.clone()], 110, 0).is_ok());
    }
    let p2pqh_verify_ms = (t_p2pqh.elapsed().as_secs_f64() * 1_000.0) / tpl_iters as f64;

    let htlc_tpl = SpendTemplate::HtlcOrMultisig {
        hash_lock: [0xCDu8; 32],
        receiver_pubkey_hash: pubkey_hash(&pk3),
        timeout_height: 200,
        threshold_k: 2,
        fallback_pubkey_hashes: vec![pubkey_hash(&pk), pubkey_hash(&pk2), pubkey_hash(&pk3)],
    };
    let utxo_htlc = SpentUtxo::new(outpoint, 50_000_000, 100, htlc_tpl).expect("valid htlc");
    let tx_htlc = TxCore {
        version: 1,
        lock_time: 200,
        inputs: vec![TxInputCore {
            prevout: outpoint,
            sequence: 0,
        }],
        outputs: vec![TxOutput {
            amount_atoms: 49_990_000,
            template_hash: utxo_htlc.template_hash,
        }],
    };
    let tx_htlc_id = tx_htlc.txid();
    let ms_d0 = sighash_v1(
        &tx_htlc_id,
        0,
        &outpoint,
        utxo_htlc.amount_atoms,
        &utxo_htlc.template_hash,
        BRANCH_HTLC_TIMEOUT_MULTISIG,
        Some(0),
    );
    let ms_d1 = sighash_v1(
        &tx_htlc_id,
        0,
        &outpoint,
        utxo_htlc.amount_atoms,
        &utxo_htlc.template_hash,
        BRANCH_HTLC_TIMEOUT_MULTISIG,
        Some(1),
    );
    let ms_sig0 = slh_sign(&ms_d0, L1_SLH_DSA_CONTEXT, &sk)
        .expect("ms0")
        .to_vec();
    let ms_sig1 = slh_sign(&ms_d1, L1_SLH_DSA_CONTEXT, &sk2)
        .expect("ms1")
        .to_vec();
    let htlc_wit = TxWitness {
        input_witnesses: vec![InputWitness::HtlcTimeoutMultisig {
            signers: vec![
                MultisigSignerWitness {
                    signer_index: 0,
                    pubkey: pk,
                    signature: ms_sig0,
                },
                MultisigSignerWitness {
                    signer_index: 1,
                    pubkey: pk2,
                    signature: ms_sig1,
                },
            ],
        }],
    };

    let t_ms = Instant::now();
    for _ in 0..tpl_iters {
        assert!(verify_transaction(&tx_htlc, &htlc_wit, &[utxo_htlc.clone()], 205, 0).is_ok());
    }
    let multisig_2of3_verify_ms = (t_ms.elapsed().as_secs_f64() * 1_000.0) / tpl_iters as f64;

    println!("# NIST FIPS 205 `SLH-DSA-SHA2-128s` Single-Core Benchmark (`crates/slh-dsa-fips205`)");
    println!();
    println!(
        "Parameters (FIPS 205 Table 2): `n={N}, h={H}, d={D}, h'={HP}, a={A}, k={K}, lg_w={LG_W}, m={M}` | `PK={PK_BYTES} B`, `SK={SK_BYTES} B`, `SIG={SIG_BYTES} B`"
    );
    println!(
        "Host: `{}/{}` | Pure scalar Rust SHA-256 (zero external deps, precomputed `PK.seed` midstate)",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    println!();
    println!("## 1. Core Primitive & Template Latency (Single-Core)");
    println!();
    println!("| Operation | Size (B) | Latency (ms) | Peak Verify Heap (B) | Iterations |");
    println!("| --- | ---: | ---: | ---: | ---: |");
    println!("| `slh_keygen` | PK {PK_BYTES} / SK {SK_BYTES} | {keygen_ms:.2} | - | {keygen_iters} |");
    println!("| `slh_sign` (deterministic pure) | {SIG_BYTES} | {sign_ms:.2} | - | {sign_iters} |");
    println!(
        "| `slh_verify` (pure mode) | {SIG_BYTES} | {verify_ms:.3} | {peak_verify_heap_bytes} | {verify_iters} |"
    );
    println!("| `P2PQH` full tx verify (1-in/1-out) | {SIG_BYTES} | {p2pqh_verify_ms:.3} | - | {tpl_iters} |");
    println!(
        "| `HTLC_OR_MULTISIG` 2-of-3 timeout verify | {} | {multisig_2of3_verify_ms:.3} | - | {tpl_iters} |",
        SIG_BYTES * 2
    );

    println!();
    println!("## 2. Block-Level Raw Witness & Parallel Verification Budget (600 s Block Interval)");
    println!();
    println!("| Inputs / Block | Raw Sig Witness (MB) | 1-Core Verify (s) | 4-Core Verify (s) | 8-Core Verify (s) | Raw L1 Inputs/s |");
    println!("| ---: | ---: | ---: | ---: | ---: | ---: |");
    for &n_inputs in &[500usize, 1_000, 2_000] {
        let raw_mb = (n_inputs * (SIG_BYTES + PK_BYTES)) as f64 / (1024.0 * 1024.0);
        let t1 = (verify_ms * n_inputs as f64) / 1_000.0;
        let t4 = t1 / 4.0;
        let t8 = t1 / 8.0;
        let tps = n_inputs as f64 / 600.0;
        println!(
            "| {n_inputs} | {raw_mb:.2} | {t1:.3} | {t4:.3} | {t8:.3} | {tps:.2} |"
        );
    }

    // 5. Phase-2 Optional Witness-Only STARK Aggregation (lean/mersenne31) Breakeven Model.
    // Conservative FRI-over-Mersenne31 witness proof assumptions: ~128 KiB proof, ~35 ms single-core verify.
    let stark_proof_bytes = 131_072usize;
    let stark_verify_ms = 35.0f64;
    let bw_breakeven_inputs = stark_proof_bytes.div_ceil(SIG_BYTES + PK_BYTES);
    let cpu_breakeven_inputs = (stark_verify_ms / verify_ms).ceil() as usize;

    println!();
    println!("## 3. Phase-2 Optional Witness-Only Mersenne31 STARK Breakeven Model");
    println!();
    println!(
        "Model baseline: optional witness-only FRI STARK proof = `128 KiB` (`{stark_proof_bytes} B`), commodity 1-core STARK verify = `{stark_verify_ms:.1} ms`."
    );
    println!(
        "- **Bandwidth breakeven:** `N >= {bw_breakeven_inputs}` inputs/block (`{bw_breakeven_inputs} * {} B > {stark_proof_bytes} B`)",
        SIG_BYTES + PK_BYTES
    );
    println!(
        "- **1-core CPU verify breakeven:** `N >= {cpu_breakeven_inputs}` inputs/block (`{cpu_breakeven_inputs} * {verify_ms:.3} ms >= {stark_verify_ms:.1} ms`)"
    );
    println!();
    println!("| Inputs (`N`) | Raw Witness (KiB) | STARK Proof (KiB) | Bandwidth Ratio | Raw 1-Core Verify (ms) | STARK 1-Core Verify (ms) | Verify Speedup |");
    println!("| ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
    for &n_in in &[10usize, 20, 50, 100, 500, 1_000, 2_000] {
        let raw_kib = (n_in * (SIG_BYTES + PK_BYTES)) as f64 / 1024.0;
        let stark_kib = stark_proof_bytes as f64 / 1024.0;
        let bw_ratio = raw_kib / stark_kib;
        let raw_ms = verify_ms * n_in as f64;
        let speedup = raw_ms / stark_verify_ms;
        println!(
            "| {n_in} | {raw_kib:.1} | {stark_kib:.1} | {bw_ratio:.2}x | {raw_ms:.1} | {stark_verify_ms:.1} | {speedup:.2}x |"
        );
    }

    println!();
    println!("## JSON Summary");
    println!("```json");
    println!("{{");
    println!("  \"crate\": \"slh-dsa-fips205\",");
    println!("  \"parameter_set\": \"SLH-DSA-SHA2-128s\",");
    println!("  \"standard\": \"NIST FIPS 205 (2024)\",");
    println!("  \"arch\": \"{}\",", std::env::consts::ARCH);
    println!("  \"os\": \"{}\",", std::env::consts::OS);
    println!("  \"pk_bytes\": {PK_BYTES},");
    println!("  \"sk_bytes\": {SK_BYTES},");
    println!("  \"sig_bytes\": {SIG_BYTES},");
    println!("  \"keygen_ms\": {keygen_ms:.3},");
    println!("  \"sign_ms\": {sign_ms:.3},");
    println!("  \"verify_ms\": {verify_ms:.4},");
    println!("  \"peak_verify_heap_bytes\": {peak_verify_heap_bytes},");
    println!("  \"p2pqh_verify_ms\": {p2pqh_verify_ms:.4},");
    println!("  \"multisig_2of3_verify_ms\": {multisig_2of3_verify_ms:.4},");
    println!("  \"stark_bw_breakeven_inputs\": {bw_breakeven_inputs},");
    println!("  \"stark_cpu_breakeven_inputs\": {cpu_breakeven_inputs}");
    println!("}}");
    println!("```");
}
