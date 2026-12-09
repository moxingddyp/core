//! Deterministic security regression suite for canonical RFC-003 L1 spend templates.
//!
//! Exercises real NIST FIPS 205 `SLH-DSA-SHA2-128s` signatures across all four fixed templates
//! and verifies immunity against:
//! - Multisig tuple replay, non-monotonic signer indices, duplicate template pubkeys, and
//!   out-of-range thresholds (1 <= k <= n <= 15).
//! - HTLC missing branch authentication and cross-branch signature replay (0x10 vs 0x20).
//! - CSV relative timelock zero-value, off-by-one boundary, and `u64` addition overflow.
//! - Segregated-witness malleability, intra-tx duplicate OutPoints, and transparent supply inflation.

use slh_dsa_fips205::fips205::{slh_sign, PublicKey, SecretKey, SIG_BYTES};
use slh_dsa_fips205::sha256::sha256;
use slh_dsa_fips205::templates::{
    pubkey_hash, sighash_v1, verify_transaction, verify_transparent_conservation, InputWitness,
    MultisigSignerWitness, OutPoint, SpendTemplate, SpentUtxo, TemplateError, TxCore, TxInputCore,
    TxOutput, TxWitness, BRANCH_HTLC_HASHLOCK, BRANCH_HTLC_TIMEOUT_MULTISIG, BRANCH_P2PQH,
    BRANCH_P2PQH_CLTV, BRANCH_P2PQH_CSV, L1_SLH_DSA_CONTEXT, MAX_SUPPLY_ATOMS,
};

// Official NIST ACVP SLH-DSA-keyGen-FIPS205 tcId=1, 2, 3 secret keys (64 bytes each).
const ACVP_SK1_HEX: &str = "1010A04FBDBBE331EF54E52B4E58BCB00A7334AC5998AF386CD155D989D6246C50DB57E8F03F02B7C670E4611F07C8CF3C91E93CD3E8586312337465D64B2056";
const ACVP_SK2_HEX: &str = "B7B737F12B3126A62C1AB73D2CA01ADEC2167A2459932E6FF8F10367F8467F469F564C6AB55A5F663F8BC049666EFC896B21ACB2ABF1D74E993FC76E06DB1962";
const ACVP_SK3_HEX: &str = "B5115CE989668E700771AB7FE5B8F3E1AC448A60890EBB7A2335FB38DB696E178096548A91C3A0F686BA9ACFBC0D06A81F878F269B0687BE4FA53264A8556C85";

fn decode_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn load_keypair(hex: &str) -> (SecretKey, PublicKey) {
    let sk = SecretKey::from_bytes(&decode_hex(hex)).expect("valid ACVP sk");
    let pk = sk.public_key();
    (sk, pk)
}

fn sample_outpoint(tag: u8, vout: u32) -> OutPoint {
    OutPoint {
        txid: [tag; 32],
        vout,
    }
}

#[test]
fn p2pqh_happy_path_segwit_non_malleability_and_sighash_binding() {
    let (sk1, pk1) = load_keypair(ACVP_SK1_HEX);
    let (_, pk2) = load_keypair(ACVP_SK2_HEX);

    let tpl = SpendTemplate::P2Pqh {
        pubkey_hash: pubkey_hash(&pk1),
    };
    let outpoint = sample_outpoint(0x11, 0);
    let utxo = SpentUtxo::new(outpoint, 100_000_000, 10, tpl).expect("valid utxo");

    let tx_core = TxCore {
        version: 1,
        lock_time: 12,
        inputs: vec![TxInputCore {
            prevout: outpoint,
            sequence: 0,
        }],
        outputs: vec![TxOutput {
            amount_atoms: 99_990_000,
            template_hash: SpendTemplate::P2Pqh {
                pubkey_hash: pubkey_hash(&pk2),
            }
            .template_hash(),
        }],
    };
    let txid = tx_core.txid();
    let digest = sighash_v1(
        &txid,
        0,
        &outpoint,
        utxo.amount_atoms,
        &utxo.template_hash,
        BRANCH_P2PQH,
        None,
    );
    let sig = slh_sign(&digest, L1_SLH_DSA_CONTEXT, &sk1)
        .expect("sign")
        .to_vec();

    let witness = TxWitness {
        input_witnesses: vec![InputWitness::P2Pqh {
            pubkey: pk1,
            signature: sig.clone(),
        }],
    };

    let summary = verify_transaction(&tx_core, &witness, &[utxo.clone()], 15, 0)
        .expect("valid P2PQH spend must succeed");
    assert_eq!(summary.fee_atoms, 10_000);

    // Segregated witness invariant: mutating witness changes wtxid while txid stays invariant.
    let mut mutated_sig = sig.clone();
    mutated_sig[0] ^= 0x01;
    let mutated_witness = TxWitness {
        input_witnesses: vec![InputWitness::P2Pqh {
            pubkey: pk1,
            signature: mutated_sig,
        }],
    };
    assert_eq!(tx_core.txid(), txid);
    assert_ne!(witness.wtxid(&tx_core), mutated_witness.wtxid(&tx_core));
    assert_eq!(
        verify_transaction(&tx_core, &mutated_witness, &[utxo.clone()], 15, 0),
        Err(TemplateError::InvalidSignature)
    );

    // Malformed signature lengths rejected cleanly without panic.
    let short_wit = TxWitness {
        input_witnesses: vec![InputWitness::P2Pqh {
            pubkey: pk1,
            signature: sig[..SIG_BYTES - 1].to_vec(),
        }],
    };
    assert_eq!(
        verify_transaction(&tx_core, &short_wit, &[utxo.clone()], 15, 0),
        Err(TemplateError::InvalidSignatureLength)
    );

    // Spent amount binding: changing UTXO amount invalidates the signature.
    let mut wrong_amt_utxo = utxo;
    wrong_amt_utxo.amount_atoms += 1;
    assert_eq!(
        verify_transaction(&tx_core, &witness, &[wrong_amt_utxo], 15, 0),
        Err(TemplateError::InvalidSignature)
    );
}

#[test]
fn cltv_enforces_absolute_height_and_tx_locktime() {
    let (sk1, pk1) = load_keypair(ACVP_SK1_HEX);
    let outpoint = sample_outpoint(0x22, 1);
    let tpl = SpendTemplate::P2PqhCltv {
        pubkey_hash: pubkey_hash(&pk1),
        unlock_height: 500,
    };
    let utxo = SpentUtxo::new(outpoint, 50_000, 100, tpl).expect("valid cltv");

    let tx_core = TxCore {
        version: 1,
        lock_time: 500,
        inputs: vec![TxInputCore {
            prevout: outpoint,
            sequence: 0,
        }],
        outputs: vec![TxOutput {
            amount_atoms: 49_000,
            template_hash: utxo.template_hash,
        }],
    };
    let digest = sighash_v1(
        &tx_core.txid(),
        0,
        &outpoint,
        utxo.amount_atoms,
        &utxo.template_hash,
        BRANCH_P2PQH_CLTV,
        None,
    );
    let sig = slh_sign(&digest, L1_SLH_DSA_CONTEXT, &sk1)
        .expect("sign")
        .to_vec();
    let witness = TxWitness {
        input_witnesses: vec![InputWitness::P2PqhCltv {
            pubkey: pk1,
            signature: sig.clone(),
        }],
    };

    // Early block height rejected.
    assert_eq!(
        verify_transaction(&tx_core, &witness, &[utxo.clone()], 499, 0),
        Err(TemplateError::TimelockNotSatisfied)
    );
    // Exact boundary accepted.
    assert!(verify_transaction(&tx_core, &witness, &[utxo.clone()], 500, 0).is_ok());

    // Tx with lock_time < unlock_height rejected even when spend_height >= unlock_height.
    let mut bad_lock_tx = tx_core;
    bad_lock_tx.lock_time = 499;
    assert_eq!(
        verify_transaction(&bad_lock_tx, &witness, &[utxo], 600, 0),
        Err(TemplateError::TimelockNotSatisfied)
    );
}

#[test]
fn csv_enforces_positive_relative_blocks_boundary_and_checked_overflow() {
    let (sk1, pk1) = load_keypair(ACVP_SK1_HEX);
    let outpoint = sample_outpoint(0x33, 0);

    // Vulnerability #3a: relative_blocks == 0 is unconditionally invalid.
    let zero_csv = SpendTemplate::P2PqhCsv {
        pubkey_hash: pubkey_hash(&pk1),
        relative_blocks: 0,
    };
    assert_eq!(zero_csv.validate(), Err(TemplateError::InvalidRelativeTimelock));
    assert_eq!(
        SpentUtxo::new(outpoint, 50_000, 100, zero_csv.clone()),
        Err(TemplateError::InvalidRelativeTimelock)
    );

    // Even if a caller bypasses SpentUtxo::new directly, verify_transaction rejects relative_blocks == 0.
    let bypassed_zero_utxo = SpentUtxo {
        outpoint,
        amount_atoms: 50_000,
        confirm_height: 100,
        template_hash: zero_csv.template_hash(),
        template: zero_csv,
    };
    let dummy_tx = TxCore {
        version: 1,
        lock_time: 100,
        inputs: vec![TxInputCore {
            prevout: outpoint,
            sequence: 1,
        }],
        outputs: vec![TxOutput {
            amount_atoms: 49_000,
            template_hash: [0u8; 32],
        }],
    };
    let dummy_wit = TxWitness {
        input_witnesses: vec![InputWitness::P2PqhCsv {
            pubkey: pk1,
            signature: vec![0u8; SIG_BYTES],
        }],
    };
    assert_eq!(
        verify_transaction(&dummy_tx, &dummy_wit, &[bypassed_zero_utxo], 200, 0),
        Err(TemplateError::InvalidRelativeTimelock)
    );

    // Vulnerability #3b: checked_add overflow when confirm_height + relative_blocks > u64::MAX.
    let overflow_tpl = SpendTemplate::P2PqhCsv {
        pubkey_hash: pubkey_hash(&pk1),
        relative_blocks: 10,
    };
    let overflow_utxo =
        SpentUtxo::new(outpoint, 50_000, u64::MAX - 5, overflow_tpl).expect("template valid");
    let overflow_tx = TxCore {
        version: 1,
        lock_time: u64::MAX,
        inputs: vec![TxInputCore {
            prevout: outpoint,
            sequence: 10,
        }],
        outputs: vec![TxOutput {
            amount_atoms: 49_000,
            template_hash: overflow_utxo.template_hash,
        }],
    };
    assert_eq!(
        verify_transaction(&overflow_tx, &dummy_wit, &[overflow_utxo], u64::MAX, 0),
        Err(TemplateError::TimelockOverflow)
    );

    // Valid CSV spend: confirm_height = 100, relative_blocks = 144 -> unlocks at 244.
    let csv_tpl = SpendTemplate::P2PqhCsv {
        pubkey_hash: pubkey_hash(&pk1),
        relative_blocks: 144,
    };
    let utxo = SpentUtxo::new(outpoint, 50_000, 100, csv_tpl).expect("valid csv");
    let tx_core = TxCore {
        version: 1,
        lock_time: 244,
        inputs: vec![TxInputCore {
            prevout: outpoint,
            sequence: 144,
        }],
        outputs: vec![TxOutput {
            amount_atoms: 49_000,
            template_hash: utxo.template_hash,
        }],
    };
    let digest = sighash_v1(
        &tx_core.txid(),
        0,
        &outpoint,
        utxo.amount_atoms,
        &utxo.template_hash,
        BRANCH_P2PQH_CSV,
        None,
    );
    let sig = slh_sign(&digest, L1_SLH_DSA_CONTEXT, &sk1)
        .expect("sign")
        .to_vec();
    let witness = TxWitness {
        input_witnesses: vec![InputWitness::P2PqhCsv {
            pubkey: pk1,
            signature: sig,
        }],
    };

    // Off-by-one early height (243 < 244) rejected.
    assert_eq!(
        verify_transaction(&tx_core, &witness, &[utxo.clone()], 243, 0),
        Err(TemplateError::TimelockNotSatisfied)
    );
    // Exact boundary (244 >= 100 + 144) accepted.
    assert!(verify_transaction(&tx_core, &witness, &[utxo.clone()], 244, 0).is_ok());

    // Sequence < relative_blocks rejected.
    let mut low_seq_tx = tx_core;
    low_seq_tx.inputs[0].sequence = 143;
    assert_eq!(
        verify_transaction(&low_seq_tx, &witness, &[utxo], 300, 0),
        Err(TemplateError::TimelockNotSatisfied)
    );
}

#[test]
fn htlc_multisig_prevents_replay_duplicate_keys_and_non_monotonic_indices() {
    let (sk1, pk1) = load_keypair(ACVP_SK1_HEX);
    let (sk2, pk2) = load_keypair(ACVP_SK2_HEX);
    let (_, pk3) = load_keypair(ACVP_SK3_HEX);
    let outpoint = sample_outpoint(0x44, 0);

    let pkh1 = pubkey_hash(&pk1);
    let pkh2 = pubkey_hash(&pk2);
    let pkh3 = pubkey_hash(&pk3);

    // Reject duplicate pubkey hashes inside template itself.
    let dup_tpl = SpendTemplate::HtlcOrMultisig {
        hash_lock: [0x99u8; 32],
        receiver_pubkey_hash: pkh3,
        timeout_height: 300,
        threshold_k: 2,
        fallback_pubkey_hashes: vec![pkh1, pkh1, pkh2],
    };
    assert_eq!(
        dup_tpl.validate(),
        Err(TemplateError::DuplicateMultisigPubkeyHash)
    );

    // Reject invalid thresholds: k = 0, k > n, n = 0, n = 16 > 15.
    assert_eq!(
        SpendTemplate::HtlcOrMultisig {
            hash_lock: [0x99u8; 32],
            receiver_pubkey_hash: pkh3,
            timeout_height: 300,
            threshold_k: 0,
            fallback_pubkey_hashes: vec![pkh1],
        }
        .validate(),
        Err(TemplateError::InvalidMultisigThreshold)
    );
    assert_eq!(
        SpendTemplate::HtlcOrMultisig {
            hash_lock: [0x99u8; 32],
            receiver_pubkey_hash: pkh3,
            timeout_height: 300,
            threshold_k: 3,
            fallback_pubkey_hashes: vec![pkh1, pkh2],
        }
        .validate(),
        Err(TemplateError::InvalidMultisigThreshold)
    );
    assert_eq!(
        SpendTemplate::HtlcOrMultisig {
            hash_lock: [0x99u8; 32],
            receiver_pubkey_hash: pkh3,
            timeout_height: 300,
            threshold_k: 1,
            fallback_pubkey_hashes: (0u8..16).map(|b| [b; 32]).collect(),
        }
        .validate(),
        Err(TemplateError::InvalidMultisigThreshold)
    );

    // Valid 2-of-3 HTLC_OR_MULTISIG template.
    let tpl = SpendTemplate::HtlcOrMultisig {
        hash_lock: [0xAAu8; 32],
        receiver_pubkey_hash: pkh3,
        timeout_height: 300,
        threshold_k: 2,
        fallback_pubkey_hashes: vec![pkh1, pkh2, pkh3],
    };
    let utxo = SpentUtxo::new(outpoint, 80_000, 100, tpl).expect("valid 2-of-3");
    let tx_core = TxCore {
        version: 1,
        lock_time: 300,
        inputs: vec![TxInputCore {
            prevout: outpoint,
            sequence: 0,
        }],
        outputs: vec![TxOutput {
            amount_atoms: 79_000,
            template_hash: utxo.template_hash,
        }],
    };
    let txid = tx_core.txid();

    let d0 = sighash_v1(
        &txid,
        0,
        &outpoint,
        utxo.amount_atoms,
        &utxo.template_hash,
        BRANCH_HTLC_TIMEOUT_MULTISIG,
        Some(0),
    );
    let d1 = sighash_v1(
        &txid,
        0,
        &outpoint,
        utxo.amount_atoms,
        &utxo.template_hash,
        BRANCH_HTLC_TIMEOUT_MULTISIG,
        Some(1),
    );
    assert_ne!(d0, d1, "signer_index must domain-separate multisig sighashes");

    let sig0 = slh_sign(&d0, L1_SLH_DSA_CONTEXT, &sk1)
        .expect("sig0")
        .to_vec();
    let sig1 = slh_sign(&d1, L1_SLH_DSA_CONTEXT, &sk2)
        .expect("sig1")
        .to_vec();

    // Legitimate monotonic 2-of-3 spend succeeds at spend_height >= 300.
    let valid_wit = TxWitness {
        input_witnesses: vec![InputWitness::HtlcTimeoutMultisig {
            signers: vec![
                MultisigSignerWitness {
                    signer_index: 0,
                    pubkey: pk1,
                    signature: sig0.clone(),
                },
                MultisigSignerWitness {
                    signer_index: 1,
                    pubkey: pk2,
                    signature: sig1.clone(),
                },
            ],
        }],
    };
    assert!(verify_transaction(&tx_core, &valid_wit, &[utxo.clone()], 300, 0).is_ok());

    // Early spend before timeout_height rejected.
    assert_eq!(
        verify_transaction(&tx_core, &valid_wit, &[utxo.clone()], 299, 0),
        Err(TemplateError::TimelockNotSatisfied)
    );

    // Vulnerability #1a (PR #44 CRITICAL): Replaying signer 0 twice to forge 2-of-3 is REJECTED.
    let replay_2of3 = TxWitness {
        input_witnesses: vec![InputWitness::HtlcTimeoutMultisig {
            signers: vec![
                MultisigSignerWitness {
                    signer_index: 0,
                    pubkey: pk1,
                    signature: sig0.clone(),
                },
                MultisigSignerWitness {
                    signer_index: 0,
                    pubkey: pk1,
                    signature: sig0.clone(),
                },
            ],
        }],
    };
    assert_eq!(
        verify_transaction(&tx_core, &replay_2of3, &[utxo.clone()], 305, 0),
        Err(TemplateError::NonMonotonicSignerIndex)
    );

    // Vulnerability #1b (PR #44 CRITICAL): Replaying signer 0 fifteen times to forge 15-of-15 is REJECTED.
    let mut keys_15: Vec<[u8; 32]> = vec![pkh1];
    for b in 1u8..15 {
        keys_15.push([b; 32]);
    }
    let tpl_15 = SpendTemplate::HtlcOrMultisig {
        hash_lock: [0xBBu8; 32],
        receiver_pubkey_hash: pkh3,
        timeout_height: 300,
        threshold_k: 15,
        fallback_pubkey_hashes: keys_15,
    };
    let utxo_15 = SpentUtxo::new(outpoint, 80_000, 100, tpl_15).expect("valid 15-of-15");
    let replay_15of15 = TxWitness {
        input_witnesses: vec![InputWitness::HtlcTimeoutMultisig {
            signers: (0..15)
                .map(|_| MultisigSignerWitness {
                    signer_index: 0,
                    pubkey: pk1,
                    signature: sig0.clone(),
                })
                .collect(),
        }],
    };
    assert_eq!(
        verify_transaction(&tx_core, &replay_15of15, &[utxo_15], 305, 0),
        Err(TemplateError::NonMonotonicSignerIndex)
    );

    // Out-of-order distinct signers [(1), (0)] rejected.
    let reversed_wit = TxWitness {
        input_witnesses: vec![InputWitness::HtlcTimeoutMultisig {
            signers: vec![
                MultisigSignerWitness {
                    signer_index: 1,
                    pubkey: pk2,
                    signature: sig1,
                },
                MultisigSignerWitness {
                    signer_index: 0,
                    pubkey: pk1,
                    signature: sig0.clone(),
                },
            ],
        }],
    };
    assert_eq!(
        verify_transaction(&tx_core, &reversed_wit, &[utxo.clone()], 305, 0),
        Err(TemplateError::NonMonotonicSignerIndex)
    );

    // Out-of-bounds signer_index (3 >= n=3) rejected.
    let oob_wit = TxWitness {
        input_witnesses: vec![InputWitness::HtlcTimeoutMultisig {
            signers: vec![
                MultisigSignerWitness {
                    signer_index: 0,
                    pubkey: pk1,
                    signature: sig0.clone(),
                },
                MultisigSignerWitness {
                    signer_index: 3,
                    pubkey: pk2,
                    signature: sig0,
                },
            ],
        }],
    };
    assert_eq!(
        verify_transaction(&tx_core, &oob_wit, &[utxo], 305, 0),
        Err(TemplateError::SignerIndexOutOfBounds)
    );
}

#[test]
fn htlc_enforces_branch_authentication_and_blocks_cross_branch_replay() {
    let (sk1, pk1) = load_keypair(ACVP_SK1_HEX);
    let (_, pk2) = load_keypair(ACVP_SK2_HEX);
    let outpoint = sample_outpoint(0x55, 2);

    let preimage = [0x42u8; 32];
    let hash_lock = sha256(&preimage);
    let pkh1 = pubkey_hash(&pk1);
    let pkh2 = pubkey_hash(&pk2);

    // Worst-case key overlap: pk1 is BOTH receiver (Hashlock branch 0x10) AND fallback[0] (Timeout 0x20).
    let tpl = SpendTemplate::HtlcOrMultisig {
        hash_lock,
        receiver_pubkey_hash: pkh1,
        timeout_height: 400,
        threshold_k: 1,
        fallback_pubkey_hashes: vec![pkh1, pkh2],
    };
    let utxo = SpentUtxo::new(outpoint, 60_000, 100, tpl).expect("valid htlc");
    let tx_core = TxCore {
        version: 1,
        lock_time: 400,
        inputs: vec![TxInputCore {
            prevout: outpoint,
            sequence: 0,
        }],
        outputs: vec![TxOutput {
            amount_atoms: 59_000,
            template_hash: utxo.template_hash,
        }],
    };
    let txid = tx_core.txid();

    let hashlock_digest = sighash_v1(
        &txid,
        0,
        &outpoint,
        utxo.amount_atoms,
        &utxo.template_hash,
        BRANCH_HTLC_HASHLOCK,
        None,
    );
    let timeout_digest = sighash_v1(
        &txid,
        0,
        &outpoint,
        utxo.amount_atoms,
        &utxo.template_hash,
        BRANCH_HTLC_TIMEOUT_MULTISIG,
        Some(0),
    );
    assert_ne!(hashlock_digest, timeout_digest);

    let sig_hashlock = slh_sign(&hashlock_digest, L1_SLH_DSA_CONTEXT, &sk1)
        .expect("hashlock sig")
        .to_vec();
    let sig_timeout = slh_sign(&timeout_digest, L1_SLH_DSA_CONTEXT, &sk1)
        .expect("timeout sig")
        .to_vec();

    // 1. Valid Hashlock claim succeeds (even at spend_height == 400).
    let valid_hashlock = TxWitness {
        input_witnesses: vec![InputWitness::HtlcHashlock {
            preimage: preimage.to_vec(),
            receiver_pubkey: pk1,
            signature: sig_hashlock.clone(),
        }],
    };
    assert!(verify_transaction(&tx_core, &valid_hashlock, &[utxo.clone()], 400, 0).is_ok());

    // 2. Valid Timeout Multisig claim succeeds at spend_height == 400.
    let valid_timeout = TxWitness {
        input_witnesses: vec![InputWitness::HtlcTimeoutMultisig {
            signers: vec![MultisigSignerWitness {
                signer_index: 0,
                pubkey: pk1,
                signature: sig_timeout.clone(),
            }],
        }],
    };
    assert!(verify_transaction(&tx_core, &valid_timeout, &[utxo.clone()], 400, 0).is_ok());

    // 3. Vulnerability #2 (PR #44 HIGH): Cross-branch replay Hashlock (0x10) -> Timeout (0x20) REJECTED.
    let cross_replay_to_timeout = TxWitness {
        input_witnesses: vec![InputWitness::HtlcTimeoutMultisig {
            signers: vec![MultisigSignerWitness {
                signer_index: 0,
                pubkey: pk1,
                signature: sig_hashlock.clone(),
            }],
        }],
    };
    assert_eq!(
        verify_transaction(&tx_core, &cross_replay_to_timeout, &[utxo.clone()], 400, 0),
        Err(TemplateError::InvalidSignature)
    );

    // 4. Reverse cross-branch replay Timeout (0x20) -> Hashlock (0x10) REJECTED.
    let cross_replay_to_hashlock = TxWitness {
        input_witnesses: vec![InputWitness::HtlcHashlock {
            preimage: preimage.to_vec(),
            receiver_pubkey: pk1,
            signature: sig_timeout,
        }],
    };
    assert_eq!(
        verify_transaction(&tx_core, &cross_replay_to_hashlock, &[utxo.clone()], 400, 0),
        Err(TemplateError::InvalidSignature)
    );

    // 5. Wrong preimage length (31B / 33B) and wrong preimage value rejected.
    let short_preimage = TxWitness {
        input_witnesses: vec![InputWitness::HtlcHashlock {
            preimage: preimage[..31].to_vec(),
            receiver_pubkey: pk1,
            signature: sig_hashlock.clone(),
        }],
    };
    assert_eq!(
        verify_transaction(&tx_core, &short_preimage, &[utxo.clone()], 400, 0),
        Err(TemplateError::InvalidPreimageLength)
    );
    let mut bad_preimage = preimage;
    bad_preimage[0] ^= 0xFF;
    let wrong_preimage_wit = TxWitness {
        input_witnesses: vec![InputWitness::HtlcHashlock {
            preimage: bad_preimage.to_vec(),
            receiver_pubkey: pk1,
            signature: sig_hashlock.clone(),
        }],
    };
    assert_eq!(
        verify_transaction(&tx_core, &wrong_preimage_wit, &[utxo.clone()], 400, 0),
        Err(TemplateError::InvalidHashlockPreimage)
    );

    // 6. Valid preimage with unauthorized receiver pubkey rejected.
    let wrong_receiver = TxWitness {
        input_witnesses: vec![InputWitness::HtlcHashlock {
            preimage: preimage.to_vec(),
            receiver_pubkey: pk2,
            signature: sig_hashlock,
        }],
    };
    assert_eq!(
        verify_transaction(&tx_core, &wrong_receiver, &[utxo], 400, 0),
        Err(TemplateError::PubkeyHashMismatch)
    );
}

#[test]
fn transparent_supply_conservation_and_duplicate_outpoint_invariants() {
    let (_, pk1) = load_keypair(ACVP_SK1_HEX);
    let out = |amt| TxOutput {
        amount_atoms: amt,
        template_hash: [0x11u8; 32],
    };

    // Balanced and fee-paying transitions pass.
    let ok = verify_transparent_conservation(&[100, 50], 25, &[out(120), out(50)])
        .expect("balanced transition");
    assert_eq!(ok.total_inputs, 150);
    assert_eq!(ok.total_outputs, 170);
    assert_eq!(ok.fee_atoms, 5);

    // Inflation rejected.
    assert_eq!(
        verify_transparent_conservation(&[100], 10, &[out(111)]),
        Err(TemplateError::InflationDetected)
    );

    // Hard supply cap (21,000,000 * 10^8) enforced against subsidy and output cap breaches.
    assert_eq!(
        verify_transparent_conservation(&[MAX_SUPPLY_ATOMS], 1, &[out(MAX_SUPPLY_ATOMS)]),
        Err(TemplateError::SupplyCapExceeded)
    );
    assert_eq!(
        verify_transparent_conservation(&[MAX_SUPPLY_ATOMS], 0, &[out(MAX_SUPPLY_ATOMS + 1)]),
        Err(TemplateError::SupplyCapExceeded)
    );

    // Arithmetic overflow cleanly caught without panicking in debug or release.
    assert_eq!(
        verify_transparent_conservation(&[u64::MAX, 1], 0, &[out(1)]),
        Err(TemplateError::ArithmeticOverflow)
    );
    assert_eq!(
        verify_transparent_conservation(&[10], 0, &[out(u64::MAX), out(1)]),
        Err(TemplateError::ArithmeticOverflow)
    );

    // Intra-transaction duplicate OutPoint rejected before signature checks.
    let dup_outpoint = sample_outpoint(0x77, 0);
    let tpl = SpendTemplate::P2Pqh {
        pubkey_hash: pubkey_hash(&pk1),
    };
    let utxo = SpentUtxo::new(dup_outpoint, 1000, 1, tpl).expect("utxo");
    let dup_tx = TxCore {
        version: 1,
        lock_time: 10,
        inputs: vec![
            TxInputCore {
                prevout: dup_outpoint,
                sequence: 0,
            },
            TxInputCore {
                prevout: dup_outpoint,
                sequence: 0,
            },
        ],
        outputs: vec![out(1000)],
    };
    let dup_wit = TxWitness {
        input_witnesses: vec![
            InputWitness::P2Pqh {
                pubkey: pk1,
                signature: vec![0u8; SIG_BYTES],
            },
            InputWitness::P2Pqh {
                pubkey: pk1,
                signature: vec![0u8; SIG_BYTES],
            },
        ],
    };
    assert_eq!(
        verify_transaction(&dup_tx, &dup_wit, &[utxo.clone(), utxo], 10, 0),
        Err(TemplateError::DuplicateInputOutPoint)
    );
}
