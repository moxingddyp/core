//! Canonical, anti-replay, segregated-witness L1 spend templates for RFC-003.
//!
//! Enforces:
//! - Strict `TxCore` vs `TxWitness` separation (`txid` commits only to core tx fields;
//!   `wtxid` commits to `txid || witness`).
//! - Transparent UTXO supply conservation (`sum(outputs) <= sum(inputs) + subsidy <= MAX_SUPPLY_ATOMS`)
//!   bound to `core_types::emission::MAX_SUPPLY_CAP`.
//! - Four fixed, ossified, non-Turing-complete spend templates (zero VM / zero opcodes):
//!   1. `P2PQH`
//!   2. `P2PQH_CLTV`
//!   3. `P2PQH_CSV` (`relative_blocks >= 1`, checked addition `confirm_height.checked_add(relative_blocks)`)
//!   4. `HTLC_OR_MULTISIG` (explicit domain-separated `branch_tag`, 32-byte hashlock preimage +
//!      receiver signature, and `1 <= k <= n <= 15` timeout multisig with unique template pubkeys
//!      and strictly monotonic `signer_index` witnesses bound into `sighash_v1`).

use core_types::emission::MAX_SUPPLY_CAP;
use core_types::{Amount, BlockHeight, Hash32};

use crate::fips205::{slh_verify, PublicKey, SIG_BYTES};
use crate::sha256::{ct_eq, sha256, Sha256};

/// Hard monetary supply cap mirrored from `core_types::emission::MAX_SUPPLY_CAP` (`21,000,000 * 10^8`).
pub const MAX_SUPPLY_ATOMS: Amount = MAX_SUPPLY_CAP;

/// Maximum number of fallback signers permitted in `HTLC_OR_MULTISIG`.
pub const MAX_MULTISIG_SIGNERS: usize = 15;

/// Fixed HTLC preimage length in bytes (prevents empty/oversized preimage DoS).
pub const HTLC_PREIMAGE_BYTES: usize = 32;

/// FIPS 205 pure-mode context string for all L1 transaction signatures (`<= 255` bytes).
pub const L1_SLH_DSA_CONTEXT: &[u8] = b"PQR-L1-SIGHASH-V1";

const DOMAIN_PKH: &[u8] = b"PQR-L1-PKH-V1";
const DOMAIN_TEMPLATE: &[u8] = b"PQR-L1-TEMPLATE-V1";
const DOMAIN_TXID: &[u8] = b"PQR-L1-TXID-V1";
const DOMAIN_WTXID: &[u8] = b"PQR-L1-WTXID-V1";
const DOMAIN_SIGHASH: &[u8] = b"PQR-L1-SIGHASH-V1";

pub const TEMPLATE_TAG_P2PQH: u8 = 0x01;
pub const TEMPLATE_TAG_P2PQH_CLTV: u8 = 0x02;
pub const TEMPLATE_TAG_P2PQH_CSV: u8 = 0x03;
pub const TEMPLATE_TAG_HTLC_OR_MULTISIG: u8 = 0x04;

pub const BRANCH_P2PQH: u8 = 0x01;
pub const BRANCH_P2PQH_CLTV: u8 = 0x02;
pub const BRANCH_P2PQH_CSV: u8 = 0x03;
pub const BRANCH_HTLC_HASHLOCK: u8 = 0x10;
pub const BRANCH_HTLC_TIMEOUT_MULTISIG: u8 = 0x20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateError {
    EmptyTransaction,
    InputWitnessCountMismatch,
    DuplicateInputOutPoint,
    OutPointMismatch,
    TemplateHashMismatch,
    WitnessTemplateMismatch,
    InvalidRelativeTimelock,
    TimelockOverflow,
    TimelockNotSatisfied,
    InvalidMultisigThreshold,
    DuplicateMultisigPubkeyHash,
    InvalidMultisigWitnessCount,
    SignerIndexOutOfBounds,
    NonMonotonicSignerIndex,
    InvalidPreimageLength,
    InvalidHashlockPreimage,
    PubkeyHashMismatch,
    InvalidSignatureLength,
    InvalidSignature,
    ArithmeticOverflow,
    SupplyCapExceeded,
    InflationDetected,
}

/// Computes the canonical 32-byte public-key commitment `SHA-256("PQR-L1-PKH-V1" || pk)`.
pub fn pubkey_hash(pk: &PublicKey) -> Hash32 {
    let mut h = Sha256::new();
    h.update(DOMAIN_PKH);
    h.update(&pk.to_bytes());
    h.finalize()
}

/// Reference to a previously confirmed UTXO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutPoint {
    pub txid: Hash32,
    pub vout: u32,
}

/// Core (non-witness) transaction input committed inside `txid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxInputCore {
    pub prevout: OutPoint,
    pub sequence: u64,
}

/// Transparent UTXO output committing to atomic amount and 32-byte `template_hash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOutput {
    pub amount_atoms: Amount,
    pub template_hash: Hash32,
}

/// Non-malleable core transaction body (`txid` is completely independent of `TxWitness`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxCore {
    pub version: u32,
    pub lock_time: BlockHeight,
    pub inputs: Vec<TxInputCore>,
    pub outputs: Vec<TxOutput>,
}

impl TxCore {
    /// Deterministic domain-separated `txid` committing strictly to non-witness fields.
    pub fn txid(&self) -> Hash32 {
        let mut h = Sha256::new();
        h.update(DOMAIN_TXID);
        h.update(&self.version.to_be_bytes());
        h.update(&self.lock_time.to_be_bytes());
        h.update(&(self.inputs.len() as u64).to_be_bytes());
        for inp in &self.inputs {
            h.update(&inp.prevout.txid);
            h.update(&inp.prevout.vout.to_be_bytes());
            h.update(&inp.sequence.to_be_bytes());
        }
        h.update(&(self.outputs.len() as u64).to_be_bytes());
        for out in &self.outputs {
            h.update(&out.amount_atoms.to_be_bytes());
            h.update(&out.template_hash);
        }
        h.finalize()
    }
}

/// Four fixed, ossified L1 spend templates (zero VM, zero opcodes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpendTemplate {
    P2Pqh {
        pubkey_hash: Hash32,
    },
    P2PqhCltv {
        pubkey_hash: Hash32,
        unlock_height: BlockHeight,
    },
    P2PqhCsv {
        pubkey_hash: Hash32,
        relative_blocks: u64,
    },
    HtlcOrMultisig {
        hash_lock: Hash32,
        receiver_pubkey_hash: Hash32,
        timeout_height: BlockHeight,
        threshold_k: u8,
        fallback_pubkey_hashes: Vec<Hash32>,
    },
}

impl SpendTemplate {
    /// Enforces all structural consensus invariants on the template before hashing or verification.
    pub fn validate(&self) -> Result<(), TemplateError> {
        match self {
            SpendTemplate::P2Pqh { .. } | SpendTemplate::P2PqhCltv { .. } => Ok(()),
            SpendTemplate::P2PqhCsv {
                relative_blocks, ..
            } => {
                if *relative_blocks < 1 {
                    return Err(TemplateError::InvalidRelativeTimelock);
                }
                Ok(())
            }
            SpendTemplate::HtlcOrMultisig {
                threshold_k,
                fallback_pubkey_hashes,
                ..
            } => {
                let n = fallback_pubkey_hashes.len();
                if n == 0 || n > MAX_MULTISIG_SIGNERS {
                    return Err(TemplateError::InvalidMultisigThreshold);
                }
                let k = *threshold_k as usize;
                if k == 0 || k > n {
                    return Err(TemplateError::InvalidMultisigThreshold);
                }
                for i in 0..n {
                    for j in (i + 1)..n {
                        if fallback_pubkey_hashes[i] == fallback_pubkey_hashes[j] {
                            return Err(TemplateError::DuplicateMultisigPubkeyHash);
                        }
                    }
                }
                Ok(())
            }
        }
    }

    /// Canonical domain-separated 32-byte commitment stored in `TxOutput.template_hash`.
    pub fn template_hash(&self) -> Hash32 {
        let mut h = Sha256::new();
        h.update(DOMAIN_TEMPLATE);
        match self {
            SpendTemplate::P2Pqh { pubkey_hash } => {
                h.update(&[TEMPLATE_TAG_P2PQH]);
                h.update(pubkey_hash);
            }
            SpendTemplate::P2PqhCltv {
                pubkey_hash,
                unlock_height,
            } => {
                h.update(&[TEMPLATE_TAG_P2PQH_CLTV]);
                h.update(pubkey_hash);
                h.update(&unlock_height.to_be_bytes());
            }
            SpendTemplate::P2PqhCsv {
                pubkey_hash,
                relative_blocks,
            } => {
                h.update(&[TEMPLATE_TAG_P2PQH_CSV]);
                h.update(pubkey_hash);
                h.update(&relative_blocks.to_be_bytes());
            }
            SpendTemplate::HtlcOrMultisig {
                hash_lock,
                receiver_pubkey_hash,
                timeout_height,
                threshold_k,
                fallback_pubkey_hashes,
            } => {
                h.update(&[TEMPLATE_TAG_HTLC_OR_MULTISIG]);
                h.update(hash_lock);
                h.update(receiver_pubkey_hash);
                h.update(&timeout_height.to_be_bytes());
                h.update(&[*threshold_k, fallback_pubkey_hashes.len() as u8]);
                for pkh in fallback_pubkey_hashes {
                    h.update(pkh);
                }
            }
        }
        h.finalize()
    }
}

/// Single signer tuple inside an `HTLC_OR_MULTISIG` timeout multisig witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultisigSignerWitness {
    pub signer_index: u8,
    pub pubkey: PublicKey,
    pub signature: Vec<u8>,
}

/// Segregated per-input witness payload (excluded from `txid`, committed in `wtxid`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputWitness {
    P2Pqh {
        pubkey: PublicKey,
        signature: Vec<u8>,
    },
    P2PqhCltv {
        pubkey: PublicKey,
        signature: Vec<u8>,
    },
    P2PqhCsv {
        pubkey: PublicKey,
        signature: Vec<u8>,
    },
    HtlcHashlock {
        preimage: Vec<u8>,
        receiver_pubkey: PublicKey,
        signature: Vec<u8>,
    },
    HtlcTimeoutMultisig {
        signers: Vec<MultisigSignerWitness>,
    },
}

impl InputWitness {
    fn encode_into(&self, h: &mut Sha256) {
        match self {
            InputWitness::P2Pqh { pubkey, signature } => {
                h.update(&[BRANCH_P2PQH]);
                h.update(&pubkey.to_bytes());
                h.update(&(signature.len() as u32).to_be_bytes());
                h.update(signature);
            }
            InputWitness::P2PqhCltv { pubkey, signature } => {
                h.update(&[BRANCH_P2PQH_CLTV]);
                h.update(&pubkey.to_bytes());
                h.update(&(signature.len() as u32).to_be_bytes());
                h.update(signature);
            }
            InputWitness::P2PqhCsv { pubkey, signature } => {
                h.update(&[BRANCH_P2PQH_CSV]);
                h.update(&pubkey.to_bytes());
                h.update(&(signature.len() as u32).to_be_bytes());
                h.update(signature);
            }
            InputWitness::HtlcHashlock {
                preimage,
                receiver_pubkey,
                signature,
            } => {
                h.update(&[BRANCH_HTLC_HASHLOCK]);
                h.update(&(preimage.len() as u32).to_be_bytes());
                h.update(preimage);
                h.update(&receiver_pubkey.to_bytes());
                h.update(&(signature.len() as u32).to_be_bytes());
                h.update(signature);
            }
            InputWitness::HtlcTimeoutMultisig { signers } => {
                h.update(&[BRANCH_HTLC_TIMEOUT_MULTISIG]);
                h.update(&(signers.len() as u32).to_be_bytes());
                for s in signers {
                    h.update(&[s.signer_index]);
                    h.update(&s.pubkey.to_bytes());
                    h.update(&(s.signature.len() as u32).to_be_bytes());
                    h.update(&s.signature);
                }
            }
        }
    }
}

/// Complete segregated witness container for a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxWitness {
    pub input_witnesses: Vec<InputWitness>,
}

impl TxWitness {
    /// Deterministic domain-separated `wtxid` committing to `txid` and all input witnesses.
    pub fn wtxid(&self, tx_core: &TxCore) -> Hash32 {
        let mut h = Sha256::new();
        h.update(DOMAIN_WTXID);
        h.update(&tx_core.txid());
        h.update(&(self.input_witnesses.len() as u64).to_be_bytes());
        for w in &self.input_witnesses {
            w.encode_into(&mut h);
        }
        h.finalize()
    }
}

/// UTXO metadata supplied by the node's UTXO set when validating a spend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpentUtxo {
    pub outpoint: OutPoint,
    pub amount_atoms: Amount,
    pub confirm_height: BlockHeight,
    pub template: SpendTemplate,
    pub template_hash: Hash32,
}

impl SpentUtxo {
    /// Constructs a `SpentUtxo` with its canonical `template_hash` after validating invariants.
    pub fn new(
        outpoint: OutPoint,
        amount_atoms: Amount,
        confirm_height: BlockHeight,
        template: SpendTemplate,
    ) -> Result<Self, TemplateError> {
        template.validate()?;
        let template_hash = template.template_hash();
        Ok(Self {
            outpoint,
            amount_atoms,
            confirm_height,
            template,
            template_hash,
        })
    }
}

/// Domain-separated v1 signature hash binding transaction core, input metadata, spent amount,
/// template commitment, spend branch tag, and optional multisig signer index.
pub fn sighash_v1(
    tx_core_hash: &Hash32,
    input_index: u32,
    prevout: &OutPoint,
    spent_amount_atoms: Amount,
    template_hash: &Hash32,
    branch_tag: u8,
    signer_index: Option<u8>,
) -> Hash32 {
    let mut h = Sha256::new();
    h.update(DOMAIN_SIGHASH);
    h.update(tx_core_hash);
    h.update(&input_index.to_be_bytes());
    h.update(&prevout.txid);
    h.update(&prevout.vout.to_be_bytes());
    h.update(&spent_amount_atoms.to_be_bytes());
    h.update(template_hash);
    h.update(&[branch_tag]);
    match signer_index {
        Some(idx) => h.update(&[1u8, idx]),
        None => h.update(&[0u8, 0u8]),
    }
    h.finalize()
}

/// Summary returned by transparent value-conservation verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConservationSummary {
    pub total_inputs: Amount,
    pub subsidy: Amount,
    pub total_outputs: Amount,
    pub fee_atoms: Amount,
}

/// Verifies `sum(outputs) <= sum(inputs) + subsidy <= MAX_SUPPLY_ATOMS` using checked arithmetic.
pub fn verify_transparent_conservation(
    spent_amounts: &[Amount],
    subsidy: Amount,
    outputs: &[TxOutput],
) -> Result<ConservationSummary, TemplateError> {
    let mut total_inputs: Amount = 0;
    for &amt in spent_amounts {
        total_inputs = total_inputs
            .checked_add(amt)
            .ok_or(TemplateError::ArithmeticOverflow)?;
    }

    let available = total_inputs
        .checked_add(subsidy)
        .ok_or(TemplateError::ArithmeticOverflow)?;

    let mut total_outputs: Amount = 0;
    for out in outputs {
        total_outputs = total_outputs
            .checked_add(out.amount_atoms)
            .ok_or(TemplateError::ArithmeticOverflow)?;
    }

    if total_inputs > MAX_SUPPLY_ATOMS
        || available > MAX_SUPPLY_ATOMS
        || total_outputs > MAX_SUPPLY_ATOMS
    {
        return Err(TemplateError::SupplyCapExceeded);
    }

    if total_outputs > available {
        return Err(TemplateError::InflationDetected);
    }

    Ok(ConservationSummary {
        total_inputs,
        subsidy,
        total_outputs,
        fee_atoms: available - total_outputs,
    })
}

fn verify_single_sig(
    expected_pkh: &Hash32,
    pubkey: &PublicKey,
    signature: &[u8],
    digest: &Hash32,
) -> Result<(), TemplateError> {
    if !ct_eq(&pubkey_hash(pubkey), expected_pkh) {
        return Err(TemplateError::PubkeyHashMismatch);
    }
    if signature.len() != SIG_BYTES {
        return Err(TemplateError::InvalidSignatureLength);
    }
    if !slh_verify(digest, signature, L1_SLH_DSA_CONTEXT, pubkey) {
        return Err(TemplateError::InvalidSignature);
    }
    Ok(())
}

/// Verifies one transaction input's template commitment, timelocks, branch rules, and FIPS 205 signature(s).
pub fn verify_input_spend(
    tx_core: &TxCore,
    tx_core_hash: &Hash32,
    input_index: u32,
    utxo: &SpentUtxo,
    witness: &InputWitness,
    spend_height: BlockHeight,
) -> Result<(), TemplateError> {
    let input_core = tx_core
        .inputs
        .get(input_index as usize)
        .ok_or(TemplateError::InputWitnessCountMismatch)?;
    if utxo.outpoint != input_core.prevout {
        return Err(TemplateError::OutPointMismatch);
    }
    if tx_core.lock_time > spend_height {
        return Err(TemplateError::TimelockNotSatisfied);
    }

    utxo.template.validate()?;
    let computed_template_hash = utxo.template.template_hash();
    if !ct_eq(&computed_template_hash, &utxo.template_hash) {
        return Err(TemplateError::TemplateHashMismatch);
    }

    match (&utxo.template, witness) {
        (
            SpendTemplate::P2Pqh { pubkey_hash: pkh },
            InputWitness::P2Pqh { pubkey, signature },
        ) => {
            let digest = sighash_v1(
                tx_core_hash,
                input_index,
                &input_core.prevout,
                utxo.amount_atoms,
                &utxo.template_hash,
                BRANCH_P2PQH,
                None,
            );
            verify_single_sig(pkh, pubkey, signature, &digest)
        }
        (
            SpendTemplate::P2PqhCltv {
                pubkey_hash: pkh,
                unlock_height,
            },
            InputWitness::P2PqhCltv { pubkey, signature },
        ) => {
            if spend_height < *unlock_height || tx_core.lock_time < *unlock_height {
                return Err(TemplateError::TimelockNotSatisfied);
            }
            let digest = sighash_v1(
                tx_core_hash,
                input_index,
                &input_core.prevout,
                utxo.amount_atoms,
                &utxo.template_hash,
                BRANCH_P2PQH_CLTV,
                None,
            );
            verify_single_sig(pkh, pubkey, signature, &digest)
        }
        (
            SpendTemplate::P2PqhCsv {
                pubkey_hash: pkh,
                relative_blocks,
            },
            InputWitness::P2PqhCsv { pubkey, signature },
        ) => {
            let unlock_height = utxo
                .confirm_height
                .checked_add(*relative_blocks)
                .ok_or(TemplateError::TimelockOverflow)?;
            if spend_height < unlock_height || input_core.sequence < *relative_blocks {
                return Err(TemplateError::TimelockNotSatisfied);
            }
            let digest = sighash_v1(
                tx_core_hash,
                input_index,
                &input_core.prevout,
                utxo.amount_atoms,
                &utxo.template_hash,
                BRANCH_P2PQH_CSV,
                None,
            );
            verify_single_sig(pkh, pubkey, signature, &digest)
        }
        (
            SpendTemplate::HtlcOrMultisig {
                hash_lock,
                receiver_pubkey_hash,
                ..
            },
            InputWitness::HtlcHashlock {
                preimage,
                receiver_pubkey,
                signature,
            },
        ) => {
            if preimage.len() != HTLC_PREIMAGE_BYTES {
                return Err(TemplateError::InvalidPreimageLength);
            }
            let preimage_hash = sha256(preimage);
            if !ct_eq(&preimage_hash, hash_lock) {
                return Err(TemplateError::InvalidHashlockPreimage);
            }
            let digest = sighash_v1(
                tx_core_hash,
                input_index,
                &input_core.prevout,
                utxo.amount_atoms,
                &utxo.template_hash,
                BRANCH_HTLC_HASHLOCK,
                None,
            );
            verify_single_sig(receiver_pubkey_hash, receiver_pubkey, signature, &digest)
        }
        (
            SpendTemplate::HtlcOrMultisig {
                timeout_height,
                threshold_k,
                fallback_pubkey_hashes,
                ..
            },
            InputWitness::HtlcTimeoutMultisig { signers },
        ) => {
            if spend_height < *timeout_height || tx_core.lock_time < *timeout_height {
                return Err(TemplateError::TimelockNotSatisfied);
            }
            if signers.len() != *threshold_k as usize {
                return Err(TemplateError::InvalidMultisigWitnessCount);
            }
            // Fast O(k) structural pre-pass before executing any expensive SLH-DSA verifications.
            let mut prev_idx: Option<u8> = None;
            for sw in signers {
                if (sw.signer_index as usize) >= fallback_pubkey_hashes.len() {
                    return Err(TemplateError::SignerIndexOutOfBounds);
                }
                if let Some(prev) = prev_idx {
                    if sw.signer_index <= prev {
                        return Err(TemplateError::NonMonotonicSignerIndex);
                    }
                }
                prev_idx = Some(sw.signer_index);

                let expected_pkh = &fallback_pubkey_hashes[sw.signer_index as usize];
                if !ct_eq(&pubkey_hash(&sw.pubkey), expected_pkh) {
                    return Err(TemplateError::PubkeyHashMismatch);
                }
                if sw.signature.len() != SIG_BYTES {
                    return Err(TemplateError::InvalidSignatureLength);
                }
            }
            for sw in signers {
                let digest = sighash_v1(
                    tx_core_hash,
                    input_index,
                    &input_core.prevout,
                    utxo.amount_atoms,
                    &utxo.template_hash,
                    BRANCH_HTLC_TIMEOUT_MULTISIG,
                    Some(sw.signer_index),
                );
                if !slh_verify(&digest, &sw.signature, L1_SLH_DSA_CONTEXT, &sw.pubkey) {
                    return Err(TemplateError::InvalidSignature);
                }
            }
            Ok(())
        }
        _ => Err(TemplateError::WitnessTemplateMismatch),
    }
}

/// Validates a complete segregated-witness L1 transaction: structural checks, intra-tx
/// double-spend rejection, transparent supply conservation, and all input spend templates.
pub fn verify_transaction(
    tx_core: &TxCore,
    tx_witness: &TxWitness,
    spent_utxos: &[SpentUtxo],
    spend_height: BlockHeight,
    subsidy: Amount,
) -> Result<ConservationSummary, TemplateError> {
    if tx_core.inputs.is_empty() || tx_core.outputs.is_empty() {
        return Err(TemplateError::EmptyTransaction);
    }
    if tx_core.inputs.len() != spent_utxos.len()
        || tx_core.inputs.len() != tx_witness.input_witnesses.len()
        || tx_core.inputs.len() > u32::MAX as usize
    {
        return Err(TemplateError::InputWitnessCountMismatch);
    }

    for i in 0..tx_core.inputs.len() {
        for j in (i + 1)..tx_core.inputs.len() {
            if tx_core.inputs[i].prevout == tx_core.inputs[j].prevout {
                return Err(TemplateError::DuplicateInputOutPoint);
            }
        }
    }

    let spent_amounts: Vec<Amount> = spent_utxos.iter().map(|u| u.amount_atoms).collect();
    let conservation = verify_transparent_conservation(&spent_amounts, subsidy, &tx_core.outputs)?;

    let tx_core_hash = tx_core.txid();
    for (idx, (utxo, witness)) in spent_utxos
        .iter()
        .zip(tx_witness.input_witnesses.iter())
        .enumerate()
    {
        verify_input_spend(
            tx_core,
            &tx_core_hash,
            idx as u32,
            utxo,
            witness,
            spend_height,
        )?;
    }

    Ok(conservation)
}
