//! Position- and Cardinality-Bound Genesis Merkle Tree & Root Envelope.
//!
//! Security properties:
//! - Canonical entry ordering `(pr_number ASC, id ASC)` matches RFC-004 §3.4 verbatim.
//! - Domain separation across leaves (`0x00`), internal nodes (`0x01`), and root envelope (`0x02`).
//! - Every leaf explicitly commits `u64_be(leaf_index)` and length-prefixed canonical strings,
//!   eliminating concatenation ambiguity and leaf-index replay.
//! - Odd nodes are promoted without duplication (eliminating CVE-2012-2459 tail duplication).
//! - The 32-byte genesis header root is an envelope committing
//!   `(leaf_count, total_minted_base_units, total_burned_base_units, raw_tree_root)`,
//!   cryptographically preventing odd-promotion `(leaf_index, leaf_count)` forgery.

use crate::allocation::Tier;
use crate::sha256::Sha256;

const LEAF_DOMAIN: &[u8] = b"PQR-RFC004-GENESIS-LEAF-V1|";
const NODE_DOMAIN: &[u8] = b"PQR-RFC004-GENESIS-NODE-V1|";
const EMPTY_DOMAIN: &[u8] = b"PQR-RFC004-GENESIS-EMPTY-V1|";
const ROOT_DOMAIN: &[u8] = b"PQR-RFC004-GENESIS-ROOT-V1|";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiblingSide {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerkleStep {
    /// Position of the sibling relative to the current hash (`Left` means `H(sibling, cur)`).
    pub sibling_side: SiblingSide,
    pub sibling_hash: [u8; 32],
}

/// Auditable 1-to-1 genesis allocation leaf corresponding to a single merged `LEDGER.json` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisLeaf {
    pub leaf_index: u64,
    pub entry_id: String,
    pub pr_number: u64,
    pub commit_sha: String,
    pub canonical_entity_id: String,
    pub canonical_github: String,
    pub tier: Tier,
    pub credit_points: u64,
    pub pq_pubkey_hash: [u8; 32],
    pub allocation_base_units: u64,
    pub cliff_height: u64,
    pub vest_end_height: u64,
}

/// Cryptographic commitment envelope embedded in the Block 0 header (`genesis_merkle_root`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenesisRootEnvelope {
    pub leaf_count: u64,
    pub total_minted_base_units: u64,
    pub total_burned_base_units: u64,
    pub raw_tree_root: [u8; 32],
    pub genesis_merkle_root: [u8; 32],
}

fn write_len_prefixed(h: &mut Sha256, s: &str) {
    let bytes = s.as_bytes();
    h.update(&(bytes.len() as u32).to_be_bytes());
    h.update(bytes);
}

/// Domain-separated, length-prefixed, position-bound leaf digest (`0x00 || LEAF_DOMAIN || ...`).
pub fn hash_genesis_leaf(leaf: &GenesisLeaf) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&[0x00]);
    h.update(LEAF_DOMAIN);
    h.update(&leaf.leaf_index.to_be_bytes());
    h.update(&leaf.pr_number.to_be_bytes());
    write_len_prefixed(&mut h, &leaf.entry_id);
    write_len_prefixed(&mut h, &leaf.commit_sha);
    write_len_prefixed(&mut h, &leaf.canonical_entity_id);
    write_len_prefixed(&mut h, &leaf.canonical_github);
    h.update(&[leaf.tier.wire_code()]);
    h.update(&leaf.credit_points.to_be_bytes());
    h.update(&leaf.pq_pubkey_hash);
    h.update(&leaf.allocation_base_units.to_be_bytes());
    h.update(&leaf.cliff_height.to_be_bytes());
    h.update(&leaf.vest_end_height.to_be_bytes());
    h.finalize()
}

/// Domain-separated internal node compression (`0x01 || NODE_DOMAIN || left || right`).
pub fn hash_internal_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&[0x01]);
    h.update(NODE_DOMAIN);
    h.update(left);
    h.update(right);
    h.finalize()
}

/// Domain-separated empty-tree raw root (`0x01 || EMPTY_DOMAIN`).
pub fn empty_raw_tree_root() -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&[0x01]);
    h.update(EMPTY_DOMAIN);
    h.finalize()
}

/// Domain-separated root envelope binding `(leaf_count, total_minted, total_burned, raw_tree_root)`.
pub fn compute_genesis_root_envelope(
    leaf_count: u64,
    total_minted_base_units: u64,
    total_burned_base_units: u64,
    raw_tree_root: [u8; 32],
) -> GenesisRootEnvelope {
    let mut h = Sha256::new();
    h.update(&[0x02]);
    h.update(ROOT_DOMAIN);
    h.update(&leaf_count.to_be_bytes());
    h.update(&total_minted_base_units.to_be_bytes());
    h.update(&total_burned_base_units.to_be_bytes());
    h.update(&raw_tree_root);
    GenesisRootEnvelope {
        leaf_count,
        total_minted_base_units,
        total_burned_base_units,
        raw_tree_root,
        genesis_merkle_root: h.finalize(),
    }
}

/// Computes the raw binary Merkle root with odd-node promotion (no duplicate-tail hashing).
pub fn compute_raw_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    if leaf_hashes.is_empty() {
        return empty_raw_tree_root();
    }
    let mut level = leaf_hashes.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(hash_internal_node(&level[i], &level[i + 1]));
            } else {
                next.push(level[i]);
            }
            i += 2;
        }
        level = next;
    }
    level[0]
}

/// Expected sibling side sequence for a valid odd-node-promotion tree of `leaf_count` leaves
/// at position `leaf_index`.
pub fn expected_proof_sides(leaf_index: u64, leaf_count: u64) -> Option<Vec<SiblingSide>> {
    if leaf_count == 0 || leaf_index >= leaf_count {
        return None;
    }
    let mut sides = Vec::new();
    let mut idx = leaf_index;
    let mut count = leaf_count;
    while count > 1 {
        if idx % 2 == 0 {
            if idx + 1 < count {
                sides.push(SiblingSide::Right);
            }
        } else {
            sides.push(SiblingSide::Left);
        }
        idx /= 2;
        count = count.div_ceil(2);
    }
    Some(sides)
}

/// Extracts a complete Merkle inclusion proof for `leaf_index` in `leaf_hashes`.
pub fn build_merkle_proof(
    leaf_hashes: &[[u8; 32]],
    leaf_index: usize,
) -> Option<Vec<MerkleStep>> {
    if leaf_hashes.is_empty() || leaf_index >= leaf_hashes.len() {
        return None;
    }
    let mut proof = Vec::new();
    let mut level = leaf_hashes.to_vec();
    let mut idx = leaf_index;

    while level.len() > 1 {
        if idx % 2 == 0 {
            if idx + 1 < level.len() {
                proof.push(MerkleStep {
                    sibling_side: SiblingSide::Right,
                    sibling_hash: level[idx + 1],
                });
            }
        } else {
            proof.push(MerkleStep {
                sibling_side: SiblingSide::Left,
                sibling_hash: level[idx - 1],
            });
        }
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(hash_internal_node(&level[i], &level[i + 1]));
            } else {
                next.push(level[i]);
            }
            i += 2;
        }
        level = next;
        idx /= 2;
    }

    Some(proof)
}

/// Strictly verifies a genesis leaf inclusion proof against the 32-byte `expected_genesis_root`.
///
/// Enforces ALL FOUR layers simultaneously:
/// 1. `leaf.leaf_index == claimed_leaf_index < claimed_leaf_count`.
/// 2. Proof step count and `sibling_side` geometry exactly match `expected_proof_sides`.
/// 3. `hash_genesis_leaf(leaf)` cryptographically commits `leaf.leaf_index`.
/// 4. Final `compute_genesis_root_envelope(claimed_leaf_count, total_minted, total_burned, raw_root)`
///    matches `expected_genesis_root` byte-for-byte.
pub fn verify_genesis_proof(
    leaf: &GenesisLeaf,
    claimed_leaf_index: u64,
    claimed_leaf_count: u64,
    claimed_total_minted: u64,
    claimed_total_burned: u64,
    proof: &[MerkleStep],
    expected_genesis_root: [u8; 32],
) -> bool {
    if leaf.leaf_index != claimed_leaf_index {
        return false;
    }
    let expected_sides = match expected_proof_sides(claimed_leaf_index, claimed_leaf_count) {
        Some(s) => s,
        None => return false,
    };
    if proof.len() != expected_sides.len() {
        return false;
    }

    let mut cur = hash_genesis_leaf(leaf);
    for (step, &expected_side) in proof.iter().zip(expected_sides.iter()) {
        if step.sibling_side != expected_side {
            return false;
        }
        cur = match step.sibling_side {
            SiblingSide::Left => hash_internal_node(&step.sibling_hash, &cur),
            SiblingSide::Right => hash_internal_node(&cur, &step.sibling_hash),
        };
    }

    let envelope = compute_genesis_root_envelope(
        claimed_leaf_count,
        claimed_total_minted,
        claimed_total_burned,
        cur,
    );
    envelope.genesis_merkle_root == expected_genesis_root
}
