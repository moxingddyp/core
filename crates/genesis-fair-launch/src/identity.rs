//! Canonical contributor identity normalization and Union-Find economic-entity clustering.
//!
//! Prevents concentration-cap bypasses via:
//! 1. GitHub handle casing / leading-`@` variants (`"whale"`, `"@whale"`, `"@@WHALE"`).
//! 2. Multiple GitHub handles sharing the same Base USDC payout address (`payout_address_base`).
//! 3. Multiple GitHub handles binding the same post-quantum spend key (`pq_pubkey_hash`).
//! 4. Transitive alias chains across handles, payout addresses, and PQ spend keys.

use std::collections::{BTreeMap, BTreeSet};

use crate::sha256::{decode_hex_fixed, sha256};

/// Canonicalizes a GitHub handle: trims ASCII whitespace, strips all leading `@` signs,
/// lowercases ASCII letters, and validates GitHub username syntax:
/// `^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,38}$`.
pub fn canonicalize_github_handle(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_start_matches('@');
    if trimmed.is_empty() || trimmed.len() > 39 {
        return Err(format!(
            "invalid GitHub handle '{raw}': length must be 1..=39 after stripping leading '@'"
        ));
    }
    let lowered = trimmed.to_ascii_lowercase();
    let bytes = lowered.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err(format!(
            "invalid GitHub handle '{raw}': must start and end with ASCII alphanumeric"
        ));
    }
    let mut prev_hyphen = false;
    for &b in bytes {
        if b == b'-' {
            if prev_hyphen {
                return Err(format!(
                    "invalid GitHub handle '{raw}': consecutive hyphens are forbidden"
                ));
            }
            prev_hyphen = true;
        } else if b.is_ascii_lowercase() || b.is_ascii_digit() {
            prev_hyphen = false;
        } else {
            return Err(format!(
                "invalid GitHub handle '{raw}': illegal character '{}'",
                b as char
            ));
        }
    }
    Ok(lowered)
}

/// Validates and parses an optional 20-byte EVM Base payout address (`0x` + 40 hex chars).
/// Rejects the zero address `0x0000...0000` so null/burn sentinels cannot accidentally merge entities.
pub fn parse_payout_address(raw: &str) -> Result<[u8; 20], String> {
    let s = raw.trim();
    if !(s.starts_with("0x") || s.starts_with("0X")) || s.len() != 42 {
        return Err(format!(
            "invalid Base payout address '{raw}': expected 0x followed by 40 hex chars"
        ));
    }
    let addr = decode_hex_fixed::<20>(s)?;
    if addr == [0u8; 20] {
        return Err("zero payout address 0x0000...0000 is forbidden".to_string());
    }
    Ok(addr)
}

/// Validates and parses a 32-byte post-quantum spend-key hash (64 hex chars, optional `0x`).
/// Rejects the all-zero digest `[0u8; 32]`.
pub fn parse_pq_pubkey_hash(raw: &str) -> Result<[u8; 32], String> {
    let digest = decode_hex_fixed::<32>(raw.trim())?;
    if digest == [0u8; 32] {
        return Err("all-zero pq_pubkey_hash is forbidden".to_string());
    }
    Ok(digest)
}

/// Validates a 40-character Git commit SHA-1 hex string and returns canonical lowercase hex.
pub fn canonicalize_commit_sha(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.len() != 40 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid commit_sha '{raw}': expected 40 ASCII hex characters"
        ));
    }
    Ok(s.to_ascii_lowercase())
}

/// Deterministic non-spendable preview placeholder for Phase-0 audit mode when a contributor
/// has not yet bound a mainnet SLH-DSA-SHA2-128s public key.
/// Always hashes the *canonicalized* GitHub handle under an explicit unbound domain tag.
pub fn phase0_unbound_pubkey_placeholder(canonical_github: &str) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(32 + canonical_github.len());
    preimage.extend_from_slice(b"PQR-RFC004-UNBOUND-KEY-V1|");
    preimage.extend_from_slice(canonical_github.as_bytes());
    sha256(&preimage)
}

/// Disjoint-set (Union-Find) data structure with path compression and union-by-rank.
#[derive(Debug, Clone)]
pub struct UnionFind {
    parent: Vec<usize>,
    rank: Vec<u8>,
}

impl UnionFind {
    pub fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
            rank: vec![0; n],
        }
    }

    pub fn find(&mut self, x: usize) -> usize {
        if self.parent[x] != x {
            let root = self.find(self.parent[x]);
            self.parent[x] = root;
        }
        self.parent[x]
    }

    pub fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return;
        }
        if self.rank[ra] < self.rank[rb] {
            self.parent[ra] = rb;
        } else if self.rank[ra] > self.rank[rb] {
            self.parent[rb] = ra;
        } else {
            self.parent[rb] = ra;
            self.rank[ra] = self.rank[ra].saturating_add(1);
        }
    }
}

/// Identity anchors extracted from a single validated ledger entry.
#[derive(Debug, Clone)]
pub struct IdentityAnchor {
    pub canonical_github: String,
    pub payout_address_base: Option<[u8; 20]>,
    pub pq_pubkey_hash: Option<[u8; 32]>,
}

/// Connected economic entity produced by transitive closure across identity anchors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EconomicEntity {
    /// Lexicographically smallest canonical GitHub handle in this connected component.
    pub entity_id: String,
    pub github_handles: Vec<String>,
    pub payout_addresses: Vec<[u8; 20]>,
    pub pq_pubkey_hashes: Vec<[u8; 32]>,
    /// Indices into the sorted entries slice belonging to this entity.
    pub entry_indices: Vec<usize>,
}

/// Clusters entries into disjoint economic entities via Union-Find across
/// `(canonical_github, Some(payout_address_base), Some(pq_pubkey_hash))`.
/// `None` anchors are never unified with one another.
/// Returns entities sorted deterministically by `entity_id ASC`, along with a lookup map
/// `entry_idx -> entity_idx`.
pub fn cluster_economic_entities(anchors: &[IdentityAnchor]) -> (Vec<EconomicEntity>, Vec<usize>) {
    let n = anchors.len();
    let mut uf = UnionFind::new(n);

    let mut by_github: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_payout: BTreeMap<[u8; 20], usize> = BTreeMap::new();
    let mut by_pq_key: BTreeMap<[u8; 32], usize> = BTreeMap::new();

    for (idx, a) in anchors.iter().enumerate() {
        if let Some(&first) = by_github.get(a.canonical_github.as_str()) {
            uf.union(first, idx);
        } else {
            by_github.insert(a.canonical_github.as_str(), idx);
        }
        if let Some(addr) = a.payout_address_base {
            if let Some(&first) = by_payout.get(&addr) {
                uf.union(first, idx);
            } else {
                by_payout.insert(addr, idx);
            }
        }
        if let Some(pk) = a.pq_pubkey_hash {
            if let Some(&first) = by_pq_key.get(&pk) {
                uf.union(first, idx);
            } else {
                by_pq_key.insert(pk, idx);
            }
        }
    }

    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for idx in 0..n {
        let root = uf.find(idx);
        groups.entry(root).or_default().push(idx);
    }

    let mut entities: Vec<EconomicEntity> = groups
        .into_values()
        .map(|entry_indices| {
            let mut handles = BTreeSet::new();
            let mut addrs = BTreeSet::new();
            let mut pks = BTreeSet::new();
            for &i in &entry_indices {
                handles.insert(anchors[i].canonical_github.clone());
                if let Some(addr) = anchors[i].payout_address_base {
                    addrs.insert(addr);
                }
                if let Some(pk) = anchors[i].pq_pubkey_hash {
                    pks.insert(pk);
                }
            }
            let github_handles: Vec<String> = handles.into_iter().collect();
            let entity_id = github_handles[0].clone();
            EconomicEntity {
                entity_id,
                github_handles,
                payout_addresses: addrs.into_iter().collect(),
                pq_pubkey_hashes: pks.into_iter().collect(),
                entry_indices,
            }
        })
        .collect();

    entities.sort_by(|a, b| a.entity_id.cmp(&b.entity_id));

    let mut entry_to_entity = vec![0usize; n];
    for (entity_idx, ent) in entities.iter().enumerate() {
        for &entry_idx in &ent.entry_indices {
            entry_to_entity[entry_idx] = entity_idx;
        }
    }

    (entities, entry_to_entity)
}
