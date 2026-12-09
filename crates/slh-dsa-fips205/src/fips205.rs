//! Standards-compliant NIST FIPS 205 (August 2024) `SLH-DSA-SHA2-128s` implementation.
//!
//! Parameter set (FIPS 205 Table 2, Category 1 SHA2 "small"):
//! - `n = 16`, `h = 63`, `d = 7`, `h' = 9`, `a = 12`, `k = 14`, `lg_w = 4` (`w = 16`), `m = 30`
//! - `len1 = 32`, `len2 = 3`, `len = 35`
//! - `PK_BYTES = 32`, `SK_BYTES = 64`, `SIG_BYTES = 7,856`
//!
//! Verification (`slh_verify` and `slh_verify_internal`) uses fixed-size stack buffers only
//! (zero heap allocation) and never panics on untrusted inputs.

use crate::sha256::{ct_eq, hmac_sha256_slices, mgf1_sha256, Sha256};

/// Security parameter in bytes (`n = 16` => 128-bit classical / NIST Category 1 PQ security).
pub const N: usize = 16;
/// Total hypertree height (`h = 63`).
pub const H: usize = 63;
/// Number of hypertree layers (`d = 7`).
pub const D: usize = 7;
/// Height of each XMSS subtree (`h' = h / d = 9`, `2^9 = 512` leaves).
pub const HP: usize = 9;
/// Height of each FORS Merkle tree (`a = 12`, `2^12 = 4,096` leaves).
pub const A: usize = 12;
/// Number of FORS trees (`k = 14`).
pub const K: usize = 14;
/// Base-2 logarithm of Winternitz parameter (`lg_w = 4`, `w = 16`).
pub const LG_W: usize = 4;
/// Winternitz parameter (`w = 2^lg_w = 16`).
pub const W: usize = 16;
/// Number of WOTS+ message chains (`ceil(8*n / lg_w) = 32`).
pub const LEN1: usize = 32;
/// Number of WOTS+ checksum chains (`floor(log2(len1*(w-1)) / lg_w) + 1 = 3`).
pub const LEN2: usize = 3;
/// Total WOTS+ chains (`len = len1 + len2 = 35`).
pub const LEN: usize = LEN1 + LEN2;
/// Length of `H_msg` digest in bytes (`m = 21 + 7 + 2 = 30`).
pub const M: usize = 30;

/// Encoded public key size (`2 * n = 32` bytes: `PK.seed || PK.root`).
pub const PK_BYTES: usize = 2 * N;
/// Encoded secret key size (`4 * n = 64` bytes: `SK.seed || SK.prf || PK.seed || PK.root`).
pub const SK_BYTES: usize = 4 * N;
/// Encoded signature size (`(1 + k*(1 + a) + h + d*len) * n = 7,856` bytes).
pub const SIG_BYTES: usize = (1 + K * (1 + A) + H + D * LEN) * N;
/// Maximum external pure-mode context length per FIPS 205 §10.2.
pub const MAX_CTX_BYTES: usize = 255;

const FORS_MSG_BYTES: usize = (K * A).div_ceil(8); // 21
const TREE_IDX_BYTES: usize = (H - HP).div_ceil(8); // 7
const TREE_IDX_MASK: u64 = (1u64 << (H - HP)) - 1; // 54 bits
const LEAF_IDX_MASK: u32 = (1u32 << HP) - 1; // 9 bits
const XMSS_SIG_BYTES: usize = (LEN + HP) * N; // 44 * 16 = 704
const FORS_SIG_BYTES: usize = K * (1 + A) * N; // 14 * 13 * 16 = 2,912

const ADRS_TYPE_WOTS_HASH: u32 = 0;
const ADRS_TYPE_WOTS_PK: u32 = 1;
const ADRS_TYPE_TREE: u32 = 2;
const ADRS_TYPE_FORS_TREE: u32 = 3;
const ADRS_TYPE_FORS_ROOTS: u32 = 4;
const ADRS_TYPE_WOTS_PRF: u32 = 5;
const ADRS_TYPE_FORS_PRF: u32 = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlhDsaError {
    ContextTooLong,
    InvalidPublicKeyLength,
    InvalidSecretKeyLength,
    InvalidSignatureLength,
}

/// 32-byte `SLH-DSA-SHA2-128s` public key (`PK.seed || PK.root`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey {
    pub pk_seed: [u8; N],
    pub pk_root: [u8; N],
}

impl PublicKey {
    pub fn to_bytes(&self) -> [u8; PK_BYTES] {
        let mut out = [0u8; PK_BYTES];
        out[..N].copy_from_slice(&self.pk_seed);
        out[N..PK_BYTES].copy_from_slice(&self.pk_root);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SlhDsaError> {
        if bytes.len() != PK_BYTES {
            return Err(SlhDsaError::InvalidPublicKeyLength);
        }
        let mut pk_seed = [0u8; N];
        let mut pk_root = [0u8; N];
        pk_seed.copy_from_slice(&bytes[..N]);
        pk_root.copy_from_slice(&bytes[N..PK_BYTES]);
        Ok(Self { pk_seed, pk_root })
    }
}

/// 64-byte `SLH-DSA-SHA2-128s` secret key (`SK.seed || SK.prf || PK.seed || PK.root`).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey {
    pub sk_seed: [u8; N],
    pub sk_prf: [u8; N],
    pub pk_seed: [u8; N],
    pub pk_root: [u8; N],
}

impl SecretKey {
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            pk_seed: self.pk_seed,
            pk_root: self.pk_root,
        }
    }

    pub fn to_bytes(&self) -> [u8; SK_BYTES] {
        let mut out = [0u8; SK_BYTES];
        out[0..N].copy_from_slice(&self.sk_seed);
        out[N..2 * N].copy_from_slice(&self.sk_prf);
        out[2 * N..3 * N].copy_from_slice(&self.pk_seed);
        out[3 * N..4 * N].copy_from_slice(&self.pk_root);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SlhDsaError> {
        if bytes.len() != SK_BYTES {
            return Err(SlhDsaError::InvalidSecretKeyLength);
        }
        let mut sk_seed = [0u8; N];
        let mut sk_prf = [0u8; N];
        let mut pk_seed = [0u8; N];
        let mut pk_root = [0u8; N];
        sk_seed.copy_from_slice(&bytes[0..N]);
        sk_prf.copy_from_slice(&bytes[N..2 * N]);
        pk_seed.copy_from_slice(&bytes[2 * N..3 * N]);
        pk_root.copy_from_slice(&bytes[3 * N..4 * N]);
        Ok(Self {
            sk_seed,
            sk_prf,
            pk_seed,
            pk_root,
        })
    }
}

/// 32-byte FIPS 205 §4.2 address structure (`ADRS`) with §11.2 22-byte SHA2 compression (`ADRS^c`).
#[derive(Clone, Copy, Default)]
struct Adrs([u8; 32]);

impl Adrs {
    #[inline]
    fn set_layer_address(&mut self, layer: u32) {
        self.0[0..4].copy_from_slice(&layer.to_be_bytes());
    }

    #[inline]
    fn set_tree_address(&mut self, tree: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    #[inline]
    fn set_type_and_clear(&mut self, adrs_type: u32) {
        self.0[16..20].copy_from_slice(&adrs_type.to_be_bytes());
        self.0[20..32].fill(0);
    }

    #[inline]
    fn set_key_pair_address(&mut self, kp: u32) {
        self.0[20..24].copy_from_slice(&kp.to_be_bytes());
    }

    #[inline]
    fn key_pair_address(&self) -> u32 {
        u32::from_be_bytes([self.0[20], self.0[21], self.0[22], self.0[23]])
    }

    #[inline]
    fn set_chain_address(&mut self, chain: u32) {
        self.0[24..28].copy_from_slice(&chain.to_be_bytes());
    }

    #[inline]
    fn set_tree_height(&mut self, height: u32) {
        self.0[24..28].copy_from_slice(&height.to_be_bytes());
    }

    #[inline]
    fn set_hash_address(&mut self, hash: u32) {
        self.0[28..32].copy_from_slice(&hash.to_be_bytes());
    }

    #[inline]
    fn set_tree_index(&mut self, idx: u32) {
        self.0[28..32].copy_from_slice(&idx.to_be_bytes());
    }

    /// FIPS 205 §11.2 compressed 22-byte address:
    /// `ADRS^c = ADRS[3] || ADRS[8..16] || ADRS[19] || ADRS[20..32]`.
    #[inline]
    fn compress(&self) -> [u8; 22] {
        let mut c = [0u8; 22];
        c[0] = self.0[3];
        c[1..9].copy_from_slice(&self.0[8..16]);
        c[9] = self.0[19];
        c[10..22].copy_from_slice(&self.0[20..32]);
        c
    }
}

/// FIPS 205 §11.2.1 Category 1 SHA2 tweakable hash suite (SHA-256 only, `n = 16`).
#[inline]
fn prf(pk_mid: &Sha256, sk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    let mut h = pk_mid.clone();
    h.update(&adrs.compress());
    h.update(sk_seed);
    h.finalize_trunc16()
}

#[inline]
fn f_hash(pk_mid: &Sha256, adrs: &Adrs, m1: &[u8; N]) -> [u8; N] {
    let mut h = pk_mid.clone();
    h.update(&adrs.compress());
    h.update(m1);
    h.finalize_trunc16()
}

#[inline]
fn h_hash(pk_mid: &Sha256, adrs: &Adrs, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
    let mut h = pk_mid.clone();
    h.update(&adrs.compress());
    h.update(left);
    h.update(right);
    h.finalize_trunc16()
}

#[inline]
fn t_l_hash(pk_mid: &Sha256, adrs: &Adrs, nodes: &[[u8; N]]) -> [u8; N] {
    let mut h = pk_mid.clone();
    h.update(&adrs.compress());
    for node in nodes {
        h.update(node);
    }
    h.finalize_trunc16()
}

fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], msg_chunks: &[&[u8]]) -> [u8; N] {
    let mut all_chunks = [&opt_rand[..], &[], &[], &[]];
    let count = 1 + msg_chunks.len();
    for (i, c) in msg_chunks.iter().enumerate() {
        all_chunks[1 + i] = c;
    }
    let full = hmac_sha256_slices(sk_prf, &all_chunks[..count]);
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], msg_chunks: &[&[u8]]) -> [u8; M] {
    let mut inner = Sha256::new();
    inner.update(r);
    inner.update(pk_seed);
    inner.update(pk_root);
    for chunk in msg_chunks {
        inner.update(chunk);
    }
    let inner_digest = inner.finalize();

    let mut mgf_seed = [0u8; 64];
    mgf_seed[0..16].copy_from_slice(r);
    mgf_seed[16..32].copy_from_slice(pk_seed);
    mgf_seed[32..64].copy_from_slice(&inner_digest);

    let mut out = [0u8; M];
    mgf1_sha256(&mgf_seed, &mut out);
    out
}

/// FIPS 205 Algorithm 4 (`base_2b`) specialized for `b = 4` (`w = 16`) with WOTS+ checksum.
fn wots_chain_lengths(msg: &[u8; N]) -> [u8; LEN] {
    let mut lengths = [0u8; LEN];
    let mut csum: u32 = 0;
    for (i, &byte) in msg.iter().enumerate() {
        let hi = byte >> 4;
        let lo = byte & 0x0f;
        lengths[2 * i] = hi;
        lengths[2 * i + 1] = lo;
        csum += (15 - hi as u32) + (15 - lo as u32);
    }
    // len2 = 3, lg_w = 4 => shift left by (8 - ((3 * 4) % 8)) % 8 = 4 bits.
    let shifted = (csum << 4) as u16;
    let csum_bytes = shifted.to_be_bytes();
    lengths[LEN1] = csum_bytes[0] >> 4;
    lengths[LEN1 + 1] = csum_bytes[0] & 0x0f;
    lengths[LEN1 + 2] = csum_bytes[1] >> 4;
    lengths
}

/// FIPS 205 Algorithm 4 (`base_2b`) specialized for FORS (`b = 12`, `out_len = 14`, `21` bytes).
fn fors_indices(md: &[u8; FORS_MSG_BYTES]) -> [u32; K] {
    let mut out = [0u32; K];
    let mut in_idx = 0usize;
    let mut bits = 0u32;
    let mut total = 0u32;
    for slot in &mut out {
        while bits < A as u32 {
            total = (total << 8) | (md[in_idx] as u32);
            in_idx += 1;
            bits += 8;
        }
        bits -= A as u32;
        *slot = (total >> bits) & ((1u32 << A) - 1);
    }
    out
}

/// FIPS 205 Algorithm 5 (`chain`).
#[inline]
fn wots_chain(
    mut tmp: [u8; N],
    start: usize,
    steps: usize,
    pk_mid: &Sha256,
    adrs: &mut Adrs,
) -> [u8; N] {
    for j in start..(start + steps) {
        adrs.set_hash_address(j as u32);
        tmp = f_hash(pk_mid, adrs, &tmp);
    }
    tmp
}

/// FIPS 205 Algorithm 6 (`wots_pkGen`), optionally also recording a WOTS+ signature when signing.
fn wots_pk_and_optional_sig(
    sk_seed: &[u8; N],
    pk_mid: &Sha256,
    adrs: &Adrs,
    sign_msg: Option<&[u8; N]>,
    mut sig_out: Option<&mut [u8]>,
) -> [u8; N] {
    let mut work_adrs = *adrs;
    work_adrs.set_type_and_clear(ADRS_TYPE_WOTS_HASH);
    work_adrs.set_key_pair_address(adrs.key_pair_address());

    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_TYPE_WOTS_PRF);
    sk_adrs.set_key_pair_address(adrs.key_pair_address());

    let lengths = sign_msg.map(wots_chain_lengths);
    let mut tmp = [[0u8; N]; LEN];

    for i in 0..LEN {
        sk_adrs.set_chain_address(i as u32);
        let sk_i = prf(pk_mid, sk_seed, &sk_adrs);
        work_adrs.set_chain_address(i as u32);

        if let (Some(lens), Some(out_buf)) = (&lengths, sig_out.as_deref_mut()) {
            let s = lens[i] as usize;
            let sig_elem = wots_chain(sk_i, 0, s, pk_mid, &mut work_adrs);
            out_buf[i * N..(i + 1) * N].copy_from_slice(&sig_elem);
            tmp[i] = wots_chain(sig_elem, s, (W - 1) - s, pk_mid, &mut work_adrs);
        } else {
            tmp[i] = wots_chain(sk_i, 0, W - 1, pk_mid, &mut work_adrs);
        }
    }

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_TYPE_WOTS_PK);
    pk_adrs.set_key_pair_address(adrs.key_pair_address());
    t_l_hash(pk_mid, &pk_adrs, &tmp)
}

/// FIPS 205 Algorithm 8 (`wots_pkFromSig`), zero heap allocation.
fn wots_pk_from_sig(sig: &[u8], msg: &[u8; N], pk_mid: &Sha256, adrs: &Adrs) -> [u8; N] {
    let mut work_adrs = *adrs;
    work_adrs.set_type_and_clear(ADRS_TYPE_WOTS_HASH);
    work_adrs.set_key_pair_address(adrs.key_pair_address());

    let lengths = wots_chain_lengths(msg);
    let mut tmp = [[0u8; N]; LEN];

    for i in 0..LEN {
        work_adrs.set_chain_address(i as u32);
        let mut elem = [0u8; N];
        elem.copy_from_slice(&sig[i * N..(i + 1) * N]);
        let s = lengths[i] as usize;
        tmp[i] = wots_chain(elem, s, (W - 1) - s, pk_mid, &mut work_adrs);
    }

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_TYPE_WOTS_PK);
    pk_adrs.set_key_pair_address(adrs.key_pair_address());
    t_l_hash(pk_mid, &pk_adrs, &tmp)
}

/// Iterative constant-stack XMSS treehash (FIPS 205 Algorithms 9 & 10).
/// Computes the XMSS root in a single linear scan of `2^HP = 512` leaves,
/// optionally outputting the WOTS+ signature and authentication path for `target_leaf`.
fn xmss_treehash(
    sk_seed: &[u8; N],
    pk_mid: &Sha256,
    base_adrs: &Adrs,
    sign_target: Option<(u32, &[u8; N], &mut [u8])>,
) -> [u8; N] {
    let mut stack_nodes = [[0u8; N]; HP + 1];
    let mut stack_heights = [0u32; HP + 1];
    let mut sp = 0usize;

    let mut leaf_adrs = *base_adrs;
    let mut tree_adrs = *base_adrs;
    tree_adrs.set_type_and_clear(ADRS_TYPE_TREE);

    let (target_leaf, sign_msg, mut sig_buf) = match sign_target {
        Some((idx, m, buf)) => (Some(idx), Some(m), Some(buf)),
        None => (None, None, None),
    };

    for idx in 0u32..(1u32 << HP) {
        leaf_adrs.set_type_and_clear(ADRS_TYPE_WOTS_HASH);
        leaf_adrs.set_key_pair_address(idx);

        let mut node = if target_leaf == Some(idx) {
            let sig_slice = sig_buf.as_deref_mut().map(|b| &mut b[..LEN * N]);
            wots_pk_and_optional_sig(sk_seed, pk_mid, &leaf_adrs, sign_msg, sig_slice)
        } else {
            wots_pk_and_optional_sig(sk_seed, pk_mid, &leaf_adrs, None, None)
        };

        if let (Some(tl), Some(buf)) = (target_leaf, sig_buf.as_deref_mut()) {
            if idx == (tl ^ 1) {
                let auth_off = LEN * N;
                buf[auth_off..auth_off + N].copy_from_slice(&node);
            }
        }

        let mut height = 0u32;
        let mut tree_idx = idx;
        while sp > 0 && stack_heights[sp - 1] == height {
            sp -= 1;
            let left = stack_nodes[sp];
            height += 1;
            tree_idx >>= 1;
            tree_adrs.set_tree_height(height);
            tree_adrs.set_tree_index(tree_idx);
            node = h_hash(pk_mid, &tree_adrs, &left, &node);

            if let (Some(tl), Some(buf)) = (target_leaf, sig_buf.as_deref_mut()) {
                if height < HP as u32 && tree_idx == ((tl >> height) ^ 1) {
                    let auth_off = (LEN + height as usize) * N;
                    buf[auth_off..auth_off + N].copy_from_slice(&node);
                }
            }
        }

        stack_nodes[sp] = node;
        stack_heights[sp] = height;
        sp += 1;
    }

    stack_nodes[0]
}

/// FIPS 205 Algorithm 11 (`xmss_pkFromSig`), zero heap allocation.
fn xmss_pk_from_sig(
    idx: u32,
    sig_xmss: &[u8],
    msg: &[u8; N],
    pk_mid: &Sha256,
    base_adrs: &Adrs,
) -> [u8; N] {
    let mut wots_adrs = *base_adrs;
    wots_adrs.set_type_and_clear(ADRS_TYPE_WOTS_HASH);
    wots_adrs.set_key_pair_address(idx);

    let mut node = wots_pk_from_sig(&sig_xmss[..LEN * N], msg, pk_mid, &wots_adrs);

    let mut tree_adrs = *base_adrs;
    tree_adrs.set_type_and_clear(ADRS_TYPE_TREE);
    let mut tree_idx = idx;

    for k in 0..HP {
        let auth_off = (LEN + k) * N;
        let mut auth = [0u8; N];
        auth.copy_from_slice(&sig_xmss[auth_off..auth_off + N]);

        tree_adrs.set_tree_height((k + 1) as u32);
        let is_right = ((idx >> k) & 1) == 1;
        tree_idx >>= 1;
        tree_adrs.set_tree_index(tree_idx);

        node = if is_right {
            h_hash(pk_mid, &tree_adrs, &auth, &node)
        } else {
            h_hash(pk_mid, &tree_adrs, &node, &auth)
        };
    }

    node
}

/// FIPS 205 Algorithm 14 (`fors_skGen`).
#[inline]
fn fors_sk_gen(sk_seed: &[u8; N], pk_mid: &Sha256, adrs: &Adrs, idx: u32) -> [u8; N] {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_TYPE_FORS_PRF);
    sk_adrs.set_key_pair_address(adrs.key_pair_address());
    sk_adrs.set_tree_index(idx);
    prf(pk_mid, sk_seed, &sk_adrs)
}

/// Iterative constant-stack FORS signer (FIPS 205 Algorithms 15, 16, 17 combined).
/// Writes `SIG_FORS` (`2,912` bytes) into `sig_out` and returns `PK_FORS` (`16` bytes).
fn fors_sign_and_pk(
    md: &[u8; FORS_MSG_BYTES],
    sk_seed: &[u8; N],
    pk_mid: &Sha256,
    base_adrs: &Adrs,
    sig_out: &mut [u8],
) -> [u8; N] {
    let indices = fors_indices(md);
    let mut roots = [[0u8; N]; K];
    let mut work_adrs = *base_adrs;
    let tree_leaves = 1u32 << A;
    let stride = (1 + A) * N;

    for (tree_i, &target_leaf) in indices.iter().enumerate() {
        let start_idx = (tree_i as u32) * tree_leaves;
        let tree_sig = &mut sig_out[tree_i * stride..(tree_i + 1) * stride];

        let mut stack_nodes = [[0u8; N]; A + 1];
        let mut stack_heights = [0u32; A + 1];
        let mut sp = 0usize;

        for local_idx in 0..tree_leaves {
            let global_idx = start_idx + local_idx;
            let sk_val = fors_sk_gen(sk_seed, pk_mid, base_adrs, global_idx);
            if local_idx == target_leaf {
                tree_sig[0..N].copy_from_slice(&sk_val);
            }

            work_adrs.set_tree_height(0);
            work_adrs.set_tree_index(global_idx);
            let mut node = f_hash(pk_mid, &work_adrs, &sk_val);

            if local_idx == (target_leaf ^ 1) {
                tree_sig[N..2 * N].copy_from_slice(&node);
            }

            let mut height = 0u32;
            let mut cur_local = local_idx;
            let mut cur_global = global_idx;
            while sp > 0 && stack_heights[sp - 1] == height {
                sp -= 1;
                let left = stack_nodes[sp];
                height += 1;
                cur_local >>= 1;
                cur_global >>= 1;
                work_adrs.set_tree_height(height);
                work_adrs.set_tree_index(cur_global);
                node = h_hash(pk_mid, &work_adrs, &left, &node);

                if height < A as u32 && cur_local == ((target_leaf >> height) ^ 1) {
                    let auth_off = (1 + height as usize) * N;
                    tree_sig[auth_off..auth_off + N].copy_from_slice(&node);
                }
            }

            stack_nodes[sp] = node;
            stack_heights[sp] = height;
            sp += 1;
        }

        roots[tree_i] = stack_nodes[0];
    }

    let mut pk_adrs = *base_adrs;
    pk_adrs.set_type_and_clear(ADRS_TYPE_FORS_ROOTS);
    pk_adrs.set_key_pair_address(base_adrs.key_pair_address());
    t_l_hash(pk_mid, &pk_adrs, &roots)
}

/// FIPS 205 Algorithm 17 (`fors_pkFromSig`), zero heap allocation.
fn fors_pk_from_sig(
    sig_fors: &[u8],
    md: &[u8; FORS_MSG_BYTES],
    pk_mid: &Sha256,
    base_adrs: &Adrs,
) -> [u8; N] {
    let indices = fors_indices(md);
    let mut roots = [[0u8; N]; K];
    let mut work_adrs = *base_adrs;
    let tree_leaves = 1u32 << A;
    let stride = (1 + A) * N;

    for (tree_i, &leaf_idx) in indices.iter().enumerate() {
        let tree_sig = &sig_fors[tree_i * stride..(tree_i + 1) * stride];
        let mut sk_val = [0u8; N];
        sk_val.copy_from_slice(&tree_sig[0..N]);

        let mut global_idx = (tree_i as u32) * tree_leaves + leaf_idx;
        work_adrs.set_tree_height(0);
        work_adrs.set_tree_index(global_idx);
        let mut node = f_hash(pk_mid, &work_adrs, &sk_val);

        for j in 0..A {
            let auth_off = (1 + j) * N;
            let mut auth = [0u8; N];
            auth.copy_from_slice(&tree_sig[auth_off..auth_off + N]);

            work_adrs.set_tree_height((j + 1) as u32);
            let is_right = ((leaf_idx >> j) & 1) == 1;
            global_idx >>= 1;
            work_adrs.set_tree_index(global_idx);

            node = if is_right {
                h_hash(pk_mid, &work_adrs, &auth, &node)
            } else {
                h_hash(pk_mid, &work_adrs, &node, &auth)
            };
        }
        roots[tree_i] = node;
    }

    let mut pk_adrs = *base_adrs;
    pk_adrs.set_type_and_clear(ADRS_TYPE_FORS_ROOTS);
    pk_adrs.set_key_pair_address(base_adrs.key_pair_address());
    t_l_hash(pk_mid, &pk_adrs, &roots)
}

fn split_digest(digest: &[u8; M]) -> ([u8; FORS_MSG_BYTES], u64, u32) {
    let mut md = [0u8; FORS_MSG_BYTES];
    md.copy_from_slice(&digest[..FORS_MSG_BYTES]);

    let mut tree_buf = [0u8; 8];
    tree_buf[1..8].copy_from_slice(&digest[FORS_MSG_BYTES..FORS_MSG_BYTES + TREE_IDX_BYTES]);
    let idx_tree = u64::from_be_bytes(tree_buf) & TREE_IDX_MASK;

    let idx_leaf = u16::from_be_bytes([digest[28], digest[29]]) as u32 & LEAF_IDX_MASK;
    (md, idx_tree, idx_leaf)
}

/// FIPS 205 Algorithm 18 (`slh_keygen_internal`).
pub fn slh_keygen_internal(
    sk_seed: [u8; N],
    sk_prf: [u8; N],
    pk_seed: [u8; N],
) -> (SecretKey, PublicKey) {
    let pk_mid = Sha256::from_pk_seed_block(&pk_seed);
    let mut adrs = Adrs::default();
    adrs.set_layer_address((D - 1) as u32);
    let pk_root = xmss_treehash(&sk_seed, &pk_mid, &adrs, None);
    let sk = SecretKey {
        sk_seed,
        sk_prf,
        pk_seed,
        pk_root,
    };
    let pk = sk.public_key();
    (sk, pk)
}

/// External key generation wrapper accepting explicit 48-byte seed material (`SK.seed || SK.prf || PK.seed`).
pub fn slh_keygen(sk_seed: [u8; N], sk_prf: [u8; N], pk_seed: [u8; N]) -> (SecretKey, PublicKey) {
    slh_keygen_internal(sk_seed, sk_prf, pk_seed)
}

fn slh_sign_chunks(
    msg_chunks: &[&[u8]],
    sk: &SecretKey,
    addrnd: Option<[u8; N]>,
) -> [u8; SIG_BYTES] {
    let pk_mid = Sha256::from_pk_seed_block(&sk.pk_seed);
    let opt_rand = addrnd.unwrap_or(sk.pk_seed);
    let r = prf_msg(&sk.sk_prf, &opt_rand, msg_chunks);
    let digest = h_msg(&r, &sk.pk_seed, &sk.pk_root, msg_chunks);
    let (md, mut idx_tree, mut idx_leaf) = split_digest(&digest);

    let mut sig = [0u8; SIG_BYTES];
    sig[0..N].copy_from_slice(&r);

    let mut fors_adrs = Adrs::default();
    fors_adrs.set_tree_address(idx_tree);
    fors_adrs.set_type_and_clear(ADRS_TYPE_FORS_TREE);
    fors_adrs.set_key_pair_address(idx_leaf);

    let mut root = fors_sign_and_pk(
        &md,
        &sk.sk_seed,
        &pk_mid,
        &fors_adrs,
        &mut sig[N..N + FORS_SIG_BYTES],
    );

    let ht_base = N + FORS_SIG_BYTES;
    for layer in 0..D {
        let mut layer_adrs = Adrs::default();
        layer_adrs.set_layer_address(layer as u32);
        layer_adrs.set_tree_address(idx_tree);

        let off = ht_base + layer * XMSS_SIG_BYTES;
        let xmss_sig_slice = &mut sig[off..off + XMSS_SIG_BYTES];
        root = xmss_treehash(
            &sk.sk_seed,
            &pk_mid,
            &layer_adrs,
            Some((idx_leaf, &root, xmss_sig_slice)),
        );

        if layer + 1 < D {
            idx_leaf = (idx_tree as u32) & LEAF_IDX_MASK;
            idx_tree >>= HP;
        }
    }

    sig
}

fn slh_verify_chunks(msg_chunks: &[&[u8]], sig: &[u8], pk: &PublicKey) -> bool {
    if sig.len() != SIG_BYTES {
        return false;
    }

    let pk_mid = Sha256::from_pk_seed_block(&pk.pk_seed);
    let mut r = [0u8; N];
    r.copy_from_slice(&sig[0..N]);

    let digest = h_msg(&r, &pk.pk_seed, &pk.pk_root, msg_chunks);
    let (md, mut idx_tree, mut idx_leaf) = split_digest(&digest);

    let mut fors_adrs = Adrs::default();
    fors_adrs.set_tree_address(idx_tree);
    fors_adrs.set_type_and_clear(ADRS_TYPE_FORS_TREE);
    fors_adrs.set_key_pair_address(idx_leaf);

    let mut node = fors_pk_from_sig(&sig[N..N + FORS_SIG_BYTES], &md, &pk_mid, &fors_adrs);

    let ht_base = N + FORS_SIG_BYTES;
    for layer in 0..D {
        let mut layer_adrs = Adrs::default();
        layer_adrs.set_layer_address(layer as u32);
        layer_adrs.set_tree_address(idx_tree);

        let off = ht_base + layer * XMSS_SIG_BYTES;
        node = xmss_pk_from_sig(
            idx_leaf,
            &sig[off..off + XMSS_SIG_BYTES],
            &node,
            &pk_mid,
            &layer_adrs,
        );

        if layer + 1 < D {
            idx_leaf = (idx_tree as u32) & LEAF_IDX_MASK;
            idx_tree >>= HP;
        }
    }

    ct_eq(&node, &pk.pk_root)
}

/// FIPS 205 Algorithm 19 (`slh_sign_internal`).
pub fn slh_sign_internal(msg: &[u8], sk: &SecretKey, addrnd: Option<[u8; N]>) -> [u8; SIG_BYTES] {
    slh_sign_chunks(&[msg], sk, addrnd)
}

/// FIPS 205 Algorithm 20 (`slh_verify_internal`). Zero heap allocation; never panics.
pub fn slh_verify_internal(msg: &[u8], sig: &[u8], pk: &PublicKey) -> bool {
    slh_verify_chunks(&[msg], sig, pk)
}

/// FIPS 205 Algorithm 22 (`slh_sign`) pure external mode (deterministic when `addrnd == None`,
/// hedged when `addrnd == Some(...)`). Prepends domain byte `0x00 || ctx.len() as u8 || ctx`.
pub fn slh_sign_with_randomness(
    msg: &[u8],
    ctx: &[u8],
    sk: &SecretKey,
    addrnd: Option<[u8; N]>,
) -> Result<[u8; SIG_BYTES], SlhDsaError> {
    if ctx.len() > MAX_CTX_BYTES {
        return Err(SlhDsaError::ContextTooLong);
    }
    let domain = [0x00u8, ctx.len() as u8];
    Ok(slh_sign_chunks(&[&domain, ctx, msg], sk, addrnd))
}

/// Deterministic FIPS 205 Algorithm 22 (`slh_sign`) pure external mode.
pub fn slh_sign(msg: &[u8], ctx: &[u8], sk: &SecretKey) -> Result<[u8; SIG_BYTES], SlhDsaError> {
    slh_sign_with_randomness(msg, ctx, sk, None)
}

/// FIPS 205 Algorithm 24 (`slh_verify`) pure external mode.
/// Returns `false` if `ctx.len() > 255`, `sig.len() != 7,856`, or verification fails.
/// Zero heap allocation; never panics.
pub fn slh_verify(msg: &[u8], sig: &[u8], ctx: &[u8], pk: &PublicKey) -> bool {
    if ctx.len() > MAX_CTX_BYTES {
        return false;
    }
    let domain = [0x00u8, ctx.len() as u8];
    slh_verify_chunks(&[&domain, ctx, msg], sig, pk)
}
