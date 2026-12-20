#![allow(dead_code)]
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Dedicated TxV2 recovery scheme discriminant for post-Q-Day registry recovery (SIMD-0782).
pub const QDAY_RECOVERY_SCHEME_DISCRIMINANT: u8 = 0xFE;

/// Exact pq-key-registry v1/v2 constants and SHA-256 domain separation tags.
pub const REGISTRY_SEED: &[u8] = b"registry";
pub const LEAF_TAG: &[u8] = b"solana-pq-key-registry/v1/leaf";
pub const NODE_TAG: &[u8] = b"solana-pq-key-registry/v1/node";
pub const ROOT_TAG: &[u8] = b"solana-pq-key-registry/v1/root";
pub const QDAY_HARD_FORK_DOMAIN_TAG: &[u8] = b"solana-qday-recovery/v1/hard-fork";

/// Exact Merkle tree depth from solana-program/pq-key-registry (2^5 = 32 leaves).
pub const TREE_HEIGHT: usize = 5;
pub const NUM_LEAVES: usize = 1 << TREE_HEIGHT;

pub const ACCOUNT_VERSION_V1: u8 = 1;
pub const ACCOUNT_VERSION_V2: u8 = 2;
pub const ACCOUNT_LEN_V1: usize = 114;
pub const ACCOUNT_LEN_V2: usize = 162;

pub const TX_V2_SIMD0742_MAX_SIZE: usize = 8_192;
pub const TX_V2_SOLANA30_MAX_SIZE: usize = 12_288;

pub type Pubkey = [u8; 32];
pub type Hash32 = [u8; 32];

pub fn sha256_slices(slices: &[&[u8]]) -> Hash32 {
    let mut hasher = Sha256::new();
    for s in slices {
        hasher.update(s);
    }
    let out = hasher.finalize();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

#[inline]
fn tag_len(tag: &[u8]) -> [u8; 1] {
    [tag.len() as u8]
}

#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub enum RecoverySchemeId {
    MlDsa44 = 0x0101,
    FnDsa512 = 0x0201,
    SlhDsaSha2_128s = 0x0301,
}

impl RecoverySchemeId {
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x0101 => Some(Self::MlDsa44),
            0x0201 => Some(Self::FnDsa512),
            0x0301 => Some(Self::SlhDsaSha2_128s),
            _ => None,
        }
    }

    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    pub const fn simd0759_code(self) -> &'static str {
        match self {
            Self::MlDsa44 => "0x01",
            Self::FnDsa512 => "0x02",
            Self::SlhDsaSha2_128s => "0x03",
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::FnDsa512 => "FN-DSA-512",
            Self::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
        }
    }

    pub const fn crate_label(self) -> &'static str {
        match self {
            Self::MlDsa44 => "fips204 0.4 (FIPS 204)",
            Self::FnDsa512 => "tide-fn-dsa 0.5.0 (FIPS 206 padded)",
            Self::SlhDsaSha2_128s => "fips205 0.5.0 (FIPS 205)",
        }
    }

    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1_312,
            Self::FnDsa512 => 897,
            Self::SlhDsaSha2_128s => 32,
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2_420,
            Self::FnDsa512 => 666,
            Self::SlhDsaSha2_128s => 7_856,
        }
    }

    pub const fn recovery_witness_len(self, key_set_len: usize) -> usize {
        key_set_len + 4 + TREE_HEIGHT * 32 + self.public_key_len() + self.signature_len()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum QDayRecoveryError {
    Ed25519DisabledAfterQDay,
    RecoveryFeatureNotActive,
    WireBudgetExceeded { wire_bytes: usize, max_tx_bytes: usize },
    InvalidProofDepth { got: usize, expected: usize },
    NonCanonicalKeySet,
    KeyNotInKeySet,
    InvalidPublicKeyLength { got: usize, expected: usize },
    InvalidSignatureLength { got: usize, expected: usize },
    InvalidPqSignature,
    InvalidEd25519Signature,
    RegistryAccountNotFound,
    RegistryInvalidOwner,
    RegistryInvalidAccountData,
    RegistryWalletMismatch,
    RegistryRootMismatch,
    ReplayNonceMismatch { got: u64, expected: u64 },
    ExecutionFailed,
}

/// Canonical EncodedKeySet parser matching solana-pq-key-registry-interface.
pub struct CanonicalKeySet<'a>(&'a [u8]);

impl<'a> CanonicalKeySet<'a> {
    pub fn encode_default_3_schemes() -> Vec<u8> {
        let mut out = Vec::with_capacity(10);
        out.push(3u8);
        for &(scheme, count) in &[
            (RecoverySchemeId::MlDsa44, 1u8),
            (RecoverySchemeId::FnDsa512, 1u8),
            (RecoverySchemeId::SlhDsaSha2_128s, 1u8),
        ] {
            out.extend_from_slice(&scheme.to_u16().to_le_bytes());
            out.push(count);
        }
        out
    }

    pub fn parse(bytes: &'a [u8]) -> Result<Self, QDayRecoveryError> {
        let Some((&count, rest)) = bytes.split_first() else {
            return Err(QDayRecoveryError::NonCanonicalKeySet);
        };
        let n = usize::from(count);
        if n == 0 || rest.len() != n * 3 {
            return Err(QDayRecoveryError::NonCanonicalKeySet);
        }
        let mut prev_id: Option<u16> = None;
        let mut total_keys = 0usize;
        let mut has_ml_dsa_44 = false;
        for chunk in rest.chunks_exact(3) {
            let id = u16::from_le_bytes([chunk[0], chunk[1]]);
            let k_count = usize::from(chunk[2]);
            let Some(scheme) = RecoverySchemeId::from_u16(id) else {
                return Err(QDayRecoveryError::NonCanonicalKeySet);
            };
            if k_count == 0 {
                return Err(QDayRecoveryError::NonCanonicalKeySet);
            }
            if let Some(prev) = prev_id {
                if id <= prev {
                    return Err(QDayRecoveryError::NonCanonicalKeySet);
                }
            }
            prev_id = Some(id);
            total_keys += k_count;
            if total_keys > NUM_LEAVES {
                return Err(QDayRecoveryError::NonCanonicalKeySet);
            }
            if scheme == RecoverySchemeId::MlDsa44 {
                has_ml_dsa_44 = true;
            }
        }
        if !has_ml_dsa_44 {
            return Err(QDayRecoveryError::NonCanonicalKeySet);
        }
        Ok(Self(bytes))
    }

    pub fn leaf_index(&self, target: RecoverySchemeId, key_index: u16) -> Option<usize> {
        let mut offset = 0usize;
        for chunk in self.0[1..].chunks_exact(3) {
            let id = u16::from_le_bytes([chunk[0], chunk[1]]);
            let count = usize::from(chunk[2]);
            if id == target.to_u16() {
                let idx = usize::from(key_index);
                return if idx < count { Some(offset + idx) } else { None };
            }
            offset += count;
        }
        None
    }
}

pub fn public_key_hash(pk: &[u8]) -> Hash32 {
    sha256_slices(&[pk])
}

pub fn leaf_hash(scheme: RecoverySchemeId, key_index: u16, pk_hash: &Hash32) -> Hash32 {
    sha256_slices(&[
        &tag_len(LEAF_TAG),
        LEAF_TAG,
        &scheme.to_u16().to_le_bytes(),
        &key_index.to_le_bytes(),
        pk_hash,
    ])
}

pub fn node_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    sha256_slices(&[&tag_len(NODE_TAG), NODE_TAG, left, right])
}

pub fn registered_root(wallet: &Pubkey, key_set: &[u8], tree_root: &Hash32) -> Hash32 {
    sha256_slices(&[&tag_len(ROOT_TAG), ROOT_TAG, wallet, key_set, tree_root])
}

pub fn build_merkle_tree(leaves: &[(RecoverySchemeId, u16, &[u8])]) -> (Hash32, Vec<Hash32>) {
    let mut level = vec![[0u8; 32]; NUM_LEAVES];
    for (i, &(scheme, key_index, pk)) in leaves.iter().enumerate().take(NUM_LEAVES) {
        level[i] = leaf_hash(scheme, key_index, &public_key_hash(pk));
    }
    let leaf_hashes = level.clone();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(node_hash(&pair[0], &pair[1]));
        }
        level = next;
    }
    (level[0], leaf_hashes)
}

pub fn merkle_proof_for_leaf(leaf_hashes: &[Hash32], mut idx: usize) -> Vec<Hash32> {
    let mut level = leaf_hashes.to_vec();
    let mut proof = Vec::with_capacity(TREE_HEIGHT);
    for _ in 0..TREE_HEIGHT {
        let sibling_idx = idx ^ 1;
        proof.push(level[sibling_idx]);
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(node_hash(&pair[0], &pair[1]));
        }
        level = next;
        idx >>= 1;
    }
    proof
}

pub fn recompute_tree_root(leaf: Hash32, proof: &[Hash32], mut idx: usize) -> Hash32 {
    let mut cur = leaf;
    for sibling in proof {
        cur = if idx & 1 == 0 {
            node_hash(&cur, sibling)
        } else {
            node_hash(sibling, &cur)
        };
        idx >>= 1;
    }
    cur
}

pub fn recovery_signing_payload(fork_id: &Hash32, wallet: &Pubkey, message: &[u8]) -> Hash32 {
    sha256_slices(&[
        &tag_len(QDAY_HARD_FORK_DOMAIN_TAG),
        QDAY_HARD_FORK_DOMAIN_TAG,
        fork_id,
        wallet,
        message,
    ])
}

pub fn derive_registry_pda(program_id: &Pubkey, wallet: &Pubkey) -> (Pubkey, u8) {
    let bump = 255u8;
    let pda = sha256_slices(&[
        REGISTRY_SEED,
        wallet,
        &[bump],
        program_id,
        b"ProgramDerivedAddress",
    ]);
    (pda, bump)
}

pub fn encode_registry_account_v2(
    bump: u8,
    wallet: &Pubkey,
    root: &Hash32,
    lock: &Hash32,
    nonce: u64,
    slot: u64,
) -> Vec<u8> {
    let mut data = vec![0u8; ACCOUNT_LEN_V2];
    data[0] = ACCOUNT_VERSION_V2;
    data[1] = bump;
    data[2..34].copy_from_slice(wallet);
    data[34..66].copy_from_slice(root);
    data[66..98].copy_from_slice(lock);
    data[98..106].copy_from_slice(&nonce.to_le_bytes());
    data[106..114].copy_from_slice(&slot.to_le_bytes());
    data
}

pub fn decode_registry_account(data: &[u8]) -> Result<(u8, Pubkey, Hash32), QDayRecoveryError> {
    if data.len() != ACCOUNT_LEN_V1 && data.len() != ACCOUNT_LEN_V2 {
        return Err(QDayRecoveryError::RegistryInvalidAccountData);
    }
    let version = data[0];
    if version != ACCOUNT_VERSION_V1 && version != ACCOUNT_VERSION_V2 {
        return Err(QDayRecoveryError::RegistryInvalidAccountData);
    }
    let mut wallet = [0u8; 32];
    wallet.copy_from_slice(&data[2..34]);
    let mut root = [0u8; 32];
    root.copy_from_slice(&data[34..66]);
    Ok((version, wallet, root))
}
