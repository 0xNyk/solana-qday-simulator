//! Update lock and v2 payload-bound commit-reveal protection.
//!
//! v1 `Update` and `Close` accept a bearer `unlock` unbound to the target
//! payload (`new_root`, `next_lock`, or `destination`). If Ed25519 weakens
//! or an offline-signed tx leaks, a leader/gossip observer can front-run with
//! their own `new_root` or `destination`.
//!
//! v2 fixes this via two-step commit-reveal with payload binding and an
//! optional slot timelock:
//!
//! ```text
//! payload_binding = SHA256(tag(UPDATE_BINDING_TAG) || wallet || new_root || next_lock_nonce || next_lock)
//! commit          = SHA256(tag(COMMIT_TAG) || unlock || payload_binding)
//! ```
//!
//! Step 1 (`CommitAction`) stores `commit` on chain without revealing `unlock`.
//! Step 2 (`RevealUpdate` / `RevealClose`) runs after `timelock_slots` and
//! verifies both `lock_of(unlock) == reg.lock` and `commit_hash(unlock, binding) == reg.pending_commit`.

use {crate::tag_len, solana_hash::Hash, solana_sha256_hasher::hashv};

pub const UNLOCK_TAG: &[u8] = b"solana-pq-key-registry/v1/unlock";
pub const LOCK_TAG: &[u8] = b"solana-pq-key-registry/v1/lock";

/// v2 domain separation tags for payload-bound commit-reveal.
pub const UPDATE_BINDING_TAG: &[u8] = b"solana-pq-key-registry/v2/update-binding";
pub const CLOSE_BINDING_TAG: &[u8] = b"solana-pq-key-registry/v2/close-binding";
pub const COMMIT_TAG: &[u8] = b"solana-pq-key-registry/v2/commit";

/// The nonce an unlock is derived from.
pub type LockNonce = [u8; 16];

/// The all-zero lock, which `Create` and `Update` refuse to store.
pub const ZERO_LOCK: Hash = Hash::new_from_array([0u8; 32]);

/// The all-zero commit, representing no pending commit-reveal action.
pub const ZERO_COMMIT: Hash = Hash::new_from_array([0u8; 32]);

/// The lock that `unlock` opens.
pub fn lock_of(unlock: &[u8; 32]) -> Hash {
    hashv(&[&tag_len(LOCK_TAG), LOCK_TAG, unlock])
}

/// Cryptographic binding for a v2 `RevealUpdate` payload.
pub fn update_binding(
    wallet: &[u8; 32],
    new_root: &Hash,
    next_lock_nonce: &LockNonce,
    next_lock: &Hash,
) -> Hash {
    hashv(&[
        &tag_len(UPDATE_BINDING_TAG),
        UPDATE_BINDING_TAG,
        wallet,
        new_root.as_bytes(),
        next_lock_nonce,
        next_lock.as_bytes(),
    ])
}

/// Cryptographic binding for a v2 `RevealClose` payload.
pub fn close_binding(wallet: &[u8; 32], destination: &[u8; 32]) -> Hash {
    hashv(&[
        &tag_len(CLOSE_BINDING_TAG),
        CLOSE_BINDING_TAG,
        wallet,
        destination,
    ])
}

/// Commit hash stored in `CommitAction`, binding the secret `unlock` to a
/// specific `Update` or `Close` payload without revealing `unlock`.
pub fn commit_hash(unlock: &[u8; 32], payload_binding: &Hash) -> Hash {
    hashv(&[
        &tag_len(COMMIT_TAG),
        COMMIT_TAG,
        unlock,
        payload_binding.as_bytes(),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Computed independently with Python's `hashlib`.
    #[test]
    fn vector() {
        let mut unlock = [0u8; 32];
        hex::decode_to_slice(
            "619cbffa15038e72694654973437a7a7c70a428bcf0da992e1b81b8db4c5563b",
            &mut unlock,
        )
        .unwrap();
        assert_eq!(
            hex::encode(lock_of(&unlock)),
            "9a08104f66c8bfdc4b2ef92710cdcaa9ceaeb68ecaf6e0bdb402f21cf4df69ae"
        );
    }

    #[test]
    fn bound_commit_blocks_front_running_substitution() {
        let wallet = [0x11u8; 32];
        let unlock = [0x22u8; 32];
        let legit_root = Hash::new_from_array([0x33u8; 32]);
        let attacker_root = Hash::new_from_array([0x99u8; 32]);
        let next_nonce = [0x44u8; 16];
        let next_lock = Hash::new_from_array([0x55u8; 32]);

        let legit_binding = update_binding(&wallet, &legit_root, &next_nonce, &next_lock);
        let legit_commit = commit_hash(&unlock, &legit_binding);

        // Even if attacker intercepts `unlock` during reveal, substituting `attacker_root`
        // produces a different commit hash and fails on-chain verification.
        let hijacked_binding = update_binding(&wallet, &attacker_root, &next_nonce, &next_lock);
        let hijacked_commit = commit_hash(&unlock, &hijacked_binding);
        assert_ne!(legit_commit, hijacked_commit);

        // Same for Close destination substitution.
        let legit_dest = [0x66u8; 32];
        let attacker_dest = [0x77u8; 32];
        assert_ne!(
            commit_hash(&unlock, &close_binding(&wallet, &legit_dest)),
            commit_hash(&unlock, &close_binding(&wallet, &attacker_dest)),
        );
    }
}
