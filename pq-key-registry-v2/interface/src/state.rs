//! Registry account layouts (v1 114 B and v2 162 B).
//!
//! One registry account per wallet, at PDA `[REGISTRY_SEED, wallet]`.

#[cfg(feature = "wincode")]
use wincode::{SchemaRead, SchemaWrite};
use {
    crate::lock::{LockNonce, ZERO_COMMIT},
    solana_hash::Hash,
};

pub const ACCOUNT_VERSION: u8 = 1;
pub const ACCOUNT_LEN: usize = 114;

pub const ACCOUNT_VERSION_V2: u8 = 2;
pub const ACCOUNT_LEN_V2: usize = 162;

#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
pub struct Registry {
    pub account_version: u8,
    pub bump: u8,
    pub wallet: [u8; 32],
    pub root: Hash,
    pub lock_nonce: LockNonce,
    pub lock: Hash,
}

const _: () = assert!(core::mem::size_of::<Registry>() == ACCOUNT_LEN);

/// v2 Registry account with payload-bound commit-reveal and configurable slot timelock.
///
/// ```text
/// off  size  field
///   0     1  account_version      (= ACCOUNT_VERSION_V2 = 2)
///   1     1  bump
///   2    32  wallet
///  34    32  root
///  66    16  lock_nonce
///  82    32  lock
/// 114     8  timelock_slots       (u64 LE; 0 = immediate commit-reveal, >0 = slot delay)
/// 122    32  pending_commit       (ZERO_COMMIT when idle)
/// 154     8  pending_commit_slot  (u64 LE; slot when CommitAction landed)
/// ```
#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
pub struct RegistryV2 {
    pub account_version: u8,
    pub bump: u8,
    pub wallet: [u8; 32],
    pub root: Hash,
    pub lock_nonce: LockNonce,
    pub lock: Hash,
    pub timelock_slots: [u8; 8],
    pub pending_commit: Hash,
    pub pending_commit_slot: [u8; 8],
}

const _: () = assert!(core::mem::size_of::<RegistryV2>() == ACCOUNT_LEN_V2);

impl RegistryV2 {
    pub fn timelock_slots(&self) -> u64 {
        u64::from_le_bytes(self.timelock_slots)
    }

    pub fn pending_commit_slot(&self) -> u64 {
        u64::from_le_bytes(self.pending_commit_slot)
    }

    pub fn has_pending_commit(&self) -> bool {
        self.pending_commit != ZERO_COMMIT
    }

    pub fn is_timelock_elapsed(&self, current_slot: u64) -> bool {
        if !self.has_pending_commit() {
            return false;
        }
        current_slot >= self.pending_commit_slot().saturating_add(self.timelock_slots())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_timelock_checks() {
        let mut reg = RegistryV2 {
            account_version: ACCOUNT_VERSION_V2,
            bump: 254,
            wallet: [1u8; 32],
            root: Hash::new_from_array([2u8; 32]),
            lock_nonce: [3u8; 16],
            lock: Hash::new_from_array([4u8; 32]),
            timelock_slots: 150u64.to_le_bytes(),
            pending_commit: ZERO_COMMIT,
            pending_commit_slot: 0u64.to_le_bytes(),
        };
        assert!(!reg.has_pending_commit());
        assert!(!reg.is_timelock_elapsed(1000));

        reg.pending_commit = Hash::new_from_array([9u8; 32]);
        reg.pending_commit_slot = 500u64.to_le_bytes();
        assert!(reg.has_pending_commit());
        assert!(!reg.is_timelock_elapsed(649));
        assert!(reg.is_timelock_elapsed(650));
        assert!(reg.is_timelock_elapsed(900));
    }
}
