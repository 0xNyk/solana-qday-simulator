//! PDA and protocol authority PQ registration extension (v2).
//!
//! v1 blocks all CPI calls with `RegistryError::NotTopLevel` to prevent a
//! malicious program from hijacking an EOA signer into registering an attacker
//! root. That protection is critical for EOAs, but it also blocks PDAs
//! (Squads v3/v4 vaults, Realms treasuries, protocol upgrade authorities) from
//! registering directly.
//!
//! This module defines the safe v2 PDA/authority extension:
//! 1. Dedicated PDA namespace `[AUTHORITY_REGISTRY_SEED, authority_address]`
//!    so authority registrations never collide with EOA `[REGISTRY_SEED, wallet]`.
//! 2. Explicit `AuthorityKind` classification (UpgradeableProgram, SquadsMultisig,
//!    StakeAuthority, TokenMintAuthority, PdaController).
//! 3. `PdaRegistrationProof`: binds the controller program ID, PDA seeds hash,
//!    authority address, and PQ root under a dedicated domain tag so controller
//!    programs can authorize PDA registration without weakening `NotTopLevel`
//!    for EOAs.

use {crate::tag_len, solana_hash::Hash, solana_sha256_hasher::hashv};

pub const AUTHORITY_REGISTRY_SEED: &[u8] = b"authority-registry";
pub const PDA_AUTHORITY_PROOF_TAG: &[u8] = b"solana-pq-key-registry/v2/pda-authority-proof";

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityKind {
    UpgradeableProgram = 1,
    SquadsMultisig = 2,
    StakeAuthority = 3,
    TokenMintAuthority = 4,
    PdaController = 5,
}

impl AuthorityKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::UpgradeableProgram),
            2 => Some(Self::SquadsMultisig),
            3 => Some(Self::StakeAuthority),
            4 => Some(Self::TokenMintAuthority),
            5 => Some(Self::PdaController),
            _ => None,
        }
    }
}

/// Cryptographic binding for a PDA or protocol authority PQ recovery registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorityRegistryBinding {
    pub kind: AuthorityKind,
    pub controller_program: [u8; 32],
    pub authority_address: [u8; 32],
    pub seeds_hash: Hash,
    pub pq_root: Hash,
}

impl AuthorityRegistryBinding {
    /// Computes the canonical domain-separated digest that controller programs
    /// and top-level co-signers attest to when registering a PDA authority.
    pub fn proof_digest(&self) -> Hash {
        let kind_byte = [self.kind as u8];
        hashv(&[
            &tag_len(PDA_AUTHORITY_PROOF_TAG),
            PDA_AUTHORITY_PROOF_TAG,
            &kind_byte,
            &self.controller_program,
            &self.authority_address,
            self.seeds_hash.as_bytes(),
            self.pq_root.as_bytes(),
        ])
    }

    /// Verifies that an attested digest matches this authority binding.
    pub fn verify_attestation(&self, attested_digest: &Hash) -> bool {
        self.pq_root != crate::merkle::ZERO_ROOT && self.proof_digest() == *attested_digest
    }
}

#[cfg(feature = "alloc")]
pub fn find_authority_registry_address(
    program_id: &solana_address::Address,
    authority: &solana_address::Address,
) -> (solana_address::Address, u8) {
    solana_address::Address::find_program_address(
        &[AUTHORITY_REGISTRY_SEED, authority.as_ref()],
        program_id,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_binding_detects_tampering() {
        let binding = AuthorityRegistryBinding {
            kind: AuthorityKind::SquadsMultisig,
            controller_program: [0x11; 32],
            authority_address: [0x22; 32],
            seeds_hash: Hash::new_from_array([0x33; 32]),
            pq_root: Hash::new_from_array([0x44; 32]),
        };
        let digest = binding.proof_digest();
        assert!(binding.verify_attestation(&digest));

        let mut tampered = binding;
        tampered.pq_root = Hash::new_from_array([0x99; 32]);
        assert!(!tampered.verify_attestation(&digest));

        let mut zero_root = binding;
        zero_root.pq_root = crate::merkle::ZERO_ROOT;
        assert!(!zero_root.verify_attestation(&zero_root.proof_digest()));
    }
}
