//! Signature scheme identifiers and key tree dimensions.
//!
//! Every distinct parameter set gets its own ID. An ID fixes how a key pair
//! is generated from its seed and how the public key is encoded. IDs are
//! never reused: if either changes, the new behavior gets a new ID (for
//! example, final FIPS 206 FN-DSA will not reuse the FN-DSA-R3 IDs).
//! Signature formats matter only to the patched runtime and are not part of
//! the registry protocol; the sizes here are for estimates.

/// Height of the key tree.
pub const TREE_HEIGHT: usize = 5;
/// Number of leaves in the key tree, i.e. the maximum number of committed
/// keys.
///
/// Positions are not tied to schemes: each leaf hash binds its own scheme ID
/// and key index, so any scheme can occupy any leaf.
pub const NUM_LEAVES: usize = 1 << TREE_HEIGHT;

/// Signature scheme identifier, encoded as a little-endian `u16`.
///
/// The high byte is the family and the low byte is the parameter set. `0` is
/// reserved for "none".
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SchemeId {
    // ML-DSA (FIPS 204)
    MlDsa44 = 0x0101,
    MlDsa65 = 0x0102,
    MlDsa87 = 0x0103,
    // FN-DSA-R3: Falcon as submitted to round 3 of the NIST PQC process,
    // defined by its reference implementation; docs/PROTOCOL.md fixes how a
    // seed drives keygen. Final FIPS 206 FN-DSA gets new IDs (0x0211..).
    FnDsaR3_512 = 0x0201,
    FnDsaR3_1024 = 0x0202,
    // SLH-DSA (FIPS 205), "small" parameter sets
    SlhDsaSha2_128s = 0x0301,
    SlhDsaShake128s = 0x0302,
    SlhDsaSha2_192s = 0x0303,
    SlhDsaShake192s = 0x0304,
    SlhDsaSha2_256s = 0x0305,
    SlhDsaShake256s = 0x0306,
}

impl SchemeId {
    pub const ALL: [SchemeId; 11] = [
        SchemeId::MlDsa44,
        SchemeId::MlDsa65,
        SchemeId::MlDsa87,
        SchemeId::FnDsaR3_512,
        SchemeId::FnDsaR3_1024,
        SchemeId::SlhDsaSha2_128s,
        SchemeId::SlhDsaShake128s,
        SchemeId::SlhDsaSha2_192s,
        SchemeId::SlhDsaShake192s,
        SchemeId::SlhDsaSha2_256s,
        SchemeId::SlhDsaShake256s,
    ];

    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    pub fn from_u16(v: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.to_u16() == v)
    }

    /// Human-readable name, as written in key files (e.g. `MlDsa44`).
    pub const fn name(self) -> &'static str {
        match self {
            SchemeId::MlDsa44 => "MlDsa44",
            SchemeId::MlDsa65 => "MlDsa65",
            SchemeId::MlDsa87 => "MlDsa87",
            SchemeId::FnDsaR3_512 => "FnDsaR3_512",
            SchemeId::FnDsaR3_1024 => "FnDsaR3_1024",
            SchemeId::SlhDsaSha2_128s => "SlhDsaSha2_128s",
            SchemeId::SlhDsaShake128s => "SlhDsaShake128s",
            SchemeId::SlhDsaSha2_192s => "SlhDsaSha2_192s",
            SchemeId::SlhDsaShake192s => "SlhDsaShake192s",
            SchemeId::SlhDsaSha2_256s => "SlhDsaSha2_256s",
            SchemeId::SlhDsaShake256s => "SlhDsaShake256s",
        }
    }

    /// Encoded public key length in bytes.
    pub const fn public_key_len(self) -> usize {
        match self {
            SchemeId::MlDsa44 => 1312,
            SchemeId::MlDsa65 => 1952,
            SchemeId::MlDsa87 => 2592,
            SchemeId::FnDsaR3_512 => 897,
            SchemeId::FnDsaR3_1024 => 1793,
            SchemeId::SlhDsaSha2_128s | SchemeId::SlhDsaShake128s => 32,
            SchemeId::SlhDsaSha2_192s | SchemeId::SlhDsaShake192s => 48,
            SchemeId::SlhDsaSha2_256s | SchemeId::SlhDsaShake256s => 64,
        }
    }

    /// Maximum encoded signature length in bytes.
    pub const fn max_signature_len(self) -> usize {
        match self {
            SchemeId::MlDsa44 => 2420,
            SchemeId::MlDsa65 => 3309,
            SchemeId::MlDsa87 => 4627,
            SchemeId::FnDsaR3_512 => 752,
            SchemeId::FnDsaR3_1024 => 1462,
            SchemeId::SlhDsaSha2_128s | SchemeId::SlhDsaShake128s => 7856,
            SchemeId::SlhDsaSha2_192s | SchemeId::SlhDsaShake192s => 16224,
            SchemeId::SlhDsaSha2_256s | SchemeId::SlhDsaShake256s => 29792,
        }
    }

    /// Length of the seed fed to the scheme's deterministic key generation.
    ///
    /// - ML-DSA: 32 bytes, passed as the input `ξ` (xi) to FIPS 204
    ///   `ML-DSA.KeyGen_internal(ξ)`.
    /// - SLH-DSA: `3n` bytes, split into the inputs `SK.seed`, `SK.prf` and
    ///   `PK.seed` of FIPS 205 `slh_keygen_internal`.
    /// - FN-DSA-R3: 48 bytes, injected into the round-3 reference's SHAKE256
    ///   PRNG, which is the only randomness in key generation, as in its
    ///   `crypto_sign_keypair` (see [`docs/PROTOCOL.md`](https://github.com/solana-program/pq-key-registry/blob/main/docs/PROTOCOL.md#signature-schemes)).
    pub const fn keygen_seed_len(self) -> usize {
        match self {
            SchemeId::MlDsa44 | SchemeId::MlDsa65 | SchemeId::MlDsa87 => 32,
            SchemeId::FnDsaR3_512 | SchemeId::FnDsaR3_1024 => 48,
            SchemeId::SlhDsaSha2_128s | SchemeId::SlhDsaShake128s => 48,
            SchemeId::SlhDsaSha2_192s | SchemeId::SlhDsaShake192s => 72,
            SchemeId::SlhDsaSha2_256s | SchemeId::SlhDsaShake256s => 96,
        }
    }
}

/// The ID in hex, as written in key sets and key files: `0x0101`.
impl core::fmt::Display for SchemeId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "0x{:04x}", self.to_u16())
    }
}

/// The string is not a known scheme ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownScheme;

impl core::fmt::Display for UnknownScheme {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("unknown scheme ID")
    }
}

/// Parses a hex ID, with or without `0x`: `0x0101` or `0101`.
impl core::str::FromStr for SchemeId {
    type Err = UnknownScheme;

    fn from_str(s: &str) -> Result<Self, UnknownScheme> {
        let hex = s.strip_prefix("0x").unwrap_or(s);
        u16::from_str_radix(hex, 16)
            .ok()
            .and_then(Self::from_u16)
            .ok_or(UnknownScheme)
    }
}


/// Solana transaction wire-size limits relevant to post-Q-Day recovery spends.
pub const TX_V1_MAX_SIZE: usize = 4_096;
pub const TX_V2_SIMD0742_MAX_SIZE: usize = 8_192;
pub const TX_V2_SOLANA30_MAX_SIZE: usize = 12_288;

/// Default `EncodedKeySet` byte length (1x ML-DSA-44, 1x FN-DSA-R3-512, 1x SLH-DSA-SHA2-128s).
pub const DEFAULT_KEY_SET_LEN: usize = 10;

/// Fixed non-key/non-sig recovery witness overhead for the default 10-byte key set:
/// key_set (10 B) + scheme_id (2 B) + key_index (2 B) + 5 * 32 B Merkle siblings = 174 B.
pub const DEFAULT_RECOVERY_OVERHEAD_BYTES: usize = DEFAULT_KEY_SET_LEN + 2 + 2 + TREE_HEIGHT * 32;

/// Minimum TxV2 envelope bytes for a 1-instruction SOL recovery sweep
/// (version + header + blockhash + 3 account keys + System transfer instruction).
pub const MIN_RECOVERY_TX_ENVELOPE_BYTES: usize = 160;

/// Wire-budget compatibility tier for a post-Q-Day recovery spend witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireBudgetTier {
    /// Fits inside 8,192 B (SIMD-0742) with room for a recovery transaction envelope.
    Fits8Kb,
    /// Overflows 8,192 B (SIMD-0742) but fits inside 12,288 B (Solana 3.0).
    Requires12Kb,
    /// Exceeds even Solana 3.0's 12,288 B cap; requires staged-buffer or witness-plane recovery.
    Exceeds12Kb,
}

impl SchemeId {
    /// Exact serialized recovery witness size in bytes for a given `key_set_len`:
    /// `key_set_len + 2 (scheme) + 2 (key_index) + TREE_HEIGHT * 32 (proof) + pk + sig`.
    pub const fn recovery_witness_len(self, key_set_len: usize) -> usize {
        key_set_len + 4 + TREE_HEIGHT * 32 + self.public_key_len() + self.max_signature_len()
    }

    /// Exact recovery witness size in bytes for the default 10-byte key set.
    pub const fn default_recovery_witness_len(self) -> usize {
        self.recovery_witness_len(DEFAULT_KEY_SET_LEN)
    }

    /// Remaining bytes inside `tx_cap` after subtracting the recovery witness.
    pub const fn remaining_tx_bytes(self, tx_cap: usize, key_set_len: usize) -> isize {
        tx_cap as isize - self.recovery_witness_len(key_set_len) as isize
    }

    /// Returns true if the recovery witness plus `min_envelope` fits inside `tx_cap`.
    pub const fn fits_tx_cap(self, tx_cap: usize, key_set_len: usize, min_envelope: usize) -> bool {
        self.recovery_witness_len(key_set_len) + min_envelope <= tx_cap
    }

    /// Wire-budget tier under the default 10-byte key set and minimum 160-byte sweep envelope.
    pub const fn wire_budget_tier(self) -> WireBudgetTier {
        if self.fits_tx_cap(TX_V2_SIMD0742_MAX_SIZE, DEFAULT_KEY_SET_LEN, MIN_RECOVERY_TX_ENVELOPE_BYTES) {
            WireBudgetTier::Fits8Kb
        } else if self.fits_tx_cap(TX_V2_SOLANA30_MAX_SIZE, DEFAULT_KEY_SET_LEN, MIN_RECOVERY_TX_ENVELOPE_BYTES) {
            WireBudgetTier::Requires12Kb
        } else {
            WireBudgetTier::Exceeds12Kb
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        alloc::{format, string::ToString},
    };

    #[test]
    fn ids_roundtrip_and_are_unique() {
        for s in SchemeId::ALL {
            assert_eq!(SchemeId::from_u16(s.to_u16()), Some(s));
        }
        assert_eq!(SchemeId::from_u16(0), None);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn text_format() {
        for s in SchemeId::ALL {
            assert_eq!(s.to_string().parse(), Ok(s));
            assert_eq!(s.name(), format!("{s:?}"));
        }
        assert_eq!(SchemeId::FnDsaR3_512.to_string(), "0x0201");
        assert_eq!("0201".parse(), Ok(SchemeId::FnDsaR3_512));
        assert_eq!("0x0000".parse::<SchemeId>(), Err(UnknownScheme));
        assert_eq!("0xzz".parse::<SchemeId>(), Err(UnknownScheme));
    }

    #[test]
    fn wire_budget_sizing_detects_slh_dsa_overflows() {
        assert_eq!(DEFAULT_RECOVERY_OVERHEAD_BYTES, 174);
        assert_eq!(SchemeId::FnDsaR3_512.default_recovery_witness_len(), 1_823);
        assert_eq!(SchemeId::MlDsa44.default_recovery_witness_len(), 3_906);
        assert_eq!(SchemeId::MlDsa65.default_recovery_witness_len(), 5_435);
        assert_eq!(SchemeId::MlDsa87.default_recovery_witness_len(), 7_393);
        assert_eq!(SchemeId::SlhDsaSha2_128s.default_recovery_witness_len(), 8_062);
        assert_eq!(SchemeId::SlhDsaSha2_192s.default_recovery_witness_len(), 16_446);
        assert_eq!(SchemeId::SlhDsaSha2_256s.default_recovery_witness_len(), 30_030);

        // SLH-DSA-128s leaves only 130 B under SIMD-0742 (8,192 B), below 160 B min sweep envelope.
        assert_eq!(
            SchemeId::SlhDsaSha2_128s.remaining_tx_bytes(TX_V2_SIMD0742_MAX_SIZE, DEFAULT_KEY_SET_LEN),
            130
        );
        assert!(!SchemeId::SlhDsaSha2_128s.fits_tx_cap(
            TX_V2_SIMD0742_MAX_SIZE,
            DEFAULT_KEY_SET_LEN,
            MIN_RECOVERY_TX_ENVELOPE_BYTES
        ));
        assert!(SchemeId::SlhDsaSha2_128s.fits_tx_cap(
            TX_V2_SOLANA30_MAX_SIZE,
            DEFAULT_KEY_SET_LEN,
            MIN_RECOVERY_TX_ENVELOPE_BYTES
        ));

        assert_eq!(SchemeId::FnDsaR3_512.wire_budget_tier(), WireBudgetTier::Fits8Kb);
        assert_eq!(SchemeId::MlDsa44.wire_budget_tier(), WireBudgetTier::Fits8Kb);
        assert_eq!(SchemeId::SlhDsaSha2_128s.wire_budget_tier(), WireBudgetTier::Requires12Kb);
        assert_eq!(SchemeId::SlhDsaSha2_192s.wire_budget_tier(), WireBudgetTier::Exceeds12Kb);
        assert_eq!(SchemeId::SlhDsaSha2_256s.wire_budget_tier(), WireBudgetTier::Exceeds12Kb);
    }
}
