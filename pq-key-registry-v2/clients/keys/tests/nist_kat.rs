//! Known-answer tests: the backend must reproduce NIST's ACVP keyGen vectors
//! for ML-DSA and SLH-DSA, and the key pairs and a signature of the round-3
//! Falcon KAT files for FN-DSA-R3. Registered roots commit to keygen
//! output, so a dependency upgrade that changes it must fail here. The
//! vectors live in `clients/keys/kat/` and are checked by [`kat::check`], which
//! clients can also call at run time.

use {
    solana_pq_key_registry_interface::scheme::SchemeId,
    solana_pq_key_registry_keys::{backend::RustCryptoBackend, kat},
};

#[test]
fn every_scheme_matches_its_known_answers() {
    kat::check_all(&RustCryptoBackend).unwrap();
}

#[test]
fn check_can_be_limited_to_a_key_set() {
    kat::check(
        &RustCryptoBackend,
        &[SchemeId::MlDsa44, SchemeId::FnDsaR3_512],
    )
    .unwrap();
}
