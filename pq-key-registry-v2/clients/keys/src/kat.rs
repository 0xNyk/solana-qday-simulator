//! Known-answer tests for a [`SignatureBackend`].
//!
//! Registered roots commit to keygen output, so a backend may only be used if
//! it reproduces the expected keys exactly. The exact version pins in
//! `Cargo.toml` protect this repository's own builds, through `Cargo.lock`,
//! but a crate that depends on this one as a library resolves its own
//! transitive dependencies. Every client should therefore run [`check`] on the
//! schemes it uses before computing a root; the CLI does.
//!
//! - ML-DSA and SLH-DSA: NIST ACVP keyGen vectors (`kat/nist_acvp_keygen.json`).
//! - FN-DSA-R3: every key pair of the round-3 submission's KAT files, pinned by
//!   `SHA-256` of the public and secret key, with the keygen seed the NIST DRBG
//!   derives from each entry's seed; and verification by one signature from
//!   those files (`kat/fn_dsa_r3.json`).

use {
    crate::{backend::SignatureBackend, Error},
    serde::Deserialize,
    sha2::{Digest, Sha256},
    solana_pq_key_registry_interface::scheme::SchemeId,
};

const NIST_ACVP_KEYGEN: &str = include_str!("../kat/nist_acvp_keygen.json");
const FN_DSA_R3: &str = include_str!("../kat/fn_dsa_r3.json");

#[derive(Deserialize)]
struct NistFixture {
    vectors: Vec<NistVector>,
}

#[derive(Deserialize)]
struct NistVector {
    scheme_id: String,
    parameter_set: String,
    tc_id: u32,
    seed: String,
    pk: String,
}

#[derive(Deserialize)]
struct FnDsaFixture {
    sets: Vec<FnDsaSet>,
}

#[derive(Deserialize)]
struct FnDsaSet {
    scheme_id: String,
    signature: FnDsaSignature,
    keys: Vec<FnDsaKey>,
}

#[derive(Deserialize)]
struct FnDsaSignature {
    count: u32,
    message: String,
    signature: String,
}

#[derive(Deserialize)]
struct FnDsaKey {
    count: u32,
    keygen_seed: String,
    pk_sha256: String,
    sk_sha256: String,
}

fn fail(msg: String) -> Error {
    Error::KnownAnswer(msg)
}

fn scheme(id: &str) -> SchemeId {
    id.parse().expect("fixture scheme is known")
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("fixture hex")
}

/// Checks `backend` against the known answers for every scheme in `schemes`.
/// Fails if any output differs, or if a scheme has no known answer.
pub fn check(backend: &impl SignatureBackend, schemes: &[SchemeId]) -> Result<(), Error> {
    let mut covered = Vec::new();

    let nist: NistFixture = serde_json::from_str(NIST_ACVP_KEYGEN).expect("NIST fixture parses");
    for v in &nist.vectors {
        let s = scheme(&v.scheme_id);
        if !schemes.contains(&s) {
            continue;
        }
        let kp = backend.keypair_from_seed(s, &unhex(&v.seed))?;
        if hex::encode(&kp.public_key) != v.pk {
            return Err(fail(format!(
                "{} tcId {}: public key differs from NIST",
                v.parameter_set, v.tc_id
            )));
        }
        covered.push(s);
    }

    let fndsa: FnDsaFixture = serde_json::from_str(FN_DSA_R3).expect("FN-DSA-R3 fixture parses");
    for set in &fndsa.sets {
        let s = scheme(&set.scheme_id);
        if !schemes.contains(&s) {
            continue;
        }
        let mut signer_pk = None;
        for k in &set.keys {
            let kp = backend.keypair_from_seed(s, &unhex(&k.keygen_seed))?;
            if hex::encode(Sha256::digest(&kp.public_key)) != k.pk_sha256
                || hex::encode(Sha256::digest(&kp.secret_key)) != k.sk_sha256
            {
                return Err(fail(format!(
                    "{s:?} count {}: key pair differs from the round-3 KAT",
                    k.count
                )));
            }
            if k.count == set.signature.count {
                signer_pk = Some(kp.public_key);
            }
        }
        let pk = signer_pk.expect("fixture has the signer's key");
        let msg = unhex(&set.signature.message);
        let sig = unhex(&set.signature.signature);
        if !backend.verify(s, &pk, &msg, &sig) {
            return Err(fail(format!("{s:?}: rejects the round-3 KAT signature")));
        }
        let mut other = msg.clone();
        other.push(0);
        if backend.verify(s, &pk, &other, &sig) {
            return Err(fail(format!(
                "{s:?}: accepts a signature on another message"
            )));
        }
        covered.push(s);
    }

    match schemes.iter().find(|s| !covered.contains(s)) {
        Some(s) => Err(fail(format!("no known answer for {s:?}"))),
        None => Ok(()),
    }
}

/// [`check`] for every scheme in [`SchemeId::ALL`].
pub fn check_all(backend: &impl SignatureBackend) -> Result<(), Error> {
    check(backend, &SchemeId::ALL)
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::backend::{KeyPair, RustCryptoBackend},
    };

    /// The real backend, except that public keys of one scheme come out with
    /// their last byte flipped, as a changed dependency might do.
    struct Drifted(SchemeId);

    impl SignatureBackend for Drifted {
        fn keypair_from_seed(&self, s: SchemeId, seed: &[u8]) -> Result<KeyPair, Error> {
            let mut kp = RustCryptoBackend.keypair_from_seed(s, seed)?;
            if s == self.0 {
                *kp.public_key.last_mut().unwrap() ^= 1;
            }
            Ok(kp)
        }
        fn sign(&self, s: SchemeId, sk: &[u8], m: &[u8]) -> Result<Vec<u8>, Error> {
            RustCryptoBackend.sign(s, sk, m)
        }
        fn verify(&self, s: SchemeId, pk: &[u8], m: &[u8], sig: &[u8]) -> bool {
            RustCryptoBackend.verify(s, pk, m, sig)
        }
    }

    #[test]
    fn detects_drift() {
        for s in [
            SchemeId::MlDsa44,
            SchemeId::FnDsaR3_512,
            SchemeId::SlhDsaSha2_128s,
        ] {
            assert!(matches!(
                check(&Drifted(s), &[s]),
                Err(Error::KnownAnswer(_))
            ));
            // Other schemes are unaffected.
            check(&Drifted(s), &[SchemeId::MlDsa65]).unwrap();
        }
    }
}
