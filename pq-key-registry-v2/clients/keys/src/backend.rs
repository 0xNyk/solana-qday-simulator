//! Signature scheme backends.

use {
    crate::Error,
    rand_core::{OsRng, RngCore},
    solana_pq_key_registry_interface::scheme::SchemeId,
    zeroize::Zeroizing,
};

pub struct KeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: Zeroizing<Vec<u8>>,
}

/// A provider of post-quantum signature schemes.
///
/// `keypair_from_seed` must be a pure function of `(scheme, seed)`: the
/// registry commits to its output, and the same wallet seed must reproduce
/// the same public keys years later, possibly on a different backend.
pub trait SignatureBackend {
    fn keypair_from_seed(&self, scheme: SchemeId, seed: &[u8]) -> Result<KeyPair, Error>;
    fn sign(&self, scheme: SchemeId, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, Error>;
    fn verify(&self, scheme: SchemeId, public_key: &[u8], message: &[u8], signature: &[u8])
        -> bool;
}

/// Pure-Rust backend: RustCrypto `ml-dsa` and `slh-dsa`, and `tide-fn-dsa`
/// for FN-DSA-R3.
///
/// EXPERIMENTAL: these crates are pre-1.0 or pre-release and unaudited.
/// TODO: write our own Falcon (FN-DSA-R3) wrapper in place of `tide-fn-dsa`,
/// then replace every RustCrypto PQ dependency, each with a backend that
/// passes [`crate::kat::check_all`] unchanged. Crate versions are pinned
/// exactly in `Cargo.toml`, and [`crate::kat::check`] pins their output.
///
/// - ML-DSA: `KeyGen_internal(ξ)` (FIPS 204). The secret key is `ξ`.
///   Signatures: pure ML-DSA, empty context, deterministic variant.
/// - SLH-DSA: `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` (FIPS 205).
///   Signatures: pure SLH-DSA, empty context, deterministic variant.
/// - FN-DSA-R3: round-3 Falcon. Keygen is `tide-fn-dsa`'s
///   `keygen_from_seed_pqclean`, a Rust port of the reference keygen driven
///   by `SHAKE256(seed)` exactly as the reference `crypto_sign_keypair` is,
///   so it reproduces the round-3 KAT key pairs. Signatures: the detached
///   PQClean format (`0x30 + logn`, 40-byte nonce, compressed `s`), with
///   round-3 message hashing `HashToPoint(SHAKE256(nonce || msg))`.
#[derive(Default)]
pub struct RustCryptoBackend;

fn bad(what: &str) -> Error {
    Error::Backend(what.into())
}

/// One parameter set of [`RustCryptoBackend`].
trait SchemeOps {
    fn keypair(&self, seed: &[u8]) -> Result<KeyPair, Error>;
    fn sign(&self, secret_key: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error>;
    fn verify(&self, public_key: &[u8], msg: &[u8], sig: &[u8]) -> bool;
}

/// The implementation of each scheme: the only place that maps scheme IDs to
/// parameter sets.
fn ops(scheme: SchemeId) -> &'static dyn SchemeOps {
    use {
        core::marker::PhantomData as P, falcon::Falcon, mldsa::MlDsa, slh_dsa::*, slhdsa::SlhDsa,
        SchemeId as S,
    };
    match scheme {
        S::MlDsa44 => &MlDsa::<ml_dsa::MlDsa44>(P),
        S::MlDsa65 => &MlDsa::<ml_dsa::MlDsa65>(P),
        S::MlDsa87 => &MlDsa::<ml_dsa::MlDsa87>(P),
        S::FnDsaR3_512 => &Falcon(tide_fn_dsa::FN_DSA_LOGN_512),
        S::FnDsaR3_1024 => &Falcon(tide_fn_dsa::FN_DSA_LOGN_1024),
        S::SlhDsaSha2_128s => &SlhDsa::<Sha2_128s>(P),
        S::SlhDsaShake128s => &SlhDsa::<Shake128s>(P),
        S::SlhDsaSha2_192s => &SlhDsa::<Sha2_192s>(P),
        S::SlhDsaShake192s => &SlhDsa::<Shake192s>(P),
        S::SlhDsaSha2_256s => &SlhDsa::<Sha2_256s>(P),
        S::SlhDsaShake256s => &SlhDsa::<Shake256s>(P),
    }
}

mod mldsa {
    use {
        super::*,
        core::marker::PhantomData,
        ml_dsa::{
            signature::Keypair, EncodedSignature, EncodedVerifyingKey, MlDsaParams, Seed,
            Signature, SigningKey, VerifyingKey,
        },
    };

    pub struct MlDsa<P>(pub PhantomData<P>);

    impl<P: MlDsaParams> SchemeOps for MlDsa<P> {
        fn keypair(&self, seed: &[u8]) -> Result<KeyPair, Error> {
            let xi = Seed::try_from(seed).map_err(|_| bad("ML-DSA seed length"))?;
            let sk = SigningKey::<P>::from_seed(&xi);
            Ok(KeyPair {
                public_key: sk.verifying_key().encode().to_vec(),
                secret_key: Zeroizing::new(seed.to_vec()),
            })
        }

        fn sign(&self, secret_key: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
            let xi = Seed::try_from(secret_key).map_err(|_| bad("ML-DSA secret key length"))?;
            let sig = SigningKey::<P>::from_seed(&xi)
                .expanded_key()
                .sign_deterministic(msg, b"")
                .map_err(|_| bad("ML-DSA signing failed"))?;
            Ok(sig.encode().to_vec())
        }

        fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
            let Ok(pk) = EncodedVerifyingKey::<P>::try_from(pk) else {
                return false;
            };
            let Some(sig) = EncodedSignature::<P>::try_from(sig)
                .ok()
                .and_then(|s| Signature::<P>::decode(&s))
            else {
                return false;
            };
            VerifyingKey::<P>::decode(&pk).verify_with_context(msg, b"", &sig)
        }
    }
}

mod slhdsa {
    use {
        super::*,
        core::marker::PhantomData,
        slh_dsa::{signature::Keypair, ParameterSet, Signature, SigningKey, VerifyingKey},
    };

    pub struct SlhDsa<P>(pub PhantomData<P>);

    impl<P: ParameterSet> SchemeOps for SlhDsa<P> {
        fn keypair(&self, seed: &[u8]) -> Result<KeyPair, Error> {
            if !seed.len().is_multiple_of(3) {
                return Err(bad("SLH-DSA seed length"));
            }
            let (sk_seed, rest) = seed.split_at(seed.len() / 3);
            let (sk_prf, pk_seed) = rest.split_at(sk_seed.len());
            let sk = SigningKey::<P>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
            Ok(KeyPair {
                public_key: sk.verifying_key().to_bytes().to_vec(),
                secret_key: Zeroizing::new(sk.to_bytes().to_vec()),
            })
        }

        fn sign(&self, secret_key: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
            let sk =
                SigningKey::<P>::try_from(secret_key).map_err(|_| bad("SLH-DSA secret key"))?;
            let sig = sk
                .try_sign_with_context(msg, b"", None)
                .map_err(|_| bad("SLH-DSA signing failed"))?;
            Ok(sig.to_bytes().to_vec())
        }

        fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
            let (Ok(pk), Ok(sig)) = (
                VerifyingKey::<P>::try_from(pk),
                Signature::<P>::try_from(sig),
            ) else {
                return false;
            };
            pk.try_verify_with_context(msg, b"", &sig).is_ok()
        }
    }
}

mod falcon {
    use {
        super::*,
        tide_fn_dsa::{
            sign_key_size, signature_size, vrfy_key_size, FalconProfile, KeyPairGeneratorStandard,
            LogNError, SigningKey, SigningKeyStandard, VerifyingKey, VerifyingKeyStandard,
        },
    };

    /// FN-DSA-R3 with degree `2^logn`.
    pub struct Falcon(pub u32);

    fn size(len: Result<usize, LogNError>) -> Result<usize, Error> {
        len.map_err(|_| bad("Falcon degree"))
    }

    impl SchemeOps for Falcon {
        fn keypair(&self, seed: &[u8]) -> Result<KeyPair, Error> {
            let logn = self.0;
            let mut sk = Zeroizing::new(vec![0u8; size(sign_key_size(logn))?]);
            let mut vk = vec![0u8; size(vrfy_key_size(logn))?];
            KeyPairGeneratorStandard::default()
                .keygen_from_seed_pqclean(logn, seed, &mut sk, &mut vk)
                .map_err(|_| bad("Falcon keygen failed"))?;
            Ok(KeyPair {
                public_key: vk,
                secret_key: sk,
            })
        }

        fn sign(&self, secret_key: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
            let mut sk = SigningKeyStandard::decode(secret_key)
                .filter(|sk| sk.get_logn() == self.0)
                .ok_or_else(|| bad("Falcon secret key"))?;
            let mut sig = vec![0u8; size(signature_size(self.0))?];
            let len = sk
                .sign_falcon(&mut OsRng, FalconProfile::PqClean, msg, &mut sig)
                .map_err(|_| bad("Falcon signing failed"))?;
            sig.truncate(len);
            Ok(sig)
        }

        fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
            // `VerifyingKeyStandard` decodes both degrees: refuse a key of the
            // other parameter set by its length, as ML-DSA and SLH-DSA do.
            if vrfy_key_size(self.0) != Ok(pk.len()) {
                return false;
            }
            let Some(vk) = VerifyingKeyStandard::decode(pk) else {
                return false;
            };
            vk.verify_falcon(FalconProfile::PqClean, sig, msg)
        }
    }
}

impl SignatureBackend for RustCryptoBackend {
    fn keypair_from_seed(&self, scheme: SchemeId, seed: &[u8]) -> Result<KeyPair, Error> {
        if seed.len() != scheme.keygen_seed_len() {
            return Err(bad("wrong keygen seed length"));
        }
        ops(scheme).keypair(seed)
    }

    fn sign(&self, scheme: SchemeId, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
        ops(scheme).sign(sk, msg)
    }

    fn verify(&self, scheme: SchemeId, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        ops(scheme).verify(pk, msg, sig)
    }
}

/// Fills `out` from the operating system's CSPRNG.
pub fn os_random(out: &mut [u8]) {
    OsRng.fill_bytes(out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_scheme_roundtrips_with_correct_sizes() {
        let b = RustCryptoBackend;
        for s in SchemeId::ALL {
            let seed: Vec<u8> = (0..s.keygen_seed_len() as u8).collect();
            let kp = b.keypair_from_seed(s, &seed).unwrap();
            assert_eq!(kp.public_key.len(), s.public_key_len(), "{s:?}");
            // Deterministic.
            assert_eq!(
                b.keypair_from_seed(s, &seed).unwrap().public_key,
                kp.public_key
            );
            // Skip signing the slow 192s/256s sets here; self-check covers them.
            if matches!(
                s,
                SchemeId::SlhDsaSha2_192s
                    | SchemeId::SlhDsaShake192s
                    | SchemeId::SlhDsaSha2_256s
                    | SchemeId::SlhDsaShake256s
            ) {
                continue;
            }
            let sig = b.sign(s, &kp.secret_key, b"msg").unwrap();
            assert!(sig.len() <= s.max_signature_len(), "{s:?}");
            assert!(b.verify(s, &kp.public_key, b"msg", &sig), "{s:?}");
            assert!(!b.verify(s, &kp.public_key, b"other", &sig), "{s:?}");
        }
    }

    #[test]
    fn falcon_refuses_keys_of_the_other_degree() {
        let b = RustCryptoBackend;
        let (s512, s1024) = (SchemeId::FnDsaR3_512, SchemeId::FnDsaR3_1024);
        let kp = b.keypair_from_seed(s1024, &[7; 48]).unwrap();
        let sig = b.sign(s1024, &kp.secret_key, b"msg").unwrap();
        assert!(b.verify(s1024, &kp.public_key, b"msg", &sig));
        assert!(!b.verify(s512, &kp.public_key, b"msg", &sig));
        assert!(b.sign(s512, &kp.secret_key, b"msg").is_err());
    }
}
