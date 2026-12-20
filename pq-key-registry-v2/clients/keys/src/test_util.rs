//! Helpers shared by the unit tests.

use {
    crate::{
        backend::{KeyPair, SignatureBackend},
        Error,
    },
    sha2::{Digest, Sha256},
    solana_pq_key_registry_interface::scheme::SchemeId,
    zeroize::Zeroizing,
};

/// Insecure stand-in so the tree, self-check and key file logic can be
/// tested quickly, without a real PQ backend. `pk = H("pk" || seed)` padded to length; `sig = H(sk || msg)`.
pub struct MockBackend;

fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha256::new();
    for p in parts {
        d.update(p);
    }
    d.finalize().into()
}

impl SignatureBackend for MockBackend {
    fn keypair_from_seed(&self, scheme: SchemeId, seed: &[u8]) -> Result<KeyPair, Error> {
        let sk = h(&[b"sk", seed]).to_vec();
        let mut pk = h(&[b"pk", &sk]).repeat(scheme.public_key_len().div_ceil(32));
        pk.truncate(scheme.public_key_len());
        Ok(KeyPair {
            public_key: pk,
            secret_key: Zeroizing::new(sk),
        })
    }
    fn sign(&self, _: SchemeId, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(h(&[&h(&[b"pk", sk]), msg]).to_vec())
    }
    fn verify(&self, _: SchemeId, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        h(&[&pk[..32.min(pk.len())], msg]).as_slice() == sig
    }
}
