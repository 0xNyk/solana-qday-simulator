//! Ties `kat/fn_dsa_r3.json` to the Falcon round-3 KAT files without
//! vendoring them: the seeds come from the NIST AES-256-CTR DRBG exactly as
//! the round-3 KAT generator draws them, so only the key hashes and the one
//! signature are taken from the files on trust.

use {
    aes::{
        cipher::{BlockEncrypt, KeyInit},
        Aes256,
    },
    serde_json::Value,
};

const FIXTURE: &str = include_str!("../kat/fn_dsa_r3.json");

/// NIST AES-256 CTR_DRBG without derivation function or personalization,
/// as in the `rng.c` that NIST ships with every PQC submission.
struct Drbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl Drbg {
    fn new(seed: &[u8; 48]) -> Self {
        let mut d = Drbg {
            key: [0; 32],
            v: [0; 16],
        };
        d.update(Some(seed));
        d
    }

    fn block(&mut self) -> [u8; 16] {
        self.v = (u128::from_be_bytes(self.v).wrapping_add(1)).to_be_bytes();
        let mut b = self.v.into();
        Aes256::new(&self.key.into()).encrypt_block(&mut b);
        b.into()
    }

    fn update(&mut self, data: Option<&[u8; 48]>) {
        let mut t = [0u8; 48];
        for chunk in t.chunks_mut(16) {
            chunk.copy_from_slice(&self.block());
        }
        if let Some(data) = data {
            t.iter_mut().zip(data).for_each(|(a, b)| *a ^= b);
        }
        self.key.copy_from_slice(&t[..32]);
        self.v.copy_from_slice(&t[32..]);
    }

    fn randombytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(16) {
            let b = self.block();
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
        self.update(None);
    }
}

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn fixture_seeds_are_the_round_3_kat_seeds() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let sets = fixture["sets"].as_array().unwrap();
    assert_eq!(sets.len(), 2);
    for set in sets {
        // PQCgenKAT_sign.c: a master DRBG seeded with 0..47 draws, for each
        // entry, the entry's seed and then its 33 * (count + 1) byte message.
        let mut master = Drbg::new(&core::array::from_fn(|i| i as u8));
        let keys = set["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 100);
        for (i, k) in keys.iter().enumerate() {
            assert_eq!(k["count"], i);
            let mut seed = [0u8; 48];
            master.randombytes(&mut seed);
            let mut msg = vec![0u8; 33 * (i + 1)];
            master.randombytes(&mut msg);
            assert_eq!(unhex(&k["seed"]), seed, "count {i}");
            if set["signature"]["count"] == i {
                assert_eq!(unhex(&set["signature"]["message"]), msg);
            }

            // crypto_sign_keypair after randombytes_init(seed): the first 48
            // bytes drawn are the keygen seed.
            let mut keygen_seed = [0u8; 48];
            Drbg::new(&seed).randombytes(&mut keygen_seed);
            assert_eq!(unhex(&k["keygen_seed"]), keygen_seed, "count {i}");
        }
    }
}
