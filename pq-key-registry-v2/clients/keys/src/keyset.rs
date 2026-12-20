//! Which keys a tree commits to, and in what order.
//!
//! A [`KeySet`] is a list of `(scheme, count)` entries: for each scheme, keys
//! `0..count` are committed. Leaves are packed from index 0 in canonical order
//! (by scheme ID, then key index), and the rest of the tree is padded with
//! empty leaves.
//!
//! The registered root commits to the key set's [encoding](KeySet::encoded),
//! so it fixes which key sits at each leaf and that the rest are empty.
//! Adding a new scheme or dropping a broken one is just a different key set
//! (and a new root), not a protocol change.
//!
//! The root is a function of `(wallet_seed, key_set)`, so the
//! key set is needed to rebuild it. [`KeySet::default`] is the recommended
//! choice for that reason.

use {
    crate::Error,
    solana_pq_key_registry_interface::{
        key_set::{EncodedKeySet, MAX_ENCODED_LEN},
        scheme::SchemeId,
    },
    std::{fmt, str::FromStr},
};

/// The default key set: one key from each family, at NIST level 1-2.
/// Falcon gives the smallest signatures, ML-DSA is the main FIPS lattice
/// scheme, and SLH-DSA is the hash-based fallback if lattices fall.
pub const DEFAULT_KEY_SET: [(SchemeId, u8); 3] = [
    (SchemeId::MlDsa44, 1),
    (SchemeId::FnDsaR3_512, 1),
    (SchemeId::SlhDsaSha2_128s, 1),
];

/// A key set, held in its canonical encoding. Its rules, lookups and key
/// count are those of [`EncodedKeySet`], which the registered root commits
/// to and the runtime will check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySet {
    encoded: Vec<u8>,
}

impl KeySet {
    /// Builds a key set. Input order does not matter; the result is canonical.
    /// Rejects duplicate schemes, zero counts, an empty set, and sets larger
    /// than the tree.
    pub fn new(entries: impl IntoIterator<Item = (SchemeId, u8)>) -> Result<Self, Error> {
        let mut entries: Vec<_> = entries.into_iter().collect();
        entries.sort_by_key(|(s, _)| s.to_u16());
        let n = u8::try_from(entries.len())
            .map_err(|_| Error::InvalidKeySet(format!("{} entries", entries.len())))?;
        let mut encoded = Vec::with_capacity(MAX_ENCODED_LEN);
        encoded.push(n);
        for (s, count) in &entries {
            encoded.extend_from_slice(&s.to_u16().to_le_bytes());
            encoded.push(*count);
        }
        EncodedKeySet::parse(&encoded).map_err(|e| Error::InvalidKeySet(e.to_string()))?;
        Ok(Self { encoded })
    }

    /// `count` keys for every scheme in `schemes`.
    pub fn uniform(schemes: &[SchemeId], count: u8) -> Result<Self, Error> {
        Self::new(schemes.iter().map(|s| (*s, count)))
    }

    /// The canonical encoding the registered root commits to:
    /// `n:u8 || n × (scheme_id:u16le || count:u8)`.
    pub fn encoded(&self) -> EncodedKeySet<'_> {
        EncodedKeySet::parse(&self.encoded).expect("checked by new")
    }

    /// `(scheme, count)` for every entry, sorted by scheme ID.
    pub fn entries(&self) -> impl Iterator<Item = (SchemeId, u8)> + '_ {
        self.encoded().entries()
    }

    /// Total number of committed keys.
    pub fn len(&self) -> usize {
        self.encoded().len()
    }

    /// Never true: a key set has at least one key.
    pub fn is_empty(&self) -> bool {
        self.encoded().is_empty()
    }

    /// `(leaf_index, scheme, key_index)` for every committed key, in leaf
    /// order.
    pub fn leaves(&self) -> impl Iterator<Item = (usize, SchemeId, u16)> + '_ {
        self.entries()
            .flat_map(|(s, n)| (0..u16::from(n)).map(move |k| (s, k)))
            .enumerate()
            .map(|(i, (s, k))| (i, s, k))
    }

    /// Leaf index of `(scheme, key_index)`, if the set commits to it.
    pub fn leaf_index(&self, scheme: SchemeId, key_index: u16) -> Option<usize> {
        self.encoded().leaf_index(scheme, key_index)
    }
}

impl Default for KeySet {
    /// [`DEFAULT_KEY_SET`].
    fn default() -> Self {
        Self::new(DEFAULT_KEY_SET).expect("default key set is valid")
    }
}

/// `0x0101=4,0x0201=8`: comma-separated `scheme_id=count`, IDs in hex.
impl fmt::Display for KeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (s, n)) in self.entries().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{s}={n}")?;
        }
        Ok(())
    }
}

impl FromStr for KeySet {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        let bad = |msg: String| Error::InvalidKeySet(msg);
        let entries = s
            .split(',')
            .map(|item| {
                let (id, count) = item
                    .trim()
                    .split_once('=')
                    .ok_or_else(|| bad(format!("expected scheme_id=count, got {item:?}")))?;
                let id = id.trim();
                let scheme: SchemeId = id
                    .parse()
                    .map_err(|_| bad(format!("unknown scheme ID {id:?}")))?;
                let count = count
                    .trim()
                    .parse()
                    .map_err(|_| bad(format!("invalid count {count:?}")))?;
                Ok((scheme, count))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Self::new(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_order_and_indices() {
        let a = KeySet::new([(SchemeId::FnDsaR3_512, 2), (SchemeId::MlDsa44, 3)]).unwrap();
        let b: KeySet = "0x0201=2, 0x0101=3".parse().unwrap();
        assert_eq!(a, b);
        assert_eq!(a.to_string(), "0x0101=3,0x0201=2");
        assert_eq!(a.leaf_index(SchemeId::MlDsa44, 2), Some(2));
        assert_eq!(a.leaf_index(SchemeId::FnDsaR3_512, 0), Some(3));
        assert_eq!(a.leaf_index(SchemeId::FnDsaR3_512, 2), None);
        assert_eq!(a.leaf_index(SchemeId::MlDsa65, 0), None);
        let leaves: Vec<_> = a.leaves().collect();
        assert_eq!(leaves.len(), 5);
        assert_eq!(leaves[3], (3, SchemeId::FnDsaR3_512, 0));
    }

    #[test]
    fn rejects_invalid() {
        assert!(KeySet::new([]).is_err());
        assert!(KeySet::new([(SchemeId::MlDsa44, 0)]).is_err());
        assert!(KeySet::new([(SchemeId::MlDsa44, 1), (SchemeId::MlDsa44, 2)]).is_err());
        assert!(KeySet::new([(SchemeId::MlDsa44, 33)]).is_err());
        assert!(KeySet::new([(SchemeId::MlDsa44, 32)]).is_ok());
        // ML-DSA-44 is mandatory.
        assert!(KeySet::new([(SchemeId::FnDsaR3_512, 1)]).is_err());
        assert!("0x0201=1,0x0301=1".parse::<KeySet>().is_err());
        assert!("0x9999=1".parse::<KeySet>().is_err());
        assert!("0x0101".parse::<KeySet>().is_err());
    }

    #[test]
    fn default_set() {
        let d = KeySet::default();
        assert_eq!(d.len(), 3);
        assert_eq!(d.to_string(), "0x0101=1,0x0201=1,0x0301=1");
        assert_eq!(d.encoded().as_bytes(), [3, 1, 1, 1, 1, 2, 1, 1, 3, 1]);
    }

    #[test]
    fn leaves_agree_with_leaf_index() {
        let set = KeySet::uniform(&SchemeId::ALL, 2).unwrap();
        assert_eq!(set.leaves().count(), set.len());
        for (i, s, k) in set.leaves() {
            assert_eq!(set.leaf_index(s, k), Some(i));
        }
    }
}
