//! The encoded key set the registered root commits to.
//!
//! ```text
//! key_set = n:u8 || n × (scheme_id:u16le || count:u8)     (sorted by scheme_id)
//! ```
//!
//! For each entry, keys `0..count` of that scheme are committed. Leaves are
//! packed from index 0 in canonical order (by scheme ID, then key index), so
//! the key set fixes which key sits at each leaf and that every other leaf is
//! empty. ML-DSA-44 is mandatory: it is always the first entry, so its key 0
//! always sits at leaf 0. The default key set encodes to
//! `03 | 01 01 01 | 01 02 01 | 01 03 01`.

use crate::scheme::{SchemeId, NUM_LEAVES};

/// Bytes per entry: `scheme_id:u16le || count:u8`.
pub const ENTRY_LEN: usize = 3;

/// The longest encoding: every scheme once.
pub const MAX_ENCODED_LEN: usize = 1 + ENTRY_LEN * SchemeId::ALL.len();

/// `(scheme_id, count)` of one encoded entry.
fn entry(e: &[u8]) -> (u16, u8) {
    (u16::from_le_bytes([e[0], e[1]]), e[2])
}

/// Why an encoding is not a canonical key set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySetError {
    /// No entries.
    Empty,
    /// The length does not match the entry count.
    BadLength,
    /// An entry names an unknown scheme ID.
    UnknownScheme(u16),
    /// The first entry is not ML-DSA-44, which every key set must start with.
    MissingMlDsa44,
    /// A scheme repeats, or IDs are out of order.
    NotIncreasing(SchemeId),
    /// A scheme has a zero count.
    ZeroCount(SchemeId),
    /// The counts add up to more than [`NUM_LEAVES`].
    TooManyKeys(usize),
}

impl core::fmt::Display for KeySetError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => f.write_str("key set is empty"),
            Self::BadLength => f.write_str("length does not match the entry count"),
            Self::UnknownScheme(id) => write!(f, "unknown scheme ID 0x{id:04x}"),
            Self::MissingMlDsa44 => {
                f.write_str("the first key must be ML-DSA-44 (0x0101); add 0x0101=1")
            }
            Self::NotIncreasing(s) => write!(f, "{s} is listed twice or out of order"),
            Self::ZeroCount(s) => write!(f, "{s} has zero keys"),
            Self::TooManyKeys(n) => write!(f, "{n} keys exceed the tree's {NUM_LEAVES} leaves"),
        }
    }
}

/// A key set in its canonical encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodedKeySet<'a>(&'a [u8]);

impl<'a> EncodedKeySet<'a> {
    /// Accepts only the canonical encoding: at least one entry, known
    /// schemes in strictly increasing ID order, non-zero counts, and at most
    /// [`NUM_LEAVES`] keys in all. The first entry must be ML-DSA-44, the
    /// lowest ID, so leaf 0 always holds an ML-DSA-44 key.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, KeySetError> {
        let (&n, entries) = bytes.split_first().ok_or(KeySetError::Empty)?;
        if n == 0 {
            return Err(KeySetError::Empty);
        }
        if entries.len() != n as usize * ENTRY_LEN {
            return Err(KeySetError::BadLength);
        }
        let mut prev = 0u16;
        let mut total = 0usize;
        // `chunks`, not `as_chunks`: the SBF toolchain's rustc may predate it.
        // The length check above makes every chunk a full entry.
        for e in entries.chunks(ENTRY_LEN) {
            let (id, count) = entry(e);
            let scheme = SchemeId::from_u16(id).ok_or(KeySetError::UnknownScheme(id))?;
            if id <= prev {
                return Err(KeySetError::NotIncreasing(scheme));
            }
            if count == 0 {
                return Err(KeySetError::ZeroCount(scheme));
            }
            prev = id;
            // Cannot overflow (at most 255 entries of at most 255 keys), and
            // a saturated total still fails the bound check below.
            total = total.saturating_add(count as usize);
        }
        if total > NUM_LEAVES {
            return Err(KeySetError::TooManyKeys(total));
        }
        // IDs increase, so ML-DSA-44 (the lowest) can only be the first entry.
        if entry(&entries[..ENTRY_LEN]).0 != SchemeId::MlDsa44.to_u16() {
            return Err(KeySetError::MissingMlDsa44);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// `(scheme, count)` for every entry, in order.
    pub fn entries(&self) -> impl Iterator<Item = (SchemeId, u8)> + 'a {
        self.0[1..].chunks(ENTRY_LEN).map(|e| {
            let (id, count) = entry(e);
            (SchemeId::from_u16(id).expect("checked by parse"), count)
        })
    }

    /// Total number of committed keys.
    pub fn len(&self) -> usize {
        self.entries().map(|(_, n)| n as usize).sum()
    }

    /// Never true: a key set has at least one key.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// The leaf index of `(scheme, key_index)`, if the key set commits to it.
    pub fn leaf_index(&self, scheme: SchemeId, key_index: u16) -> Option<usize> {
        let mut offset = 0usize;
        for (s, n) in self.entries() {
            if s == scheme {
                if key_index >= n as u16 {
                    return None;
                }
                return offset.checked_add(key_index as usize);
            }
            offset = offset.checked_add(n as usize)?;
        }
        None
    }
}


/// Summary of whether every scheme in an `EncodedKeySet` fits inside a target
/// transaction wire cap (e.g. 8,192 B SIMD-0742 or 12,288 B Solana 3.0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireBudgetSummary {
    pub total_schemes: usize,
    pub fitting_schemes: usize,
    pub overflowing_schemes: usize,
    pub max_witness_bytes: usize,
    pub min_remaining_bytes: isize,
}

impl EncodedKeySet<'_> {
    /// Checks all schemes in this key set against `tx_cap` and `min_envelope`.
    pub fn check_wire_budget(&self, tx_cap: usize, min_envelope: usize) -> WireBudgetSummary {
        let key_set_len = self.as_bytes().len();
        let mut total_schemes = 0usize;
        let mut fitting_schemes = 0usize;
        let mut overflowing_schemes = 0usize;
        let mut max_witness_bytes = 0usize;
        let mut min_remaining_bytes = isize::MAX;
        for (scheme, _count) in self.entries() {
            total_schemes += 1;
            let witness = scheme.recovery_witness_len(key_set_len);
            if witness > max_witness_bytes {
                max_witness_bytes = witness;
            }
            let remaining = scheme.remaining_tx_bytes(tx_cap, key_set_len);
            if remaining < min_remaining_bytes {
                min_remaining_bytes = remaining;
            }
            if scheme.fits_tx_cap(tx_cap, key_set_len, min_envelope) {
                fitting_schemes += 1;
            } else {
                overflowing_schemes += 1;
            }
        }
        WireBudgetSummary {
            total_schemes,
            fitting_schemes,
            overflowing_schemes,
            max_witness_bytes,
            min_remaining_bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT: [u8; 10] = [3, 1, 1, 1, 1, 2, 1, 1, 3, 1];

    #[test]
    fn default_key_set() {
        let k = EncodedKeySet::parse(&DEFAULT).unwrap();
        assert_eq!(k.len(), 3);
        assert_eq!(k.leaf_index(SchemeId::MlDsa44, 0), Some(0));
        assert_eq!(k.leaf_index(SchemeId::FnDsaR3_512, 0), Some(1));
        assert_eq!(k.leaf_index(SchemeId::SlhDsaSha2_128s, 0), Some(2));
        assert_eq!(k.leaf_index(SchemeId::SlhDsaSha2_128s, 1), None);
        assert_eq!(k.leaf_index(SchemeId::MlDsa65, 0), None);
    }

    #[test]
    fn rejects_non_canonical() {
        use KeySetError::*;
        for (bad, why) in [
            (&[][..], Empty),
            (&[0], Empty),
            (&[1, 1, 1], BadLength),       // truncated
            (&[1, 1, 1, 1, 0], BadLength), // trailing byte
            (&[1, 1, 1, 0], ZeroCount(SchemeId::MlDsa44)),
            (&[1, 0x99, 0x99, 1], UnknownScheme(0x9999)),
            (&[2, 1, 2, 1, 1, 1, 1], NotIncreasing(SchemeId::MlDsa44)), // out of order
            (&[2, 1, 1, 1, 1, 1, 1], NotIncreasing(SchemeId::MlDsa44)), // duplicate
            (&[2, 1, 1, 30, 1, 2, 3], TooManyKeys(33)),
            (&[1, 2, 1, 1], MissingMlDsa44), // ML-DSA-65 only
            (&[2, 1, 2, 1, 1, 3, 1], MissingMlDsa44), // no ML-DSA-44
        ] {
            assert_eq!(EncodedKeySet::parse(bad), Err(why), "{bad:?}");
        }
        assert!(EncodedKeySet::parse(&[2, 1, 1, 30, 1, 2, 2]).is_ok());
    }

    #[test]
    fn default_key_set_wire_budget_flags_slh_dsa_128s_under_8kb() {
        use crate::scheme::{
            MIN_RECOVERY_TX_ENVELOPE_BYTES, TX_V2_SIMD0742_MAX_SIZE, TX_V2_SOLANA30_MAX_SIZE,
        };
        let k = EncodedKeySet::parse(&DEFAULT).unwrap();
        let r8 = k.check_wire_budget(TX_V2_SIMD0742_MAX_SIZE, MIN_RECOVERY_TX_ENVELOPE_BYTES);
        assert_eq!(r8.total_schemes, 3);
        assert_eq!(r8.fitting_schemes, 2); // ML-DSA-44 and FN-DSA-R3-512 fit
        assert_eq!(r8.overflowing_schemes, 1); // SLH-DSA-128s overflows 8 KB
        assert_eq!(r8.max_witness_bytes, 8_062);
        assert_eq!(r8.min_remaining_bytes, 130);

        let r12 = k.check_wire_budget(TX_V2_SOLANA30_MAX_SIZE, MIN_RECOVERY_TX_ENVELOPE_BYTES);
        assert_eq!(r12.fitting_schemes, 3);
        assert_eq!(r12.overflowing_schemes, 0);
        assert_eq!(r12.min_remaining_bytes, 4_226);
    }
}
