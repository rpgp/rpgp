use std::io::BufRead;

use smallvec::SmallVec;

use crate::{
    crypto::aead::AeadAlgorithm, errors::Result, parsing_reader::BufReadParsing as _,
    ser::Serialize,
};

/// Non-RFC subpacket.
///
/// <https://datatracker.ietf.org/doc/html/draft-koch-librepgp-06#name-preferred-encryption-modes>
#[derive(Debug, PartialEq, Eq, Clone, Default)]
pub struct PreferredEncryptionModes {
    /// Can only contain EAX (1) and OCB (2).
    ///
    /// Reference: <https://datatracker.ietf.org/doc/html/draft-koch-librepgp-06#encryption-modes>
    /// Not to be confused with <https://www.rfc-editor.org/rfc/rfc9580.html#aead-algorithms>
    pub modes: SmallVec<[AeadAlgorithm; 2]>,
}

impl From<Vec<AeadAlgorithm>> for PreferredEncryptionModes {
    fn from(v: Vec<AeadAlgorithm>) -> Self {
        Self {
            modes: SmallVec::from_vec(v),
        }
    }
}

impl Serialize for PreferredEncryptionModes {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> crate::errors::Result<()> {
        writer.write_all(&self.modes.iter().map(|&alg| alg.into()).collect::<Vec<_>>())?;
        Ok(())
    }

    fn write_len(&self) -> usize {
        self.modes.len()
    }
}

impl PreferredEncryptionModes {
    pub fn try_from_reader<B: BufRead>(mut reader: B) -> Result<Self> {
        let mut modes = SmallVec::<[AeadAlgorithm; 2]>::new();
        while reader.has_remaining()? {
            let mode = reader.read_u8().map(AeadAlgorithm::from)?;
            modes.push(mode);
        }

        Ok(Self { modes })
    }

    pub fn as_slice(&self) -> &[AeadAlgorithm] {
        self.modes.as_slice()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    impl Arbitrary for PreferredEncryptionModes {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            // This may generate algorithms that are not defined
            // in <https://datatracker.ietf.org/doc/html/draft-koch-librepgp-06#encryption-modes>
            // such as GCM.
            // If GnuPG ("LibrePGP") registry of AEAD algorithms diverges further,
            // this packet may need its own type for "encryption modes".
            prop::collection::vec(any::<AeadAlgorithm>(), 0..=2)
                .prop_map(|v| Self {
                    modes: SmallVec::from_vec(v),
                })
                .boxed()
        }
    }

    proptest! {
        #[test]
        fn preferred_encryption_modes_write_len(algs: PreferredEncryptionModes) {
            let mut buf = Vec::new();
            algs.to_writer(&mut buf).unwrap();
            prop_assert_eq!(buf.len(), algs.write_len());
        }

        #[test]
        fn preferred_encryption_modes_roundtrip(algs: PreferredEncryptionModes) {
            let mut buf = Vec::new();
            algs.to_writer(&mut buf).unwrap();
            let new_algs = PreferredEncryptionModes::try_from_reader(&mut &buf[..]).unwrap();
            prop_assert_eq!(algs, new_algs);
        }
    }
}
