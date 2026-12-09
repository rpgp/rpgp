use std::io::BufRead;

use smallvec::SmallVec;

use crate::{
    crypto::hash::HashAlgorithm, errors::Result, parsing_reader::BufReadParsing as _,
    ser::Serialize,
};

#[derive(Debug, PartialEq, Eq, Clone, Default)]
pub struct PreferredHashAlgorithms {
    pub algorithms: SmallVec<[HashAlgorithm; 8]>,
}

impl From<Vec<HashAlgorithm>> for PreferredHashAlgorithms {
    fn from(v: Vec<HashAlgorithm>) -> Self {
        Self {
            algorithms: SmallVec::from_vec(v),
        }
    }
}

impl<const N: usize> From<[HashAlgorithm; N]> for PreferredHashAlgorithms {
    fn from(arr: [HashAlgorithm; N]) -> Self {
        Self {
            algorithms: SmallVec::from_iter(arr),
        }
    }
}

impl FromIterator<HashAlgorithm> for PreferredHashAlgorithms {
    fn from_iter<I: IntoIterator<Item = HashAlgorithm>>(iter: I) -> Self {
        Self {
            algorithms: iter.into_iter().collect(),
        }
    }
}

impl Serialize for PreferredHashAlgorithms {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> crate::errors::Result<()> {
        writer.write_all(
            &self
                .algorithms
                .iter()
                .map(|&alg| u8::from(alg))
                .collect::<Vec<_>>(),
        )?;
        Ok(())
    }

    fn write_len(&self) -> usize {
        self.algorithms.len()
    }
}

impl PreferredHashAlgorithms {
    /// Parse a Preferred Hash Algorithms subpacket
    /// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-hash-algorithms
    pub fn try_from_reader<B: BufRead>(mut reader: B) -> Result<Self> {
        let mut algorithms = SmallVec::new();
        while reader.has_remaining()? {
            let alg = reader.read_u8().map(HashAlgorithm::from)?;
            algorithms.push(alg);
        }
        Ok(Self { algorithms })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    impl Arbitrary for PreferredHashAlgorithms {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            prop::collection::vec(any::<HashAlgorithm>(), 0..=8)
                .prop_map(Self::from)
                .boxed()
        }
    }

    proptest! {
        #[test]
        fn preferred_hash_algorithms_write_len(algs: PreferredHashAlgorithms) {
            let mut buf = Vec::new();
            algs.to_writer(&mut buf).unwrap();
            prop_assert_eq!(buf.len(), algs.write_len());
        }

        #[test]
        fn preferred_hash_algorithms_roundtrip(algs: PreferredHashAlgorithms) {
            let mut buf = Vec::new();
            algs.to_writer(&mut buf).unwrap();
            let new_algs = PreferredHashAlgorithms::try_from_reader(&mut &buf[..]).unwrap();
            prop_assert_eq!(algs, new_algs);
        }
    }
}
