use std::io::BufRead;

use smallvec::SmallVec;

use crate::{
    crypto::sym::SymmetricKeyAlgorithm, errors::Result, parsing_reader::BufReadParsing as _,
    ser::Serialize,
};

#[derive(Debug, PartialEq, Eq, Clone, Default)]
pub struct PreferredSymmetricAlgorithms {
    pub algorithms: SmallVec<[SymmetricKeyAlgorithm; 8]>,
}

impl From<Vec<SymmetricKeyAlgorithm>> for PreferredSymmetricAlgorithms {
    fn from(v: Vec<SymmetricKeyAlgorithm>) -> Self {
        Self {
            algorithms: SmallVec::from_vec(v),
        }
    }
}

impl<const N: usize> From<[SymmetricKeyAlgorithm; N]> for PreferredSymmetricAlgorithms {
    fn from(arr: [SymmetricKeyAlgorithm; N]) -> Self {
        Self {
            algorithms: SmallVec::from_iter(arr),
        }
    }
}

impl FromIterator<SymmetricKeyAlgorithm> for PreferredSymmetricAlgorithms {
    fn from_iter<I: IntoIterator<Item = SymmetricKeyAlgorithm>>(iter: I) -> Self {
        Self {
            algorithms: iter.into_iter().collect(),
        }
    }
}

impl Serialize for PreferredSymmetricAlgorithms {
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

impl PreferredSymmetricAlgorithms {
    pub fn try_from_reader<B: BufRead>(mut reader: B) -> Result<Self> {
        let mut algorithms = SmallVec::<[SymmetricKeyAlgorithm; 8]>::new();
        while reader.has_remaining()? {
            let alg = reader.read_u8().map(SymmetricKeyAlgorithm::from)?;
            algorithms.push(alg);
        }
        Ok(Self { algorithms })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    impl Arbitrary for PreferredSymmetricAlgorithms {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            prop::collection::vec(any::<SymmetricKeyAlgorithm>(), 0..=8)
                .prop_map(Self::from)
                .boxed()
        }
    }

    proptest! {
        #[test]
        fn preferred_symmetric_algorithms_write_len(algs: PreferredSymmetricAlgorithms) {
            let mut buf = Vec::new();
            algs.to_writer(&mut buf).unwrap();
            prop_assert_eq!(buf.len(), algs.write_len());
        }

        #[test]
        fn preferred_symmetric_algorithms_roundtrip(algs: PreferredSymmetricAlgorithms) {
            let mut buf = Vec::new();
            algs.to_writer(&mut buf).unwrap();
            let new_algs = PreferredSymmetricAlgorithms::try_from_reader(&mut &buf[..]).unwrap();
            prop_assert_eq!(algs, new_algs);
        }
    }
}
