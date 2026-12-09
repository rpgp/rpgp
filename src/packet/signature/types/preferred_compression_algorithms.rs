use std::io::BufRead;

use smallvec::SmallVec;

use crate::{
    errors::Result, parsing_reader::BufReadParsing as _, ser::Serialize,
    types::CompressionAlgorithm,
};

#[derive(Debug, PartialEq, Eq, Clone, Default)]
pub struct PreferredCompressionAlgorithms {
    pub algorithms: SmallVec<[CompressionAlgorithm; 8]>,
}

impl From<Vec<CompressionAlgorithm>> for PreferredCompressionAlgorithms {
    fn from(v: Vec<CompressionAlgorithm>) -> Self {
        Self {
            algorithms: SmallVec::from_vec(v),
        }
    }
}

impl<const N: usize> From<[CompressionAlgorithm; N]> for PreferredCompressionAlgorithms {
    fn from(arr: [CompressionAlgorithm; N]) -> Self {
        Self {
            algorithms: SmallVec::from_iter(arr),
        }
    }
}

impl FromIterator<CompressionAlgorithm> for PreferredCompressionAlgorithms {
    fn from_iter<I: IntoIterator<Item = CompressionAlgorithm>>(iter: I) -> Self {
        Self {
            algorithms: iter.into_iter().collect(),
        }
    }
}

impl Serialize for PreferredCompressionAlgorithms {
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

impl PreferredCompressionAlgorithms {
    /// Parse a Preferred Compression Algorithms subpacket
    /// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-compression-algor
    pub fn try_from_reader<B: BufRead>(mut reader: B) -> Result<Self> {
        let mut algorithms = SmallVec::new();
        while reader.has_remaining()? {
            let alg = reader.read_u8().map(CompressionAlgorithm::from)?;
            algorithms.push(alg);
        }
        Ok(Self { algorithms })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    impl Arbitrary for PreferredCompressionAlgorithms {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            prop::collection::vec(any::<CompressionAlgorithm>(), 0..=8)
                .prop_map(Self::from)
                .boxed()
        }
    }

    proptest! {
        #[test]
        fn preferred_compression_algorithms_write_len(algs: PreferredCompressionAlgorithms) {
            let mut buf = Vec::new();
            algs.to_writer(&mut buf).unwrap();
            prop_assert_eq!(buf.len(), algs.write_len());
        }

        #[test]
        fn preferred_compression_algorithms_roundtrip(algs: PreferredCompressionAlgorithms) {
            let mut buf = Vec::new();
            algs.to_writer(&mut buf).unwrap();
            let new_algs = PreferredCompressionAlgorithms::try_from_reader(&mut &buf[..]).unwrap();
            prop_assert_eq!(algs, new_algs);
        }
    }
}
