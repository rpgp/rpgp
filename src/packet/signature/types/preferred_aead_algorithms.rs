use std::io::BufRead;

use smallvec::SmallVec;

use crate::crypto::aead::AeadAlgorithm;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::errors::Result;

use crate::parsing_reader::BufReadParsing as _;
use crate::ser::Serialize;

#[derive(Debug, PartialEq, Eq, Clone, Default)]
pub struct PreferredAeadAlgorithms {
    algorithms: SmallVec<[(SymmetricKeyAlgorithm, AeadAlgorithm); 4]>,
}

impl From<Vec<(SymmetricKeyAlgorithm, AeadAlgorithm)>> for PreferredAeadAlgorithms {
    fn from(v: Vec<(SymmetricKeyAlgorithm, AeadAlgorithm)>) -> Self {
        Self {
            algorithms: SmallVec::from_vec(v),
        }
    }
}

impl Serialize for PreferredAeadAlgorithms {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> crate::errors::Result<()> {
        writer.write_all(
            &self
                .algorithms
                .iter()
                .flat_map(|&(sym_alg, aead)| [sym_alg.into(), aead.into()])
                .collect::<Vec<_>>(),
        )?;
        Ok(())
    }

    fn write_len(&self) -> usize {
        self.algorithms.len() * 2
    }
}

impl PreferredAeadAlgorithms {
    pub fn try_from_reader<B: BufRead>(mut reader: B) -> Result<Self> {
        let mut algorithms = SmallVec::<[(SymmetricKeyAlgorithm, AeadAlgorithm); 4]>::new();
        while reader.has_remaining()? {
            let alg = reader.read_u8().map(SymmetricKeyAlgorithm::from)?;
            let aead = reader.read_u8().map(AeadAlgorithm::from)?;
            algorithms.push((alg, aead));
        }
        Ok(Self { algorithms })
    }

    pub fn as_slice(&self) -> &[(SymmetricKeyAlgorithm, AeadAlgorithm)] {
        self.algorithms.as_slice()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use proptest::prelude::*;

    impl Arbitrary for PreferredAeadAlgorithms {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            prop::collection::vec(any::<(SymmetricKeyAlgorithm, AeadAlgorithm)>(), 0..=4)
                .prop_map(|v| Self {
                    algorithms: SmallVec::from_vec(v),
                })
                .boxed()
        }
    }

    proptest! {
        #[test]
        fn preferred_aead_algorithms_write_len(algs: PreferredAeadAlgorithms) {
            let mut buf = Vec::new();
            algs.to_writer(&mut buf).unwrap();
            prop_assert_eq!(buf.len(), algs.write_len());
        }

        #[test]
        fn preferred_aead_algorithms_roundtrip(algs: PreferredAeadAlgorithms) {
            let mut buf = Vec::new();
            algs.to_writer(&mut buf).unwrap();
            let new_algs = PreferredAeadAlgorithms::try_from_reader(&mut &buf[..]).unwrap();
            prop_assert_eq!(algs, new_algs);
        }
    }
}
