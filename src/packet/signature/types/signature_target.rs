use std::io::BufRead;

use byteorder::WriteBytesExt;
use bytes::Bytes;

use crate::{
    crypto::{hash::HashAlgorithm, public_key::PublicKeyAlgorithm},
    errors::Result,
    parsing_reader::BufReadParsing as _,
    ser::Serialize,
};

/// Signature Target subpacket.
///
/// Reference: <https://www.rfc-editor.org/rfc/rfc9580.html#name-signature-target>
#[derive(derive_more::Debug, Clone, PartialEq, Eq)]
pub struct SignatureTarget {
    /// Public key algorithm of the target signature.
    pub public_key_algorithm: PublicKeyAlgorithm,

    /// Hash algorithm of the target signature.
    pub hash_algorithm: HashAlgorithm,

    /// Hash of the target signature.
    #[debug("{}", hex::encode(hash))]
    pub hash: Bytes,
}

impl Serialize for SignatureTarget {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> Result<()> {
        writer.write_u8(self.public_key_algorithm.into())?;
        writer.write_u8(self.hash_algorithm.into())?;
        writer.write_all(&self.hash)?;
        Ok(())
    }

    fn write_len(&self) -> usize {
        2 + self.hash.len()
    }
}

impl SignatureTarget {
    pub fn try_from_reader<B: BufRead>(mut reader: B) -> Result<Self> {
        let public_key_algorithm = reader.read_u8().map(PublicKeyAlgorithm::from)?;
        let hash_algorithm = reader.read_u8().map(HashAlgorithm::from)?;
        let hash = reader.rest()?.freeze();

        Ok(Self {
            public_key_algorithm,
            hash_algorithm,
            hash,
        })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    impl Arbitrary for SignatureTarget {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            (
                any::<PublicKeyAlgorithm>(),
                any::<HashAlgorithm>(),
                prop::collection::vec(any::<u8>(), 0..=128).prop_map(Bytes::from),
            )
                .prop_map(|(public_key_algorithm, hash_algorithm, hash)| Self {
                    public_key_algorithm,
                    hash_algorithm,
                    hash,
                })
                .boxed()
        }
    }

    proptest! {
        #[test]
        fn signature_target_write_len(target: SignatureTarget) {
            let mut buf = Vec::new();
            target.to_writer(&mut buf).unwrap();
            prop_assert_eq!(buf.len(), target.write_len());
        }

        #[test]
        fn signature_target_roundtrip(target: SignatureTarget) {
            let mut buf = Vec::new();
            target.to_writer(&mut buf).unwrap();
            let new_target = SignatureTarget::try_from_reader(&mut &buf[..]).unwrap();
            prop_assert_eq!(target, new_target);
        }
    }
}
