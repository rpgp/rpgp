use std::io::BufRead;

use byteorder::{BigEndian, WriteBytesExt as _};
/// Notation Data signature subpacket
///
/// Used as the payload of a [`crate::packet::SubpacketData::Notation`].
///
/// This subpacket describes a "notation" on the signature that the issuer wishes to make.
/// The notation has a name and a value, each of which are strings of octets.
/// There may be more than one notation in a signature.
/// Notations can be used for any extension the issuer of the signature cares to make.
///
/// See <https://www.rfc-editor.org/rfc/rfc9580.html#name-notation-data>
use bytes::Bytes;

use crate::{errors::Result, parsing_reader::BufReadParsing, ser::Serialize};

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Notation {
    pub readable: bool,
    pub name: Bytes,
    pub value: Bytes,
}

impl Serialize for Notation {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> Result<()> {
        let is_readable = if self.readable { 0x80 } else { 0 };
        writer.write_all(&[is_readable, 0, 0, 0])?;

        writer.write_u16::<BigEndian>(self.name.len().try_into()?)?;

        writer.write_u16::<BigEndian>(self.value.len().try_into()?)?;

        writer.write_all(&self.name)?;
        writer.write_all(&self.value)?;
        Ok(())
    }

    fn write_len(&self) -> usize {
        // 4 for the flags, 2 for the name length, 2 for the value length, m for the name, n for the value
        4 + 2 + 2 + self.name.len() + self.value.len()
    }
}

impl Notation {
    pub fn try_from_reader<B: BufRead>(mut reader: B) -> Result<Self> {
        // Flags
        let readable = reader.read_u8().map(|v| v == 0x80)?;
        reader.read_tag(&[0, 0, 0])?;
        let name_len = reader.read_be_u16()?;
        let value_len = reader.read_be_u16()?;
        let name = reader.take_bytes(name_len.into())?.freeze();
        let value = reader.take_bytes(value_len.into())?.freeze();

        Ok(Self {
            readable,
            name,
            value,
        })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    impl Arbitrary for Notation {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            (
                any::<bool>(),
                proptest::collection::vec(any::<u8>(), 0..=8),
                proptest::collection::vec(any::<u8>(), 0..=8),
            )
                .prop_map(|(readable, name, value)| Notation {
                    readable,
                    name: Bytes::from(name),
                    value: Bytes::from(value),
                })
                .boxed()
        }
    }

    proptest! {
        fn notation_write_len(notation: Notation) {
            let mut buf = Vec::new();
            notation.to_writer(&mut buf).unwrap();
            prop_assert_eq!(buf.len(), notation.write_len());
        }

        fn notation_roundtrip(notation: Notation) {
            let mut buf = Vec::new();
            notation.to_writer(&mut buf).unwrap();
            let new_notation = Notation::try_from_reader(&mut &buf[..]).unwrap();
            prop_assert_eq!(notation, new_notation);
        }
    }
}
