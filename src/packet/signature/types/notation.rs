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

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Notation {
    pub readable: bool,
    pub name: Bytes,
    pub value: Bytes,
}

#[cfg(test)]
mod tests {
    use super::*;

    use proptest::prelude::*;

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
}
