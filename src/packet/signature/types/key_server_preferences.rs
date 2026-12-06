use std::io::BufRead;

use smallvec::SmallVec;

use crate::{errors::Result, parsing_reader::BufReadParsing, ser::Serialize};

/// Key Server Preferences subpacket.
///
/// Ref <https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3.25>
#[derive(derive_more::Debug, Clone, PartialEq, Eq)]
pub struct KeyServerPreferences {
    #[debug("{}", hex::encode(preferences))]
    pub preferences: SmallVec<[u8; 4]>,
}

impl KeyServerPreferences {
    pub fn try_from_reader<B: BufRead>(mut reader: B) -> Result<Self> {
        let preferences = SmallVec::from_slice(&reader.rest()?);

        Ok(Self { preferences })
    }
}

impl From<Vec<u8>> for KeyServerPreferences {
    fn from(v: Vec<u8>) -> Self {
        Self {
            preferences: SmallVec::from_vec(v),
        }
    }
}

impl<const N: usize> From<[u8; N]> for KeyServerPreferences {
    fn from(v: [u8; N]) -> Self {
        Self {
            preferences: SmallVec::from_iter(v),
        }
    }
}

impl Serialize for KeyServerPreferences {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> Result<()> {
        writer.write_all(&self.preferences)?;

        Ok(())
    }

    fn write_len(&self) -> usize {
        self.preferences.len()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    impl Arbitrary for KeyServerPreferences {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            proptest::collection::vec(any::<u8>(), 0..=4)
                .prop_map(SmallVec::from_vec)
                .prop_map(|preferences| Self { preferences })
                .boxed()
        }
    }

    proptest! {
        #[test]
        fn key_server_preferences_write_len(preferences: KeyServerPreferences) {
            let mut buf = Vec::new();
            preferences.to_writer(&mut buf).unwrap();
            prop_assert_eq!(buf.len(), preferences.write_len());
        }

        #[test]
        fn key_server_preferences_roundtrip(preferences: KeyServerPreferences) {
            let mut buf = Vec::new();
            preferences.to_writer(&mut buf).unwrap();
            let new_preferences = KeyServerPreferences::try_from_reader(&mut &buf[..]).unwrap();
            prop_assert_eq!(preferences, new_preferences);
        }
    }
}
