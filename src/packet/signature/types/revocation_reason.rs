use byteorder::WriteBytesExt;
use bytes::Bytes;
use num_enum::{FromPrimitive, IntoPrimitive};
use std::io::BufRead;

use crate::errors::Result;
use crate::parsing_reader::BufReadParsing;
use crate::ser::Serialize;

/// Value of a [`crate::packet::SubpacketData::RevocationReason`] signature subpacket
///
/// See <https://www.rfc-editor.org/rfc/rfc9580.html#name-reason-for-revocation>
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationReason {
    /// Revocation octet.
    pub code: RevocationCode,

    /// Reason string.
    pub reason: Bytes,
}

impl RevocationReason {
    pub fn try_from_reader<B: BufRead>(mut reader: B) -> Result<Self> {
        let code = reader.read_u8().map(RevocationCode::from)?;
        let reason = reader.rest()?.freeze();

        Ok(Self { code, reason })
    }
}

impl Serialize for RevocationReason {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> Result<()> {
        writer.write_u8(self.code.into())?;
        writer.write_all(&self.reason)?;
        Ok(())
    }

    fn write_len(&self) -> usize {
        // 1 byte for revocation code + n for the reason
        1 + self.reason.len()
    }
}

#[derive(Debug, PartialEq, Eq, Copy, Clone, FromPrimitive, IntoPrimitive)]
#[repr(u8)]
pub enum RevocationCode {
    /// No reason specified (key revocations or cert revocations)
    NoReason = 0,
    /// Key is superseded (key revocations)
    KeySuperseded = 1,
    /// Key material has been compromised (key revocations)
    KeyCompromised = 2,
    /// Key is retired and no longer used (key revocations)
    KeyRetired = 3,
    /// User ID information is no longer valid (cert revocations)
    CertUserIdInvalid = 32,

    /// Private Use range (from OpenPGP)
    Private100 = 100,
    Private101 = 101,
    Private102 = 102,
    Private103 = 103,
    Private104 = 104,
    Private105 = 105,
    Private106 = 106,
    Private107 = 107,
    Private108 = 108,
    Private109 = 109,
    Private110 = 110,

    /// Undefined code
    #[num_enum(catch_all)]
    Other(u8),
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    impl Arbitrary for RevocationReason {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            (
                any::<RevocationCode>(),
                prop::collection::vec(any::<u8>(), 0..=128).prop_map(Bytes::from),
            )
                .prop_map(|(code, reason)| RevocationReason { code, reason })
                .boxed()
        }
    }

    impl Arbitrary for RevocationCode {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            any::<u8>().prop_map(RevocationCode::from).boxed()
        }
    }

    proptest! {
        #[test]
        fn revocation_reason_write_len(reason: RevocationReason) {
            let mut buf = Vec::new();
            reason.to_writer(&mut buf).unwrap();
            prop_assert_eq!(buf.len(), reason.write_len());
        }

        #[test]
        fn revocation_reason_roundtrip(reason: RevocationReason) {
            let mut buf = Vec::new();
            reason.to_writer(&mut buf).unwrap();
            let new_reason = RevocationReason::try_from_reader(&mut &buf[..]).unwrap();
            prop_assert_eq!(reason, new_reason);
        }
    }
}
