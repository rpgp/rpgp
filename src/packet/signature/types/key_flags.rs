use std::io::BufRead;

use bitfields::bitfield;
use byteorder::WriteBytesExt;
use bytes::Bytes;

use crate::{errors::Result, parsing::BufParsing, parsing_reader::BufReadParsing, ser::Serialize};

/// Key Flags signature subpacket
///
/// A key flag is a semantical annotation to specify which OpenPGP operations a component key
/// is intended for.
///
/// Key flags usually consist of only 1 byte, but the specification allows extension of the field,
/// making it potentially arbitrarily long.
/// Fields that are currently reserved in the specification can make Key Flags up to 2 bytes long.
///
/// Ref <https://www.rfc-editor.org/rfc/rfc9580.html#name-key-flags>
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct KeyFlags {
    /// Handles the first two bytes.
    known: KnownKeyFlags,
    /// Any additional key flag bytes.
    rest: Option<Bytes>,
    /// Need to store this, to fully roundtrip..
    original_len: usize,
}

impl Default for KeyFlags {
    fn default() -> Self {
        Self {
            known: KnownKeyFlags::default(),
            rest: None,
            original_len: 1,
        }
    }
}

impl KeyFlags {
    /// Parse the key flags from the given buffer.
    pub fn try_from_reader<B: BufRead>(mut reader: B) -> Result<Self> {
        let mut buf = reader.rest()?.freeze();
        let remaining = buf.len();

        if remaining == 0 {
            return Ok(Self {
                known: KnownKeyFlags::default(),
                rest: None,
                original_len: remaining,
            });
        }
        if remaining == 1 {
            let known = KnownKeyFlags::from_bits(buf.read_u8()? as u16);
            return Ok(Self {
                known,
                rest: None,
                original_len: remaining,
            });
        }
        if remaining == 2 {
            let known = KnownKeyFlags::from_bits(buf.read_le_u16()?);
            return Ok(Self {
                known,
                rest: None,
                original_len: remaining,
            });
        }
        let known = KnownKeyFlags::from_bits(buf.read_le_u16()?);
        let rest = Some(buf.rest());
        Ok(Self {
            known,
            rest,
            original_len: remaining,
        })
    }

    pub fn set_certify(&mut self, val: bool) {
        self.known.set_certify(val);
        if val && self.original_len < 1 {
            self.original_len = 1;
        }
    }
    pub fn set_encrypt_comms(&mut self, val: bool) {
        self.known.set_encrypt_comms(val);
        if val && self.original_len < 1 {
            self.original_len = 1;
        }
    }
    pub fn set_encrypt_storage(&mut self, val: bool) {
        self.known.set_encrypt_storage(val);
        if val && self.original_len < 1 {
            self.original_len = 1;
        }
    }
    pub fn set_sign(&mut self, val: bool) {
        self.known.set_sign(val);
        if val && self.original_len < 1 {
            self.original_len = 1;
        }
    }
    pub fn set_shared(&mut self, val: bool) {
        self.known.set_shared(val);
        if val && self.original_len < 1 {
            self.original_len = 1;
        }
    }
    pub fn set_authentication(&mut self, val: bool) {
        self.known.set_authentication(val);
        if val && self.original_len < 1 {
            self.original_len = 1;
        }
    }
    #[cfg(feature = "draft-wussler-openpgp-forwarding")]
    pub fn set_draft_decrypt_forwarded(&mut self, val: bool) {
        self.known.set_draft_decrypt_forwarded(val);
        if val && self.original_len < 1 {
            self.original_len = 1;
        }
    }
    pub fn set_group(&mut self, val: bool) {
        self.known.set_group(val);
        if val && self.original_len < 1 {
            self.original_len = 1;
        }
    }

    /// Sets reserved flag 0x0004 also known as ADSK flag.
    ///
    /// It is a reserved flag also known as ADSK flag
    /// since GnuPG 2.4.1 uses it to support
    /// proprietary Additional Decryption SubKey feature:
    /// <https://www.gnupg.org/blog/20230321-adsk.html>
    pub fn set_adsk(&mut self, val: bool) {
        self.known.set_adsk(val);
        if val && self.original_len < 2 {
            self.original_len = 2;
        }
    }

    pub fn set_timestamping(&mut self, val: bool) {
        self.known.set_timestamping(val);
        if val && self.original_len < 2 {
            self.original_len = 2;
        }
    }

    pub fn certify(&self) -> bool {
        self.known.certify()
    }

    pub fn encrypt_comms(&self) -> bool {
        self.known.encrypt_comms()
    }

    pub fn encrypt_storage(&self) -> bool {
        self.known.encrypt_storage()
    }

    pub fn sign(&self) -> bool {
        self.known.sign()
    }

    pub fn shared(&self) -> bool {
        self.known.shared()
    }

    pub fn authentication(&self) -> bool {
        self.known.authentication()
    }

    /// Draft key flag: "This key may be used for forwarded communication"
    ///
    /// Ref <https://datatracker.ietf.org/doc/html/draft-wussler-openpgp-forwarding#name-key-flag-0x40>
    pub fn draft_decrypt_forwarded(&self) -> bool {
        self.known.draft_decrypt_forwarded()
    }

    pub fn group(&self) -> bool {
        self.known.group()
    }

    /// Returns the value of Reserved (ADSK) flag.
    ///
    /// RFC 9580 describes this flag as "Reserved (ADSK)" in
    /// <https://www.rfc-editor.org/rfc/rfc9580.html#name-key-flags>
    ///
    /// GnuPG 2.4.1 uses this reserved flag to support
    /// proprietary Additional Decryption SubKey feature:
    /// <https://www.gnupg.org/blog/20230321-adsk.html>
    pub fn adsk(&self) -> bool {
        self.known.adsk()
    }

    pub fn timestamping(&self) -> bool {
        self.known.timestamping()
    }
}

impl Serialize for KeyFlags {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> Result<()> {
        if self.original_len == 0 {
            return Ok(());
        }

        let [a, b] = self.known.into_bits().to_le_bytes();
        writer.write_u8(a)?;

        if self.original_len > 1 || b != 0 {
            writer.write_u8(b)?;
        }

        if let Some(ref rest) = self.rest {
            writer.write_all(rest)?;
        }
        Ok(())
    }

    fn write_len(&self) -> usize {
        if self.original_len == 0 {
            return 0;
        }
        let mut sum = 0;
        let [_, b] = self.known.into_bits().to_le_bytes();
        if self.original_len > 1 || b > 0 {
            sum += 2;
        } else {
            sum += 1;
        }

        if let Some(ref rest) = self.rest {
            sum += rest.len();
        }
        sum
    }
}

/// Encodes the known fields of a [`KeyFlags`].
///
/// Ref <https://www.rfc-editor.org/rfc/rfc9580.html#name-key-flags>
#[bitfield(u16, order = lsb)]
#[derive(PartialEq, Eq)]
struct KnownKeyFlags {
    #[bits(1)]
    certify: bool,
    #[bits(1)]
    sign: bool,
    #[bits(1)]
    encrypt_comms: bool,
    #[bits(1)]
    encrypt_storage: bool,
    #[bits(1)]
    shared: bool,
    #[bits(1)]
    authentication: bool,
    #[bits(1)]
    draft_decrypt_forwarded: bool,
    #[bits(1)]
    group: bool,
    #[bits(2)]
    _padding1: u8,

    /// Non-standard Additional Decryption SubKey flag
    ///
    /// It is described as "Reserved (ADSK)" in
    /// <https://www.rfc-editor.org/rfc/rfc9580.html#name-key-flags>
    ///
    /// GnuPG 2.4.1 uses this reserved flag to support
    /// proprietary Additional Decryption SubKey feature:
    /// <https://www.gnupg.org/blog/20230321-adsk.html>
    #[bits(1)]
    adsk: bool,
    #[bits(1)]
    timestamping: bool,
    #[bits(4)]
    _padding2: u8,
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    impl Arbitrary for KeyFlags {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            // We sample the length non-uniformly to test short subpackets,
            // especially of length 0 and 1, more frequently.
            prop_oneof![
                proptest::collection::vec(any::<u8>(), 0..3),
                proptest::collection::vec(any::<u8>(), 3..1000),
            ]
            .prop_map(|v| KeyFlags::try_from_reader(&mut &v[..]).unwrap())
            .boxed()
        }
    }

    proptest! {
        #[test]
        fn keyflags_write_len(flags: KeyFlags) {
            let mut buf = Vec::new();
            flags.to_writer(&mut buf).unwrap();
            prop_assert_eq!(buf.len(), flags.write_len());
        }

        #[cfg_attr(not(feature = "draft-wussler-openpgp-forwarding"), allow(unused_variables))]
        #[test]
        fn keyflags_packet_roundtrip(
            mut flags: KeyFlags,
            certify: Option<bool>,
            encrypt_comms: Option<bool>,
            encrypt_storage: Option<bool>,
            sign: Option<bool>,
            shared: Option<bool>,
            authentication: Option<bool>,
            draft_decrypt_forwarded: Option<bool>,
            group: Option<bool>,
            adsk: Option<bool>,
            timestamping: Option<bool>,
        ) {
            if let Some(val) = certify {
                flags.set_certify(val);
            }
            if let Some(val) = encrypt_comms {
                flags.set_encrypt_comms(val);
            }
            if let Some(val) = encrypt_storage {
                flags.set_encrypt_storage(val);
            }
            if let Some(val) = sign {
                flags.set_sign(val);
            }
            if let Some(val) = authentication {
                flags.set_authentication(val);
            }
            #[cfg(feature = "draft-wussler-openpgp-forwarding")]
            if let Some(val) = draft_decrypt_forwarded {
                flags.set_draft_decrypt_forwarded(val);
            }
            if let Some(val) = group {
                flags.set_group(val);
            }
            if let Some(val) = adsk {
                flags.set_adsk(val);
            }
            if let Some(val) = timestamping {
                flags.set_timestamping(val);
            }

            let mut buf = Vec::new();
            flags.to_writer(&mut buf).unwrap();
            let new_flags = KeyFlags::try_from_reader(&mut &buf[..]).unwrap();

            if let Some(val) = certify {
                prop_assert_eq!(new_flags.certify(), val);
            }
            if let Some(val) = encrypt_comms {
                prop_assert_eq!(new_flags.encrypt_comms(), val);
            }
            if let Some(val) = encrypt_storage {
                prop_assert_eq!(new_flags.encrypt_storage(), val);
            }
            if let Some(val) = sign {
                prop_assert_eq!(new_flags.sign(), val);
            }
            if let Some(val) = authentication {
                prop_assert_eq!(new_flags.authentication(), val);
            }
            #[cfg(feature = "draft-wussler-openpgp-forwarding")]
            if let Some(val) = draft_decrypt_forwarded {
                prop_assert_eq!(new_flags.draft_decrypt_forwarded(), val);
            }
            if let Some(val) = group {
                prop_assert_eq!(new_flags.group(), val);
            }
            if let Some(val) = adsk {
                prop_assert_eq!(new_flags.adsk(), val)
            }
            if let Some(val) = timestamping {
                prop_assert_eq!(new_flags.timestamping(), val);
            }

            prop_assert_eq!(flags, new_flags);
        }
    }
}
