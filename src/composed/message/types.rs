use std::io::{self, BufRead, Read};

use log::{debug, warn};

use super::reader::{
    CompressedDataReader, LiteralDataReader, PacketBodyReader, SignatureManyReader,
    SymEncryptedDataReader, SymEncryptedProtectedDataReader,
};
use crate::{
    armor,
    composed::{FullSignaturePacket, message::decrypt::*, signed_key::SignedSecretKey},
    crypto::sym::SymmetricKeyAlgorithm,
    errors::{Error, Result, bail, ensure, ensure_eq, format_err},
    packet::{
        InnerSignature, LiteralDataHeader, Packet, PacketHeader, PacketTrait, ProtectedDataConfig,
        PublicKeyEncryptedSessionKey, Signature, SignatureType, SymEncryptedProtectedDataConfig,
        SymKeyEncryptedSessionKey,
    },
    parsing_reader::BufReadParsing,
    ser::Serialize,
    types::{
        DecryptionKey, EskType, KeyDetails, Password, PkeskBytes, PkeskVersion, Seipdv1ReadMode,
        SkeskVersion, Tag, VerifyingKey,
    },
    util::impl_try_from_into,
};

pub trait DebugBufRead: BufRead + std::fmt::Debug + Send {}

impl<T: BufRead + std::fmt::Debug + Send> DebugBufRead for T {}

/// The inner reader type in a nested message
#[derive(Debug)]
pub enum MessageReader<'a> {
    Compressed(Box<CompressedDataReader<MessageReader<'a>>>),
    Edata(Box<Edata<'a>>),
    Reader(Box<dyn DebugBufRead + 'a>),
}

impl MessageReader<'_> {
    pub fn get_mut(&mut self) -> io::Result<&mut Self> {
        match self {
            Self::Compressed(r) => r.get_mut()?.get_mut(),
            Self::Edata(r) => r.get_mut()?.get_mut()?.get_mut(),
            Self::Reader(_r) => Ok(self),
        }
    }

    fn check_trailing_data(&mut self) -> io::Result<()> {
        fn check_next_packet<R: DebugBufRead>(
            mut parser: crate::packet::PacketParser<R>,
        ) -> io::Result<()> {
            loop {
                match parser.next_ref() {
                    Some(Ok(packet)) => {
                        let tag = packet.packet_header().tag();
                        match tag {
                            Tag::Padding
                            | Tag::Marker
                            | Tag::UnassignedNonCritical(_)
                            | Tag::Experimental(_) => {
                                debug!("ignoring trailing packet: {tag:?}");
                                // consume the trailing packet, to ensure we fully process all data
                                packet.skip()?;
                            }
                            _ => {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    format!(
                                        "unexpected trailing packet found: {:?}",
                                        packet.packet_header()
                                    ),
                                ));
                            }
                        }
                    }
                    Some(Err(err)) => {
                        warn!("failed to parse trailing data: {err:?}");
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "unexpected trailing bytes found",
                        ));
                    }
                    None => {
                        // all good
                        return Ok(());
                    }
                }
            }
        }

        match self {
            MessageReader::Compressed(r) => {
                let compressed_body_reader = r.get_mut()?;

                // discard excess data in the compressed packet
                let excess = compressed_body_reader.drain()?;
                if excess > 0 {
                    debug!("discarded excess data in compressed packet: {excess}");
                }

                let message_reader = compressed_body_reader.get_mut()?;
                message_reader.check_trailing_data()?;
            }
            MessageReader::Edata(e) => {
                let mut inner_reader = e;
                let parser = crate::packet::PacketParser::new(&mut inner_reader);
                check_next_packet(parser)?;

                let message_reader = inner_reader.get_mut()?.get_mut()?;
                message_reader.check_trailing_data()?;
            }
            MessageReader::Reader(r) => {
                let parser = crate::packet::PacketParser::new(r);
                check_next_packet(parser)?;
            }
        }

        Ok(())
    }
}

impl Read for MessageReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Compressed(r) => r.read(buf),
            Self::Edata(r) => r.read(buf),
            Self::Reader(r) => r.read(buf),
        }
    }
}

impl BufRead for MessageReader<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        match self {
            Self::Compressed(r) => r.fill_buf(),
            Self::Edata(r) => r.fill_buf(),
            Self::Reader(r) => r.fill_buf(),
        }
    }

    fn consume(&mut self, amt: usize) {
        match self {
            Self::Compressed(r) => r.consume(amt),
            Self::Edata(r) => r.consume(amt),
            Self::Reader(r) => r.consume(amt),
        }
    }
}

/// An [OpenPGP message](https://www.rfc-editor.org/rfc/rfc9580.html#name-openpgp-messages)
///
/// The core of any OpenPGP message is a plaintext payload, encoded as a "Literal Message".
///
/// A Literal Message may be encrypted, cryptographically signed, and/or compressed.
///
/// The OpenPGP message grammar allows arbitrary (and recursive) wrapping of the central
/// Literal Message in a series of:
///
/// - Encrypted Message,
/// - Signed Message (either one-pass signed or prefixed-signed),
/// - Compressed Message.
///
/// (For example: An encrypted message, containing a compressed message, containing a one-pass
/// signed message, containing a literal message).
///
/// This type allows consuming an existing message, and processing its various layers:
///
/// If the message contains an encryption layer, then `Message` attempts to decrypt it,
/// using key material provided with the `decrypt*` function calls.
///
/// If the message contains signatures, then these may be verified *after* the message body has
/// been fully consumed by the caller, using the `verify` function.
///
/// Compressed layers can be unwrapped with the `decompress` function.
///
/// **Message output may be arbitrarily large**
///
/// When consuming a message, the output may be arbitrarily large.
/// Applications that consume messages need to deal with this fact, in accordance with their
/// requirements.
///
/// In particular, consumers who need to defend against resource exhaustion must avoid allocating
/// more memory than is available in their context!
///
/// Defensive users should consume `Message` as a streaming reader, wherever possible.
/// Depending on the use case, wrapping `Message` with a limiting reader
/// (e.g. via [`std::io::Read::take`] is a good strategy.)
///
/// Caution: If the message still contains unread data after limited reading, the caller must
/// consider the operation unsuccessful, and proceed accordingly - e.g. by throwing an error.
/// (If the reader yielded exactly the limited amount of bytes, the caller can test if the reader
/// will yield one more byte, and if so, fail)
///
/// Note that signatures over a message *can not be verified* with [`Message::verify`]
/// if the message has not been fully read!
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Message<'a> {
    /// Literal Message: Literal Data Packet.
    Literal {
        reader: LiteralDataReader<MessageReader<'a>>,
        /// is this a nested message?
        is_nested: bool,
    },
    /// Compressed Message: Compressed Data Packet.
    Compressed {
        reader: CompressedDataReader<MessageReader<'a>>,
        /// is this a nested message?
        is_nested: bool,
    },
    /// Signed message, either
    /// - Signed:
    ///   Signature Packet, OpenPGP Message, or
    /// - One Pass Signed:
    ///   One-Pass Signature Packet, OpenPGP Message, Corresponding Signature Packet.
    Signed {
        reader: SignatureManyReader<'a>,
        /// is this a nested message?
        is_nested: bool,
    },
    /// Encrypted Message: Encrypted Data | ESK Sequence, Encrypted Data.
    Encrypted {
        /// ESK Sequence: ESK | ESK Sequence, ESK.
        esk: Vec<Esk>,
        edata: Edata<'a>,
        /// is this a nested message?
        is_nested: bool,
    },
}

pub(crate) enum MessageParts {
    Literal {
        packet_header: PacketHeader,
        header: LiteralDataHeader,
        is_nested: bool,
    },
    Compressed {
        packet_header: PacketHeader,
        is_nested: bool,
    },
    SignedOnePass {
        hashes: Vec<Option<Box<[u8]>>>,
        signatures: Vec<FullSignaturePacket>,
        parts: Box<MessageParts>,
        is_nested: bool,
    },
    Encrypted {
        packet_header: PacketHeader,
        esk: Vec<Esk>,
        config: Option<ProtectedDataConfig>,
        is_nested: bool,
    },
}

impl<'a> Message<'a> {
    pub(crate) fn into_parts(self) -> io::Result<(MessageReader<'a>, MessageParts)> {
        match self {
            Message::Literal { reader, is_nested } => {
                debug_assert!(reader.is_done().unwrap_or(false));

                let packet_header = reader.packet_header()?;
                let header = reader.data_header()?.clone();
                Ok((
                    reader.into_inner()?.into_inner()?,
                    MessageParts::Literal {
                        packet_header,
                        header,
                        is_nested,
                    },
                ))
            }
            Message::Compressed { reader, is_nested } => {
                assert!(reader.is_done());
                let packet_header = reader.packet_header()?;
                Ok((
                    reader.into_inner()?.into_inner()?,
                    MessageParts::Compressed {
                        packet_header,
                        is_nested,
                    },
                ))
            }
            Message::Signed { reader, is_nested } => {
                let SignatureManyReader::Done {
                    hashes,
                    source,
                    signatures,
                } = reader
                else {
                    panic!("invalid state");
                };

                let (reader, parts) = source.into_parts()?;
                Ok((
                    reader,
                    MessageParts::SignedOnePass {
                        hashes,
                        signatures,
                        parts: Box::new(parts),
                        is_nested,
                    },
                ))
            }
            Message::Encrypted {
                esk,
                edata,
                is_nested,
            } => match edata {
                Edata::SymEncryptedData { reader } => {
                    let packet_header = reader.packet_header()?;
                    Ok((
                        reader.into_inner()?.into_inner()?,
                        MessageParts::Encrypted {
                            packet_header,
                            esk,
                            config: None,
                            is_nested,
                        },
                    ))
                }
                Edata::SymEncryptedProtectedData { reader } => {
                    assert!(reader.is_done());
                    let packet_header = reader.packet_header()?;
                    let config = Some(reader.config().clone());
                    Ok((
                        reader.into_inner()?.into_inner()?,
                        MessageParts::Encrypted {
                            packet_header,
                            esk,
                            config,
                            is_nested,
                        },
                    ))
                }
                Edata::GnupgAeadData { reader } => {
                    assert!(reader.is_done());
                    let packet_header = reader.packet_header()?;
                    let config = Some(reader.config().clone());
                    Ok((
                        reader.into_inner()?.into_inner()?,
                        MessageParts::Encrypted {
                            packet_header,
                            esk,
                            config,
                            is_nested,
                        },
                    ))
                }
            },
        }
    }
}

impl MessageParts {
    pub(crate) fn into_message(self, reader: MessageReader<'_>) -> Message<'_> {
        match self {
            MessageParts::Literal {
                packet_header,
                header,
                is_nested,
            } => Message::Literal {
                reader: LiteralDataReader::new_done(
                    PacketBodyReader::new_done(packet_header, reader),
                    header,
                ),
                is_nested,
            },
            MessageParts::Compressed {
                packet_header,
                is_nested,
            } => Message::Compressed {
                reader: CompressedDataReader::new_done(PacketBodyReader::new_done(
                    packet_header,
                    reader,
                )),
                is_nested,
            },
            MessageParts::SignedOnePass {
                hashes,
                signatures,
                parts,
                is_nested,
            } => {
                let source = parts.into_message(reader);
                Message::Signed {
                    reader: SignatureManyReader::Done {
                        hashes,
                        source: Box::new(source),
                        signatures,
                    },
                    is_nested,
                }
            }
            MessageParts::Encrypted {
                packet_header,
                esk,
                config,
                is_nested,
            } => {
                let reader = PacketBodyReader::new_done(packet_header, reader);
                let edata = if let Some(config) = config {
                    let reader = SymEncryptedProtectedDataReader::new_done(config, reader);
                    Edata::SymEncryptedProtectedData { reader }
                } else {
                    let reader = SymEncryptedDataReader::new(reader).expect("used before");
                    Edata::SymEncryptedData { reader }
                };
                Message::Encrypted {
                    esk,
                    edata,
                    is_nested,
                }
            }
        }
    }
}

/// Encrypted Session Key
///
/// Contains one of:
///
/// - [`PublicKeyEncryptedSessionKey`] (Public-Key Encrypted Session Key Packet)
/// - [`SymKeyEncryptedSessionKey`] (Symmetric-Key Encrypted Session Key Packet)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Esk {
    PublicKeyEncryptedSessionKey(PublicKeyEncryptedSessionKey),
    SymKeyEncryptedSessionKey(SymKeyEncryptedSessionKey),
}

impl Esk {
    pub fn try_from_reader(packet: &mut PacketBodyReader<MessageReader<'_>>) -> Result<Self> {
        let packet_header = packet.packet_header();
        match packet_header.tag() {
            Tag::PublicKeyEncryptedSessionKey => {
                let esk = PublicKeyEncryptedSessionKey::try_from_reader(packet_header, packet)?;
                Ok(Self::PublicKeyEncryptedSessionKey(esk))
            }
            Tag::SymKeyEncryptedSessionKey => {
                let esk = SymKeyEncryptedSessionKey::try_from_reader(packet_header, packet)?;
                Ok(Self::SymKeyEncryptedSessionKey(esk))
            }
            _ => unreachable!("must not called with other tags"),
        }
    }
}

impl_try_from_into!(
    Esk,
    PublicKeyEncryptedSessionKey => PublicKeyEncryptedSessionKey,
    SymKeyEncryptedSessionKey => SymKeyEncryptedSessionKey
);

impl Esk {
    pub fn tag(&self) -> Tag {
        match self {
            Esk::PublicKeyEncryptedSessionKey(_) => Tag::PublicKeyEncryptedSessionKey,
            Esk::SymKeyEncryptedSessionKey(_) => Tag::SymKeyEncryptedSessionKey,
        }
    }
}

impl TryFrom<Packet> for Esk {
    type Error = Error;

    fn try_from(other: Packet) -> Result<Esk> {
        match other {
            Packet::PublicKeyEncryptedSessionKey(k) => Ok(Esk::PublicKeyEncryptedSessionKey(k)),
            Packet::SymKeyEncryptedSessionKey(k) => Ok(Esk::SymKeyEncryptedSessionKey(k)),
            _ => Err(format_err!("not a valid edata packet: {:?}", other)),
        }
    }
}

impl From<Esk> for Packet {
    fn from(other: Esk) -> Packet {
        match other {
            Esk::PublicKeyEncryptedSessionKey(k) => Packet::PublicKeyEncryptedSessionKey(k),
            Esk::SymKeyEncryptedSessionKey(k) => Packet::SymKeyEncryptedSessionKey(k),
        }
    }
}

impl Serialize for Esk {
    fn to_writer<W: io::Write>(&self, writer: &mut W) -> Result<()> {
        match self {
            Esk::PublicKeyEncryptedSessionKey(k) => k.to_writer_with_header(writer),
            Esk::SymKeyEncryptedSessionKey(k) => k.to_writer_with_header(writer),
        }
    }

    fn write_len(&self) -> usize {
        match self {
            Esk::PublicKeyEncryptedSessionKey(k) => k.write_len_with_header(),
            Esk::SymKeyEncryptedSessionKey(k) => k.write_len_with_header(),
        }
    }
}

/// Represents encrypted data
///
/// Encapsulates one of
/// - [`SymEncryptedProtectedData`](crate::packet::SymEncryptedProtectedData)
/// - [`SymEncryptedData`](crate::packet::SymEncryptedData)
/// - [`GnupgAeadData`](crate::packet::GnupgAeadData)
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Edata<'a> {
    SymEncryptedData {
        reader: SymEncryptedDataReader<MessageReader<'a>>,
    },
    SymEncryptedProtectedData {
        reader: SymEncryptedProtectedDataReader<MessageReader<'a>>,
    },
    GnupgAeadData {
        reader: SymEncryptedProtectedDataReader<MessageReader<'a>>,
    },
}

/// Configure which encryption container types to decrypt, besides the standard "SEIPD" (v1 or v2).
///
/// Used to configure allowed packet types in `Edata::decrypt_permissive`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DecryptionOptions {
    legacy: bool,
    gnupg_aead: bool,

    /// Choose the mode of decryption for SEIPDv1 messages.
    ///
    /// Also see [`DecryptionOptions::set_seipdv1_read_mode`].
    seipdv1_read_mode: Seipdv1ReadMode,

    /// Allow processing of forwarded messages.
    ///
    /// Also see [`DecryptionOptions::enable_draft_forwarding`].
    #[cfg(feature = "draft-wussler-openpgp-forwarding")]
    draft_forwarding: bool,
}

impl DecryptionOptions {
    pub fn new() -> Self {
        Default::default()
    }

    /// Enable handling of legacy Symmetrically Encrypted Data (SED) packets (packet type 9).
    ///
    /// These are malleable and present a potential security hazard,
    /// also see <https://www.rfc-editor.org/rfc/rfc9580.html#name-avoiding-ciphertext-malleab>
    ///
    /// This packet type is historical! (RFC 4880 from 11/2007 discourages emitting this format).
    /// Decrypting it should not be necessary in most contexts, except for historical data.
    #[must_use]
    pub fn enable_legacy(mut self) -> Self {
        self.legacy = true;
        self
    }

    /// Enable handling GnuPG's proprietary AEAD format
    /// (packet type 20, aka "OCB encrypted data" or "OCBED").
    ///
    /// This also enables support for GnuPG's proprietary v5 SKESK (which as an AEAD-based
    /// mechanism for password-protected session keys, and will typically occur in combination with
    /// "OCB encrypted data").
    ///
    /// This format is not part of the IETF-specified OpenPGP standard!
    #[must_use]
    pub fn enable_gnupg_aead(mut self) -> Self {
        self.gnupg_aead = true;
        self
    }

    /// Explicitly set the mode of decryption of SEIPDv1 encrypted data packets.
    ///
    /// By default, (in `CheckFirst` mode), the message is first read in full, and integrity is
    /// checked. In this mode, is the ciphertext has been altered, an error is raised before any
    /// plaintext is released from decryption.
    ///
    /// Message size in `CheckFirst` mode is limited to 1GB by default.
    ///
    /// By setting the SEIPDv1 read mode, decryption of SEIPDv1 messages can be configured:
    ///
    /// - to use a different size limit in `CheckFirst` mode, or
    /// - to perform `Streaming` decryption.
    ///
    /// In `Streaming` mode, arbitrarily large messages can be processed with modest memory
    /// requirement. However, the caller must be aware that they are reading unauthenticated
    /// plaintext from the decryptor.
    ///
    /// `Streaming` mode is not recommended:
    ///
    /// In streaming mode, MDC errors may only be returned after the caller has already read
    /// modified plaintext! If the ciphertext has been altered, some of the released plaintext may
    /// be incorrect (and possibly attacker-controlled to some degree).
    /// In addition, in this mode, possibly modified plaintext is read by rPGP's message
    /// parser before authentication. This may trigger any number of (potentially attacker-caused)
    /// parsing errors.
    ///
    /// If the attacker can observe the resulting modified plaintext, error outputs, or timing
    /// characteristics, they may be able to mount attacks on the encrypted data.
    #[must_use]
    pub fn set_seipdv1_read_mode(mut self, mode: Seipdv1ReadMode) -> Self {
        self.seipdv1_read_mode = mode;
        self
    }

    /// Enable decryption of forwarded messages as specified in draft-wussler-openpgp-forwarding
    #[cfg(feature = "draft-wussler-openpgp-forwarding")]
    #[must_use]
    pub fn enable_draft_forwarding(mut self) -> Self {
        self.draft_forwarding = true;
        self
    }
}

impl<'a> Edata<'a> {
    pub fn try_from_reader(reader: PacketBodyReader<MessageReader<'a>>) -> Result<Self> {
        match reader.packet_header().tag() {
            Tag::SymEncryptedData => {
                let reader = SymEncryptedDataReader::new(reader)?;
                Ok(Self::SymEncryptedData { reader })
            }
            Tag::GnupgAeadData => {
                let reader = SymEncryptedProtectedDataReader::new_gnupg_aead(reader)?;
                Ok(Self::GnupgAeadData { reader })
            }
            Tag::SymEncryptedProtectedData => {
                let reader = SymEncryptedProtectedDataReader::new(reader)?;
                Ok(Self::SymEncryptedProtectedData { reader })
            }
            _ => unreachable!("must not be called with a different tag"),
        }
    }
}

impl BufRead for Edata<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        match self {
            Self::SymEncryptedData { reader } => reader.fill_buf(),
            Self::SymEncryptedProtectedData { reader } => reader.fill_buf(),
            Self::GnupgAeadData { reader } => reader.fill_buf(),
        }
    }

    fn consume(&mut self, amt: usize) {
        match self {
            Self::SymEncryptedData { reader } => reader.consume(amt),
            Self::SymEncryptedProtectedData { reader } => reader.consume(amt),
            Self::GnupgAeadData { reader } => reader.consume(amt),
        }
    }
}

impl Read for Edata<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::SymEncryptedData { reader } => reader.read(buf),
            Self::SymEncryptedProtectedData { reader } => reader.read(buf),
            Self::GnupgAeadData { reader } => reader.read(buf),
        }
    }

    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        match self {
            Self::SymEncryptedData { reader } => reader.read_to_end(buf),
            Self::SymEncryptedProtectedData { reader } => reader.read_to_end(buf),
            Self::GnupgAeadData { reader } => reader.read_to_end(buf),
        }
    }
}

impl<'a> Edata<'a> {
    pub fn packet_header(&self) -> io::Result<PacketHeader> {
        match self {
            Self::SymEncryptedData { reader } => reader.packet_header(),
            Self::SymEncryptedProtectedData { reader } => reader.packet_header(),
            Self::GnupgAeadData { reader } => reader.packet_header(),
        }
    }

    pub fn tag(&self) -> io::Result<Tag> {
        Ok(self.packet_header()?.tag())
    }

    /// Returns the length of the session key of a version 2 SEIPD packet, which its cipher fixes.
    fn seipdv2_session_key_size(&self) -> Option<usize> {
        let Self::SymEncryptedProtectedData { reader } = self else {
            return None;
        };
        match reader.config() {
            ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V2 { sym_alg, .. }) => {
                Some(sym_alg.key_size())
            }
            _ => None,
        }
    }

    pub fn get_mut(&mut self) -> io::Result<&mut PacketBodyReader<MessageReader<'a>>> {
        match self {
            Self::SymEncryptedData { reader } => reader.get_mut(),
            Self::SymEncryptedProtectedData { reader } => reader.get_mut(),
            Self::GnupgAeadData { reader } => reader.get_mut(),
        }
    }

    /// Decrypts only SEIPD (v1 or v2) packets.
    ///
    /// Throws errors if any other encryption containers are encountered in the message
    /// (also see [Self::decrypt_with_options])
    pub fn decrypt(&mut self, key: &PlainSessionKey) -> Result<()> {
        debug!("Edata::decrypt");
        self.decrypt_with_options(key, DecryptionOptions::default())
    }

    /// Decrypt encryption packets, including (optionally) non-standard ones.
    ///
    /// This always decrypts SEIPDv1 and SEIPDv2 containers.
    /// In addition, decryption of legacy SED packets and GnuPG AEAD (packet type 20) can be opted
    /// into via `options`.
    ///
    /// HAZMAT: Depending on the `options` settings, this decrypts malleable SED packets.
    /// Also see <https://www.rfc-editor.org/rfc/rfc9580.html#name-avoiding-ciphertext-malleab>
    pub fn decrypt_with_options(
        &mut self,
        key: &PlainSessionKey,
        options: DecryptionOptions,
    ) -> Result<()> {
        let protected = self.tag()? == Tag::SymEncryptedProtectedData;
        debug!("decrypt_permissive {options:?}: protected = {protected:?}");

        match self {
            Self::SymEncryptedProtectedData { reader } => {
                reader.decrypt(key, options.seipdv1_read_mode)?;
            }
            Self::SymEncryptedData { reader } => {
                if options.legacy {
                    reader.decrypt(key)?;
                } else {
                    bail!(
                        "Decryption of SymEncryptedData is discouraged, 'DecryptionOptions' allows opting into it"
                    )
                }
            }
            Self::GnupgAeadData { reader } => {
                if options.gnupg_aead {
                    // Seipdv1ReadMode doesn't apply here
                    reader.decrypt(key, Seipdv1ReadMode::default())?;
                } else {
                    bail!(
                        "GnuPG's AEAD packet (type 20) is non-standard, 'DecryptionOptions' allows opting into it"
                    )
                }
            }
        }

        Ok(())
    }
}

/// The result of signature verification
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationResult {
    /// This signature was found to be valid against the key.
    Valid(Signature),
    /// The signature was invalid
    Invalid,
}

impl<'a> Message<'a> {
    /// Decompresses the data if compressed.
    pub fn decompress(self) -> Result<Self> {
        match self {
            Message::Compressed { reader, is_nested } => {
                let reader = reader.decompress()?;
                Message::from_compressed(reader, is_nested)
            }
            Message::Signed { reader, is_nested } => Ok(Message::Signed {
                reader: reader.decompress()?,
                is_nested,
            }),
            Message::Encrypted { .. } => Ok(self),
            Message::Literal { .. } => Ok(self),
        }
    }

    /// Recursively find all signatures found in this message and attempt to verify
    /// them against the passed in keys.
    ///
    /// Only signed and one pass signed messages can be verified.
    /// The message must have been read to the end before calling this.
    ///
    /// The current recursion limit is `1024`.
    pub fn verify_nested(&self, keys: &[&dyn VerifyingKey]) -> Result<Vec<VerificationResult>> {
        let mut out = vec![VerificationResult::Invalid; keys.len()];

        match self {
            Message::Signed { reader, .. } => {
                for i in 0..reader.num_signatures()? {
                    for (key, res) in keys.iter().zip(out.iter_mut()) {
                        match self.verify_nested_explicit(i, *key) {
                            Ok(sig) => {
                                *res = VerificationResult::Valid(sig.clone());
                            }
                            Err(_err) => {
                                // no match
                            }
                        }
                    }
                }
            }
            Message::Literal { .. } => {}
            Message::Compressed { .. } => {
                bail!("message must be decompressed before verifying");
            }
            Message::Encrypted { .. } => {
                bail!("message must be decrypted before verifying");
            }
        }

        Ok(out)
    }

    /// Reads the contents and discards it, then verifies the message.
    pub fn verify_read(&mut self, key: &dyn VerifyingKey) -> Result<&Signature> {
        self.drain()?;
        let sig = self.verify(key)?;
        Ok(sig)
    }

    /// Verify this message.
    ///
    /// Only signed and one pass signed messages can be verified.
    /// The message must have been read to the end before calling this.
    ///
    /// If the signature is valid, returns the matching signature.
    pub fn verify(&self, key: &dyn VerifyingKey) -> Result<&Signature> {
        self.verify_nested_explicit(0, key)
    }

    pub fn verify_nested_explicit(
        &self,
        index: usize,
        key: &dyn VerifyingKey,
    ) -> Result<&Signature> {
        match self {
            Message::Signed { reader, .. } => {
                let Some(calculated_hash) = reader.hash(index)? else {
                    bail!("cannot verify message before reading it to the end");
                };
                let Some(signature) = reader.signature(index)? else {
                    bail!("cannot verify message before reading the final signature packet");
                };
                let InnerSignature::Known {
                    ref config,
                    ref signed_hash_value,
                    signature: ref signature_bytes,
                } = signature.inner
                else {
                    bail!("cannot verify unknown hash");
                };

                // Check that the high 16 bits of the hash from the signature packet match with the hash we
                // just calculated.
                //
                // "When verifying a version 6 signature, an implementation MUST reject the signature if
                // these octets do not match the first two octets of the computed hash."
                //
                // (See https://www.rfc-editor.org/rfc/rfc9580.html#name-notes-on-signatures)
                //
                // (Note: we currently also reject v4 signatures if the calculated hash doesn't match the
                // high 16 bits in the signature packet, even though RFC 9580 doesn't strictly require this)
                ensure_eq!(
                    signed_hash_value,
                    calculated_hash.get(0..2).unwrap_or_default(),
                    "signature: invalid signed hash value"
                );

                ensure!(
                    [SignatureType::Binary, SignatureType::Text].contains(&config.typ),
                    format!("signature: unacceptable type {:?}", config.typ)
                );

                Signature::check_signature_key_version_alignment(key, config)?;
                Signature::check_signature_hash_strength(config)?;

                key.verify(config.hash_alg, calculated_hash, signature_bytes)?;
                Ok(signature)
            }
            Message::Compressed { .. } => {
                bail!("message must be decompressed before verifying");
            }
            Message::Encrypted { .. } => {
                bail!("message must be decrypted before verifying");
            }
            Message::Literal { .. } => {
                bail!("message was not signed");
            }
        }
    }

    /// Decrypt the message using the given key.
    /// Returns a message decryptor.
    pub fn decrypt(self, key_pw: &Password, key: &SignedSecretKey) -> Result<Message<'a>> {
        self.decrypt_with_keys(vec![key_pw], vec![key])
    }

    /// Decrypt the message using the given keys.
    /// Returns a message decryptor.
    pub fn decrypt_with_keys(
        self,
        key_passwords: Vec<&Password>,
        secret_keys: Vec<&SignedSecretKey>,
    ) -> Result<Message<'a>> {
        let ring = TheRing {
            secret_keys,
            key_passwords,
            ..Default::default()
        };
        let (msg, _) = self.decrypt_the_ring(ring, true)?;
        Ok(msg)
    }

    /// Decrypt the message using the given key.
    /// Returns a message decryptor.
    ///
    /// HAZMAT: Decrypts (malleable) SED packets.
    pub fn decrypt_legacy(self, key_pw: &Password, key: &SignedSecretKey) -> Result<Message<'a>> {
        let ring = TheRing {
            decrypt_options: DecryptionOptions::new().enable_legacy(),
            secret_keys: vec![key],
            key_passwords: vec![key_pw],
            ..Default::default()
        };
        let (msg, _) = self.decrypt_the_ring(ring, true)?;
        Ok(msg)
    }

    /// Decrypt the message using the given key.
    /// Returns a message decryptor.
    pub fn decrypt_with_password(self, msg_pw: &Password) -> Result<Message<'a>> {
        let ring = TheRing {
            message_password: vec![msg_pw],
            ..Default::default()
        };
        let (msg, _) = self.decrypt_the_ring(ring, true)?;
        Ok(msg)
    }

    pub fn decrypt_with_session_key(self, session_key: PlainSessionKey) -> Result<Message<'a>> {
        let ring = TheRing {
            session_keys: vec![session_key],
            ..Default::default()
        };
        let (msg, _) = self.decrypt_the_ring(ring, true)?;
        Ok(msg)
    }

    /// The most powerful and flexible way to decrypt. Give it all you know, and maybe something will come of it.
    ///
    /// If `abort_early` is true, the first available session key will be used, even if it might be wrong, or mismatch
    /// with others.
    /// If it is set to false, all provided keys, and passwords will be checked and compared.
    /// In this case, if there are different session keys found, it will error out.
    pub fn decrypt_the_ring(
        self,
        ring: TheRing<'_>,
        abort_early: bool,
    ) -> Result<(Message<'a>, RingResult)> {
        match self {
            Message::Compressed { .. } | Message::Literal { .. } => {
                bail!("even the ring can not decrypt plaintext");
            }
            Message::Signed { reader, is_nested } => {
                let (reader, res) = reader.decrypt_the_ring(ring, abort_early)?;
                Ok((Message::Signed { reader, is_nested }, res))
            }
            Message::Encrypted {
                esk,
                mut edata,
                is_nested,
            } => {
                // Lets go and find things, with which we can decrypt
                let decrypt_options = ring.decrypt_options;
                let (session_key, result) =
                    ring.find_session_key(&esk, abort_early, edata.seipdv2_session_key_size())?;
                let Some(session_key) = session_key else {
                    return Err(Error::MissingKey);
                };

                edata.decrypt_with_options(&session_key, decrypt_options)?;

                let message = Message::from_edata(edata, is_nested)?;
                Ok((message, result))
            }
        }
    }

    /// Check if this message is a signature, that was signed with a one pass signature.
    pub fn is_one_pass_signed(&self) -> bool {
        let Message::Signed { reader, .. } = self else {
            return false;
        };
        reader.num_one_pass_signatures().unwrap_or(0) > 0
    }

    pub fn is_encrypted(&self) -> bool {
        matches!(self, Message::Encrypted { .. })
    }

    pub fn is_signed(&self) -> bool {
        matches!(self, Message::Signed { .. })
    }

    /// Is this a compressed message?
    pub fn is_compressed(&self) -> bool {
        matches!(self, Message::Compressed { .. })
    }

    /// Is this a literal message?
    pub fn is_literal(&self) -> bool {
        matches!(self, Message::Literal { .. })
    }

    /// If this is a literal message, returns the literal data header
    pub fn literal_data_header(&self) -> io::Result<Option<&LiteralDataHeader>> {
        match self {
            Self::Literal { reader, .. } => Ok(Some(reader.data_header()?)),
            Self::Compressed { .. } => Ok(None),
            Self::Signed { reader, .. } => reader.get_ref()?.literal_data_header(),
            Self::Encrypted { .. } => Ok(None),
        }
    }

    pub fn packet_header(&self) -> io::Result<PacketHeader> {
        match self {
            Self::Literal { reader, .. } => reader.packet_header(),
            Self::Compressed { reader, .. } => reader.packet_header(),
            Self::Signed { reader, .. } => reader.get_ref()?.packet_header(),
            Self::Encrypted { edata, .. } => edata.packet_header(),
        }
    }

    /// Consumes the reader and reads into a vec.
    ///
    /// NOTE: The output of this call may be arbitrarily large, and allocate a potentially large
    /// amount of memory!
    /// This convenience function is not appropriate for use in environments where "out of memory"
    /// crashes are unacceptable!
    ///
    /// Defensive users should consume `Message` as a streaming reader, wherever possible.
    /// Depending on the use case, wrapping `Message` with a limiting reader
    /// (e.g. via [`std::io::Read::take`] is a good strategy.)
    ///
    /// Caution: If the message still contains unread data after limited reading, the caller must
    /// consider the operation unsuccessful, and proceed accordingly - e.g. by throwing an error.
    /// (If the reader yielded exactly the limited amount of bytes, the caller can test if the
    /// reader will yield one more byte, and if so, fail)
    ///
    /// Note that signatures over a message *can not be verified* with [`Message::verify`]
    /// if the message has not been fully read!
    pub fn as_data_vec(&mut self) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        self.read_to_end(&mut out)?;
        Ok(out)
    }

    /// Consumes the reader and reads into a string.
    ///
    /// NOTE: The output of this call may be arbitrarily large, and allocate a potentially large
    /// amount of memory!
    /// This convenience function is not appropriate for use in environments where "out of memory"
    /// crashes are unacceptable!
    ///
    /// Defensive users should consume `Message` as a streaming reader, wherever possible.
    /// Depending on the use case, wrapping `Message` with a limiting reader
    /// (e.g. via [`std::io::Read::take`] is a good strategy.)
    ///
    /// Caution: If the message still contains unread data after limited reading, the caller must
    /// consider the operation unsuccessful, and proceed accordingly - e.g. by throwing an error.
    /// (If the reader yielded exactly the limited amount of bytes, the caller can test if the
    /// reader will yield one more byte, and if so, fail)
    ///
    /// Note that signatures over a message *can not be verified* with [`Message::verify`]
    /// if the message has not been fully read!
    pub fn as_data_string(&mut self) -> io::Result<String> {
        let mut out = String::new();
        self.read_to_string(&mut out)?;
        Ok(out)
    }

    pub fn into_inner(self) -> io::Result<PacketBodyReader<MessageReader<'a>>> {
        match self {
            Self::Literal { reader, .. } => reader.into_inner(),
            Self::Compressed { reader, .. } => reader.into_inner(),
            Self::Signed { reader, .. } => reader.into_inner(),
            Self::Encrypted { edata, .. } => match edata {
                Edata::SymEncryptedData { reader } => reader.into_inner(),
                Edata::SymEncryptedProtectedData { reader } => reader.into_inner(),
                Edata::GnupgAeadData { reader } => reader.into_inner(),
            },
        }
    }

    pub fn get_mut(&mut self) -> io::Result<&mut PacketBodyReader<MessageReader<'a>>> {
        match self {
            Self::Literal { reader, .. } => reader.get_mut(),
            Self::Compressed { reader, .. } => reader.get_mut(),
            Self::Signed { reader, .. } => reader.get_mut()?.get_mut(),
            Self::Encrypted { edata, .. } => match edata {
                Edata::SymEncryptedData { reader } => reader.get_mut(),
                Edata::SymEncryptedProtectedData { reader } => reader.get_mut(),
                Edata::GnupgAeadData { reader } => reader.get_mut(),
            },
        }
    }

    fn has_buffer_available(&mut self) -> io::Result<bool> {
        let buf = self.fill_inner()?;
        Ok(!buf.is_empty())
    }

    fn is_nested(&self) -> bool {
        match self {
            Self::Literal { is_nested, .. } => *is_nested,
            Self::Compressed { is_nested, .. } => *is_nested,
            Self::Encrypted { is_nested, .. } => *is_nested,
            Self::Signed { is_nested, .. } => *is_nested,
        }
    }

    fn check_trailing_data(&mut self) -> io::Result<()> {
        // if this is a nested message, the outer readers will verify trailing data
        if self.is_nested() {
            return Ok(());
        }
        debug!("checking trailing data");

        // drain the inner reader to ensure no trailing data is contained
        let inner = self.get_mut()?.get_mut()?;
        inner.check_trailing_data()
    }

    fn fill_inner(&mut self) -> io::Result<&[u8]> {
        match self {
            Self::Literal { reader, .. } => reader.fill_buf(),
            Self::Compressed { reader, .. } => reader.fill_buf(),
            Self::Signed { reader, .. } => reader.fill_buf(),
            Self::Encrypted { edata, .. } => edata.fill_buf(),
        }
    }
}

impl Read for Message<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = match self {
            Self::Literal { reader, .. } => reader.read(buf),
            Self::Compressed { reader, .. } => reader.read(buf),
            Self::Signed { reader, .. } => reader.read(buf),
            Self::Encrypted { edata, .. } => edata.read(buf),
        }?;

        if read == 0 {
            self.check_trailing_data()?;
        }

        Ok(read)
    }

    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        let read = match self {
            Self::Literal { reader, .. } => reader.read_to_end(buf),
            Self::Compressed { reader, .. } => reader.read_to_end(buf),
            Self::Signed { reader, .. } => reader.read_to_end(buf),
            Self::Encrypted { edata, .. } => edata.read_to_end(buf),
        }?;

        self.check_trailing_data()?;

        Ok(read)
    }
}

impl BufRead for Message<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        // sad workaround because of compiler lifetime limits
        if !self.has_buffer_available()? {
            self.check_trailing_data()?;
            return Ok(&[][..]);
        }

        self.fill_inner()
    }

    fn consume(&mut self, amt: usize) {
        match self {
            Self::Literal { reader, .. } => reader.consume(amt),
            Self::Compressed { reader, .. } => reader.consume(amt),
            Self::Signed { reader, .. } => reader.consume(amt),
            Self::Encrypted { edata, .. } => edata.consume(amt),
        }
    }
}

/// Like a key ring, but better, and more powerful, serving all your decryption needs.
#[derive(Debug, Default)]
pub struct TheRing<'a> {
    pub secret_keys: Vec<&'a SignedSecretKey>,
    #[cfg(feature = "draft-ietf-openpgp-persistent-symmetric-keys-03")]
    pub persistent_symmetric_keys: Vec<&'a crate::packet::PersistentSymmetricKey>,
    pub key_passwords: Vec<&'a Password>,

    pub message_password: Vec<&'a Password>,
    pub session_keys: Vec<PlainSessionKey>,

    pub decrypt_options: DecryptionOptions,
}

impl TheRing<'_> {
    fn find_session_key(
        mut self,
        esk: &[Esk],
        abort_early: bool,
        seipdv2_session_key_size: Option<usize>,
    ) -> Result<(Option<PlainSessionKey>, RingResult)> {
        let mut result = RingResult {
            secret_keys: vec![InnerRingResult::Unchecked; self.secret_keys.len()],
            #[cfg(feature = "draft-ietf-openpgp-persistent-symmetric-keys-03")]
            persistent_symmetric_keys: vec![
                InnerRingResult::Unchecked;
                self.persistent_symmetric_keys.len()
            ],
            message_password: vec![InnerRingResult::Unchecked; self.message_password.len()],
            session_keys: vec![InnerRingResult::Unchecked; self.session_keys.len()],
        };

        if abort_early {
            // Do we have a session key already?
            if !self.session_keys.is_empty() {
                let session_key = self.session_keys.remove(0);
                if let Some(first) = result.session_keys.first_mut() {
                    *first = InnerRingResult::Ok;
                }
                return Ok((Some(session_key), result));
            }
        }

        // Search ESKs, grouping them by type first

        let mut pkesks = Vec::new();
        let mut skesks = Vec::new();
        for esk in esk {
            match esk {
                Esk::PublicKeyEncryptedSessionKey(k) => pkesks.push(k),
                Esk::SymKeyEncryptedSessionKey(k) => {
                    if let Some(sym_alg) = k.sym_algorithm() {
                        ensure!(
                            sym_alg != SymmetricKeyAlgorithm::Plaintext,
                            "SKESK must not use plaintext"
                        );
                        skesks.push(k)
                    } else {
                        warn!("skipping unsupported SKESK {:?}", k.version());
                    }
                }
            }
        }

        // search asymmetrically encrypted esks
        let mut pkesk_session_keys = Vec::new();

        for esk in &pkesks {
            let typ = match esk.version() {
                PkeskVersion::V3 => EskType::V3_4,
                PkeskVersion::V6 => EskType::V6,
                PkeskVersion::Other(v) => {
                    warn!("unexpected PKESK version {v}");
                    continue;
                }
            };

            let values = esk.values()?;

            debug!("checking esk: {:?}/{:?}", esk.id(), esk.fingerprint());
            for (i, (key, key_result)) in self
                .secret_keys
                .iter()
                .zip(&mut result.secret_keys)
                .enumerate()
            {
                *key_result = InnerRingResult::NoMatch;

                // try primary key
                debug!(
                    "checking primary key: {:?}",
                    key.primary_key.legacy_key_id()
                );
                if esk.match_identity(key.primary_key.public_key()) {
                    let (res, session_key) = self.try_decrypt(
                        values,
                        typ,
                        &key.primary_key,
                        key.primary_key.secret_params().is_encrypted(),
                        seipdv2_session_key_size,
                    );

                    *key_result = res;

                    if let Some(session_key) = session_key {
                        pkesk_session_keys.push((i, session_key));
                    }
                }

                // try subkeys
                for subkey in &key.secret_subkeys {
                    // Once we have found a session key with `key`, stop considering more subkeys.
                    // (This avoids potentially overwriting a good decryption result with failed ones.)
                    if *key_result == InnerRingResult::Ok {
                        break;
                    }

                    debug!("checking subkey: {:?}", subkey.legacy_key_id());
                    if esk.match_identity(subkey.public_key()) {
                        // Detect and reject forwardee keys if DecryptionOptions::draft_forwarding is unset
                        // (only subkeys can currently be forwardee keys, because only subkeys can be decryption keys)
                        #[cfg(feature = "draft-wussler-openpgp-forwarding")]
                        if !self.decrypt_options.draft_forwarding
                            && subkey.key.public_key().is_forwardee_key()
                        {
                            debug!(
                                "draft_forwarding unset in DecryptionOptions, not trying forwardee key: {:?}",
                                subkey.key.public_key().fingerprint()
                            );

                            *key_result = InnerRingResult::Invalid;
                            continue; // go to next subkey
                        }

                        let (res, session_key) = self.try_decrypt(
                            values,
                            typ,
                            &subkey.key,
                            subkey.secret_params().is_encrypted(),
                            seipdv2_session_key_size,
                        );

                        *key_result = res;

                        if let Some(session_key) = session_key {
                            pkesk_session_keys.push((i, session_key));
                        }
                    }
                }
            }
            #[cfg(feature = "draft-ietf-openpgp-persistent-symmetric-keys-03")]
            {
                debug!(
                    "checking esk with persistent symmetric keys: {:?}/{:?}",
                    esk.id(),
                    esk.fingerprint()
                );

                for (i, (psk, psk_result)) in self
                    .persistent_symmetric_keys
                    .iter()
                    .zip(&mut result.persistent_symmetric_keys)
                    .enumerate()
                {
                    *psk_result = InnerRingResult::NoMatch;

                    // try primary key
                    debug!("checking persistent symmetric key: {:?}", psk.fingerprint());
                    if esk.match_identity(psk.public_key()) {
                        let (res, session_key) = self.try_decrypt(
                            values,
                            typ,
                            &psk,
                            psk.secret_params().is_encrypted(),
                            seipdv2_session_key_size,
                        );

                        *psk_result = res;

                        if let Some(session_key) = session_key {
                            pkesk_session_keys.push((i, session_key));
                        }
                    }
                }
            }
        }

        // search password based esks
        let mut skesk_session_keys: Vec<(usize, PlainSessionKey)> = Vec::new();

        for esk in skesks {
            for (i, (pw, pw_result)) in self
                .message_password
                .iter()
                .zip(&mut result.message_password)
                .enumerate()
            {
                // Skip v5 SKESK unless gnupg_aead is enabled
                if !self.decrypt_options.gnupg_aead && esk.version() == SkeskVersion::V5 {
                    debug!("skipping v5 SKESK because allow_gnupg_aead is not enabled: {esk:?}");
                    continue;
                }

                match decrypt_session_key_with_password(esk, pw) {
                    Ok(session_key) => {
                        skesk_session_keys.push((i, session_key));
                        *pw_result = InnerRingResult::Ok;
                        break;
                    }
                    Err(_err) => {
                        *pw_result = InnerRingResult::Invalid;
                    }
                }
            }
        }

        // compare all session keys
        let (is_pkesk_consistent, pkesk_session_key) = if pkesk_session_keys.is_empty() {
            (true, None)
        } else {
            let sk = pkesk_session_keys.remove(0);

            let mut is_consistent = true;

            for (_i, key) in pkesk_session_keys {
                if key != sk.1 {
                    is_consistent = false;
                    break;
                }
            }

            (is_consistent, Some(sk))
        };

        let (is_skesk_consistent, skesk_session_key) = if skesk_session_keys.is_empty() {
            (true, None)
        } else {
            let sk = skesk_session_keys.remove(0);

            let mut is_consistent = true;

            for (_i, key) in skesk_session_keys {
                if key != sk.1 {
                    is_consistent = false;
                    break;
                }
            }

            (is_consistent, Some(sk))
        };

        let (is_sks_consistent, sks_session_key) = if self.session_keys.is_empty() {
            (true, None)
        } else {
            let sk = self.session_keys.remove(0);

            let mut is_consistent = true;

            for key in self.session_keys.iter() {
                if key != &sk {
                    is_consistent = false;
                    break;
                }
            }

            (is_consistent, Some(sk))
        };

        // TODO: the above fails to handle the fact that PlainSessionKey::Unknown will not compare correctly

        let is_consistent = is_sks_consistent && is_skesk_consistent && is_pkesk_consistent;

        if !is_consistent {
            bail!("inconsistent session keys detected");
        }

        if let Some((_, session_key)) = pkesk_session_key {
            return Ok((Some(session_key), result));
        }

        if let Some((_, session_key)) = skesk_session_key {
            return Ok((Some(session_key), result));
        }

        if let Some(session_key) = sks_session_key {
            return Ok((Some(session_key), result));
        }

        Ok((None, result))
    }

    /// Attempt to decrypt `values` with `dec`.
    ///
    /// If `is_locked` is true, try each key_passwords entry (until decryption succeeds).
    ///
    /// A v6 session key whose length differs from `seipdv2_session_key_size` is not accepted.
    fn try_decrypt(
        &self,
        values: &PkeskBytes,
        typ: EskType,
        dec: &dyn DecryptionKey,
        is_locked: bool,
        seipdv2_session_key_size: Option<usize>,
    ) -> (InnerRingResult, Option<PlainSessionKey>) {
        // RSA decryption with a key that does not fit the PKESK does not fail, it returns
        // pseudorandom data, and the checksum of a v6 PKESK accepts 1 in 65536 of those.
        let fits = |session_key: &PlainSessionKey| match (session_key, seipdv2_session_key_size) {
            (PlainSessionKey::V6 { key }, Some(size)) => key.as_ref().len() == size,
            _ => true,
        };

        debug!(
            "found matching key {:?}, trying to decrypt",
            dec.fingerprint()
        );
        if is_locked {
            let mut res = InnerRingResult::Unchecked;

            // unlock
            for pw in &self.key_passwords {
                match dec.decrypt(pw, values, typ) {
                    Ok(Ok(session_key)) if fits(&session_key) => {
                        debug!("decrypted session key");

                        return (InnerRingResult::Ok, Some(session_key));
                    }
                    Ok(Ok(_)) => {
                        debug!("session key does not fit the cipher of the message");

                        return (InnerRingResult::Invalid, None);
                    }
                    Ok(Err(err)) => {
                        debug!("failed to decrypt session key: {:?}", err);

                        return (InnerRingResult::Invalid, None);
                    }
                    Err(err) => {
                        debug!("failed to unlock key: {:?}", err);
                        res = InnerRingResult::InvalidPassword;
                    }
                }
            }

            (res, None)
        } else {
            // `dec` is not locked
            debug!("key is already unlocked");
            match dec.decrypt(&Password::empty(), values, typ) {
                Ok(Ok(session_key)) if fits(&session_key) => {
                    debug!("decrypted session key");

                    (InnerRingResult::Ok, Some(session_key))
                }
                Ok(Ok(_)) => {
                    debug!("session key does not fit the cipher of the message");
                    (InnerRingResult::Invalid, None)
                }
                Ok(Err(err)) | Err(err) => {
                    debug!("failed to decrypt session key: {:?}", err);
                    (InnerRingResult::Invalid, None)
                }
            }
        }
    }
}

/// This is what happens if you use `TheRing`.
#[derive(Debug)]
pub struct RingResult {
    pub secret_keys: Vec<InnerRingResult>,
    #[cfg(feature = "draft-ietf-openpgp-persistent-symmetric-keys-03")]
    pub persistent_symmetric_keys: Vec<InnerRingResult>,
    pub message_password: Vec<InnerRingResult>,
    pub session_keys: Vec<InnerRingResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InnerRingResult {
    /// Value was not checked, due to either an earlier error
    /// or another mechanism already matching
    Unchecked,
    /// No matching ESK packet has been found
    NoMatch,
    /// Unlocking the secret key failed, due to the provided password being invalid.
    InvalidPassword,
    /// Multiple session keys have been found, and they do not match.
    InconsistentSessionKey,
    /// Decryption of the ESK has failed.
    Invalid,
    /// A session key was successfully produced
    /// The actual encrypted data decryption process can still fail.
    Ok,
}

/// Options for generating armored content.
#[derive(Debug, Clone)]
pub struct ArmorOptions<'a> {
    /// Armor headers
    pub headers: Option<&'a armor::Headers>,
    /// Should a checksum be included? Default to `true`.
    pub include_checksum: bool,
}

impl Default for ArmorOptions<'_> {
    fn default() -> Self {
        Self {
            headers: None,
            include_checksum: true,
        }
    }
}

impl<'a> From<Option<&'a armor::Headers>> for ArmorOptions<'a> {
    fn from(headers: Option<&'a armor::Headers>) -> Self {
        Self {
            headers,
            include_checksum: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, io::BufReader};

    use rand::{SeedableRng, rngs::ChaCha8Rng};

    use super::*;
    use crate::{
        composed::{Deserializable, MessageBuilder},
        crypto::{
            aead::{AeadAlgorithm, ChunkSize},
            hash::HashAlgorithm,
        },
        types::{CompressionAlgorithm, StringToKey},
    };

    fn is_send<T: Send>() {}

    #[test]
    fn test_message_send() {
        is_send::<&[u8]>();
        is_send::<MessageReader<'_>>();
        is_send::<Message<'_>>();
    }

    #[test]
    fn test_compression_zlib() {
        test_compression(CompressionAlgorithm::ZLIB);
    }

    #[test]
    fn test_compression_zip() {
        test_compression(CompressionAlgorithm::ZIP);
    }

    #[test]
    fn test_compression_uncompressed() {
        test_compression(CompressionAlgorithm::Uncompressed);
    }

    #[test]
    #[cfg(feature = "bzip2")]
    fn test_compression_bzip2() {
        test_compression(CompressionAlgorithm::BZip2);
    }

    fn test_compression(alg: CompressionAlgorithm) {
        let mut rng = ChaCha8Rng::seed_from_u64(0);

        let data = "hello world";
        let mut builder = MessageBuilder::from_bytes("hello-zlib.txt", data);
        builder.compression(alg);
        let compressed_msg = builder.to_vec(&mut rng).unwrap();

        let uncompressed_msg = Message::from_bytes(&compressed_msg[..])
            .unwrap()
            .decompress()
            .unwrap()
            .as_data_string()
            .unwrap();

        assert_eq!(data, &uncompressed_msg);
    }

    #[test]
    fn test_rsa_encryption_seipdv1() {
        let _ = pretty_env_logger::try_init();

        let (skey, _headers) = SignedSecretKey::from_armor_single(
            fs::File::open("./tests/openpgp-interop/testcases/messages/gnupg-v1-001-decrypt.asc")
                .unwrap(),
        )
        .unwrap();

        // subkey[0] is the encryption key
        let pkey = skey.secret_subkeys[0].public_key();
        let mut rng = rand::rngs::StdRng::seed_from_u64(100);
        let mut rng2 = rand::rngs::StdRng::seed_from_u64(100);

        const DATA: &str = "hello world\n";

        // Encrypt and test that rng is the only source of randomness.
        let armored = {
            let mut builder = MessageBuilder::from_bytes("hello.txt", DATA);
            builder.compression(CompressionAlgorithm::ZLIB);
            let mut builder = builder.seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES128);
            builder.encrypt_to_key(&mut rng, &pkey).unwrap();

            builder
                .to_armored_string(&mut rng, Default::default())
                .unwrap()
        };
        let armored2 = {
            let mut builder = MessageBuilder::from_bytes("hello.txt", DATA);
            builder.compression(CompressionAlgorithm::ZLIB);
            let mut builder = builder.seipd_v1(&mut rng2, SymmetricKeyAlgorithm::AES128);
            builder.encrypt_to_key(&mut rng2, &pkey).unwrap();
            builder
                .to_armored_string(&mut rng2, Default::default())
                .unwrap()
        };

        assert_eq!(armored, armored2);

        // fs::write("./message-rsa.asc", &armored).unwrap();

        let parsed = Message::from_armor(BufReader::new(armored.as_bytes()))
            .unwrap()
            .0;

        let decrypted = parsed.decrypt(&"test".into(), &skey).unwrap();
        let mut decrypted = decrypted.decompress().unwrap();

        assert_eq!(DATA, decrypted.as_data_string().unwrap());
    }

    #[test]
    fn test_rsa_encryption_seipdv2() {
        let (skey, _headers) = SignedSecretKey::from_armor_single(
            fs::File::open("./tests/openpgp-interop/testcases/messages/gnupg-v1-001-decrypt.asc")
                .unwrap(),
        )
        .unwrap();

        // subkey[0] is the encryption key
        let pkey = skey.secret_subkeys[0].public_key();
        let mut rng = rand::rngs::StdRng::seed_from_u64(100);
        let mut rng2 = rand::rngs::StdRng::seed_from_u64(100);

        const DATA: &str = "hello world\n";

        // Encrypt and test that rng is the only source of randomness.
        let armored = {
            let mut builder = MessageBuilder::from_bytes("", DATA);
            builder.compression(CompressionAlgorithm::ZLIB);
            let mut builder = builder.seipd_v2(
                &mut rng,
                SymmetricKeyAlgorithm::AES128,
                AeadAlgorithm::Ocb,
                ChunkSize::default(),
            );
            builder.encrypt_to_key(&mut rng, &pkey).unwrap();
            builder
                .to_armored_string(&mut rng, Default::default())
                .unwrap()
        };
        let armored2 = {
            let mut builder = MessageBuilder::from_bytes("", DATA).seipd_v2(
                &mut rng2,
                SymmetricKeyAlgorithm::AES128,
                AeadAlgorithm::Ocb,
                ChunkSize::default(),
            );
            builder
                .compression(CompressionAlgorithm::ZLIB)
                .encrypt_to_key(&mut rng2, &pkey)
                .unwrap();
            builder
                .to_armored_string(&mut rng2, Default::default())
                .unwrap()
        };

        assert_eq!(armored, armored2);

        // fs::write("./message-rsa.asc", &armored).unwrap();

        let parsed = Message::from_armor(BufReader::new(armored.as_bytes()))
            .unwrap()
            .0;

        let decrypted = parsed.decrypt(&"test".into(), &skey).unwrap();
        let mut decrypted = decrypted.decompress().unwrap();

        assert_eq!(DATA, decrypted.as_data_string().unwrap());
    }

    #[test]
    fn test_x25519_encryption_seipdv1() {
        let (skey, _headers) = SignedSecretKey::from_armor_single(
            fs::File::open("./tests/autocrypt/alice@autocrypt.example.sec.asc").unwrap(),
        )
        .unwrap();

        // subkey[0] is the encryption key
        let pkey = skey.secret_subkeys[0].public_key();
        let mut rng = ChaCha8Rng::seed_from_u64(0);

        const DATA: &str = "hello world\n";

        for _ in 0..1000 {
            let mut builder = MessageBuilder::from_bytes("", DATA)
                .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES128);
            builder
                .compression(CompressionAlgorithm::ZLIB)
                .encrypt_to_key(&mut rng, &pkey)
                .unwrap();
            let armored = builder
                .to_armored_string(&mut rng, Default::default())
                .unwrap();

            // fs::write("./message-x25519.asc", &armored).unwrap();

            let parsed = Message::from_armor(BufReader::new(armored.as_bytes()))
                .unwrap()
                .0;

            let decrypted = parsed.decrypt(&"".into(), &skey).unwrap();
            let mut decrypted = decrypted.decompress().unwrap();

            assert_eq!(DATA, decrypted.as_data_string().unwrap());
        }
    }

    fn x25519_encryption_seipdv2(aead: AeadAlgorithm, sym: SymmetricKeyAlgorithm) {
        let (skey, _headers) = SignedSecretKey::from_armor_single(
            fs::File::open("./tests/autocrypt/alice@autocrypt.example.sec.asc").unwrap(),
        )
        .unwrap();

        // subkey[0] is the encryption key
        let pkey = skey.secret_subkeys[0].public_key();
        let mut rng = ChaCha8Rng::seed_from_u64(0);

        let data = "hello world\n";

        for _ in 0..512 {
            let mut builder = MessageBuilder::from_bytes("hello.txt", data).seipd_v2(
                &mut rng,
                sym,
                aead,
                ChunkSize::default(),
            );
            builder
                .compression(CompressionAlgorithm::ZLIB)
                .encrypt_to_key(&mut rng, &pkey)
                .unwrap();
            let armored = builder
                .to_armored_string(&mut rng, Default::default())
                .unwrap();

            // fs::write("./message-x25519.asc", &armored).unwrap();

            let (parsed, _headers) = Message::from_armor(armored.as_bytes()).unwrap();

            let msg = parsed.decrypt(&"".into(), &skey).unwrap();
            let mut msg = msg.decompress().unwrap();
            let text = msg.as_data_string().unwrap();

            assert_eq!(data, text);
        }
    }

    #[test]
    fn test_x25519_encryption_seipdv2_ocb_aes128() {
        x25519_encryption_seipdv2(AeadAlgorithm::Ocb, SymmetricKeyAlgorithm::AES128);
    }

    #[test]
    fn test_x25519_encryption_seipdv2_eax_aes128() {
        x25519_encryption_seipdv2(AeadAlgorithm::Eax, SymmetricKeyAlgorithm::AES128);
    }

    #[test]
    fn test_x25519_encryption_seipdv2_gcm_aes128() {
        x25519_encryption_seipdv2(AeadAlgorithm::Gcm, SymmetricKeyAlgorithm::AES128);
    }

    #[test]
    fn test_x25519_encryption_seipdv2_ocb_aes192() {
        x25519_encryption_seipdv2(AeadAlgorithm::Ocb, SymmetricKeyAlgorithm::AES192);
    }

    #[test]
    fn test_x25519_encryption_seipdv2_eax_aes192() {
        x25519_encryption_seipdv2(AeadAlgorithm::Eax, SymmetricKeyAlgorithm::AES192);
    }

    #[test]
    fn test_x25519_encryption_seipdv2_gcm_aes192() {
        x25519_encryption_seipdv2(AeadAlgorithm::Gcm, SymmetricKeyAlgorithm::AES192);
    }

    #[test]
    fn test_x25519_encryption_seipdv2_ocb_aes256() {
        x25519_encryption_seipdv2(AeadAlgorithm::Ocb, SymmetricKeyAlgorithm::AES256);
    }

    #[test]
    fn test_x25519_encryption_seipdv2_eax_aes256() {
        x25519_encryption_seipdv2(AeadAlgorithm::Eax, SymmetricKeyAlgorithm::AES256);
    }

    #[test]
    fn test_x25519_encryption_seipdv2_gcm_aes256() {
        x25519_encryption_seipdv2(AeadAlgorithm::Gcm, SymmetricKeyAlgorithm::AES256);
    }

    #[test]
    fn test_password_encryption_seipdv1() {
        let _ = pretty_env_logger::try_init();

        let mut rng = ChaCha8Rng::seed_from_u64(0);

        let s2k = StringToKey::new_default(&mut rng);

        let data = "hello world\n";

        let mut builder = MessageBuilder::from_bytes("hello.txt", data)
            .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES128);

        builder
            .compression(CompressionAlgorithm::ZLIB)
            .encrypt_with_password(s2k, &"secret".into())
            .unwrap();
        let armored = builder
            .to_armored_string(&mut rng, Default::default())
            .unwrap();

        // fs::write("./message-password.asc", &armored).unwrap();

        let parsed = Message::from_armor(BufReader::new(armored.as_bytes()))
            .unwrap()
            .0;
        let decrypted = parsed.decrypt_with_password(&"secret".into()).unwrap();
        let mut decrypted = decrypted.decompress().unwrap();

        assert_eq!(data, decrypted.as_data_string().unwrap());
    }

    fn password_encryption_seipdv2(aead: AeadAlgorithm, sym: SymmetricKeyAlgorithm) {
        let _ = pretty_env_logger::try_init();

        let mut rng = ChaCha8Rng::seed_from_u64(0);

        let data = "hello world\n";
        let s2k = StringToKey::new_default(&mut rng);
        let mut builder = MessageBuilder::from_bytes("hello.txt", data).seipd_v2(
            &mut rng,
            sym,
            aead,
            ChunkSize::default(),
        );
        builder
            .encrypt_with_password(&mut rng, s2k, &"secret".into())
            .unwrap();
        let armored = builder
            .to_armored_string(&mut rng, Default::default())
            .unwrap();

        // fs::write("./message-password.asc", &armored).unwrap();

        let (msg, _headers) = Message::from_armor(armored.as_bytes()).unwrap();

        let mut msg = msg.decrypt_with_password(&"secret".into()).unwrap();
        let text = msg.as_data_string().unwrap();

        assert_eq!(data, text);
    }

    #[test]
    fn test_password_encryption_seipdv2_ocb_aes128() {
        password_encryption_seipdv2(AeadAlgorithm::Ocb, SymmetricKeyAlgorithm::AES128);
    }

    #[test]
    fn test_password_encryption_seipdv2_eax_aes128() {
        password_encryption_seipdv2(AeadAlgorithm::Eax, SymmetricKeyAlgorithm::AES128);
    }

    #[test]
    fn test_password_encryption_seipdv2_gcm_aes128() {
        password_encryption_seipdv2(AeadAlgorithm::Gcm, SymmetricKeyAlgorithm::AES128);
    }

    #[test]
    fn test_password_encryption_seipdv2_ocb_aes192() {
        password_encryption_seipdv2(AeadAlgorithm::Ocb, SymmetricKeyAlgorithm::AES192);
    }

    #[test]
    fn test_password_encryption_seipdv2_eax_aes192() {
        password_encryption_seipdv2(AeadAlgorithm::Eax, SymmetricKeyAlgorithm::AES192);
    }

    #[test]
    fn test_password_encryption_seipdv2_gcm_aes192() {
        password_encryption_seipdv2(AeadAlgorithm::Gcm, SymmetricKeyAlgorithm::AES192);
    }

    #[test]
    fn test_password_encryption_seipdv2_ocb_aes256() {
        password_encryption_seipdv2(AeadAlgorithm::Ocb, SymmetricKeyAlgorithm::AES256);
    }

    #[test]
    fn test_password_encryption_seipdv2_eax_aes256() {
        password_encryption_seipdv2(AeadAlgorithm::Eax, SymmetricKeyAlgorithm::AES256);
    }

    #[test]
    fn test_password_encryption_seipdv2_gcm_aes256() {
        password_encryption_seipdv2(AeadAlgorithm::Gcm, SymmetricKeyAlgorithm::AES256);
    }

    #[test]
    fn test_no_plaintext_decryption() {
        // Invalid message "encrypted" with plaintext algorithm.
        // Generated with the Python script below.
        let msg_raw = b"\xc3\x04\x04\x00\x00\x08\xd2-\x01\x00\x00\xcb\x12b\x00\x00\x00\x00\x00Hello world!\xd3\x14\xc3\xadw\x022\x05\x0ek'k\x8d\x12\xaa8\r'\x8d\xc0\x82)";
        /*
                import hashlib
                import sys
                data = (
                    b"\xc3"  # PTag = 11000011, new packet format, tag 3 = SKESK
                    b"\x04"  # Packet length, 4
                    b"\x04"  # Version number, 4
                    b"\x00"  # Algorithm, plaintext
                    b"\x00\x08"  # S2K specifier, Simple S2K, SHA256
                    b"\xd2"  # PTag = 1101 0010, new packet format, tag 18 = SEIPD
                    b"\x2d"  # Packet length, 45
                    b"\x01"  # Version number, 1
                )
                inner_data = (
                    b"\x00\x00"  # IV
                    b"\xcb"  # PTag = 11001011, new packet format, tag 11 = literal data packet
                    b"\x12"  # Packet length, 18
                    b"\x62"  # Binary data ('b')
                    b"\x00"  # No filename, empty filename length
                    b"\x00\x00\x00\x00"  # Date
                    b"Hello world!"
                )
                data += inner_data
                data += (
                    b"\xd3"  # Modification Detection Code packet, tag 19
                    b"\x14"  # MDC packet length, 20 bytes
                )
                data += hashlib.new("SHA1", inner_data + b"\xd3\x14").digest()
                print(data)
        */
        let msg = Message::from_bytes(&msg_raw[..]).unwrap();

        // Before the fix message eventually decrypted to
        //   Literal(LiteralData { packet_version: New, mode: Binary, created: 1970-01-01T00:00:00Z, file_name: "", data: "48656c6c6f20776f726c6421" })
        // where "48656c6c6f20776f726c6421" is an encoded "Hello world!" string.
        dbg!(&msg);
        let decrypted_err = msg
            .decrypt_with_password(&"foobarbaz".into())
            .err()
            .unwrap()
            .to_string();
        assert!(decrypted_err.contains("plaintext"), "{}", decrypted_err);
    }

    #[test]
    fn test_x25519_signing_string() {
        let _ = pretty_env_logger::try_init();

        let (skey, _headers) = SignedSecretKey::from_armor_single(
            fs::File::open("./tests/autocrypt/alice@autocrypt.example.sec.asc").unwrap(),
        )
        .unwrap();

        let pkey = skey.public_key();
        let mut rng = ChaCha8Rng::seed_from_u64(0);

        let mut builder = MessageBuilder::from_bytes("hello.txt", "hello world\n".as_bytes());
        builder
            .sign_text()
            .sign(&*skey, Password::empty(), HashAlgorithm::Sha256);

        let armored = builder
            .to_armored_string(&mut rng, ArmorOptions::default())
            .expect("serialize");
        // fs::write("./message-string-signed-x25519.asc", &armored).unwrap();

        let (mut parsed, _headers) = Message::from_armor(armored.as_bytes()).expect("parsing");

        let mut sink = vec![];
        parsed.read_to_end(&mut sink).expect("read message");
        parsed.verify(pkey).expect("verify");
    }

    #[test]
    fn test_x25519_signing_bytes() {
        let (skey, _headers) = SignedSecretKey::from_armor_single(
            fs::File::open("./tests/autocrypt/alice@autocrypt.example.sec.asc").unwrap(),
        )
        .unwrap();

        let pkey = skey.public_key();
        let mut rng = ChaCha8Rng::seed_from_u64(0);

        let mut builder = MessageBuilder::from_bytes("hello.txt", "hello world\n".as_bytes());
        builder.sign(&*skey, Password::empty(), HashAlgorithm::Sha256);

        let armored = builder
            .to_armored_string(&mut rng, ArmorOptions::default())
            .expect("serialize");
        // fs::write("./message-bytes-signed-x25519.asc", &armored).unwrap();

        let mut parsed = Message::from_armor(BufReader::new(armored.as_bytes()))
            .unwrap()
            .0;
        let mut sink = vec![];
        parsed.read_to_end(&mut sink).expect("read message");
        parsed.verify(pkey).unwrap();
    }

    #[test]
    fn test_x25519_signing_bytes_compressed() {
        let (skey, _headers) = SignedSecretKey::from_armor_single(
            fs::File::open("./tests/autocrypt/alice@autocrypt.example.sec.asc").unwrap(),
        )
        .unwrap();

        let pkey = skey.public_key();
        let mut rng = ChaCha8Rng::seed_from_u64(0);

        let mut builder = MessageBuilder::from_bytes("hello.txt", "hello world\n".as_bytes());
        builder.sign(&*skey, Password::empty(), HashAlgorithm::Sha256);
        builder.compression(CompressionAlgorithm::ZLIB);

        let armored = builder
            .to_armored_string(&mut rng, ArmorOptions::default())
            .expect("serialize");
        // fs::write("./message-bytes-compressed-signed-x25519.asc", &armored).unwrap();

        let parsed = Message::from_armor(BufReader::new(armored.as_bytes()))
            .unwrap()
            .0;
        let mut decompressed = parsed.decompress().expect("decompress");
        let mut sink = vec![];
        decompressed.read_to_end(&mut sink).expect("read message");

        decompressed.verify(pkey).unwrap();
    }

    #[test]
    fn test_rsa_signing_string() {
        let _ = pretty_env_logger::try_init();

        let (skey, _headers) = SignedSecretKey::from_armor_single(
            fs::File::open("./tests/openpgp-interop/testcases/messages/gnupg-v1-001-decrypt.asc")
                .unwrap(),
        )
        .unwrap();
        let pkey = skey.public_key();

        let mut rng = ChaCha8Rng::seed_from_u64(0);

        let inputs = [
            &b"hello world\r\n"[..],
            &b"hello world\n"[..],
            &b"hello world\r"[..],
        ];

        for input in inputs {
            let mut builder = MessageBuilder::from_bytes("hello.txt", input);
            builder
                .sign_text()
                .sign(&*skey, Password::from("test"), HashAlgorithm::Sha256);

            let armored = builder
                .to_armored_string(&mut rng, ArmorOptions::default())
                .expect("serialize");

            // fs::write("./message-string-signed-rsa.asc", &armored).unwrap();

            // signed_msg.verify(&*pkey).unwrap();

            let (mut parsed, _headers) =
                Message::from_armor(BufReader::new(armored.as_bytes())).unwrap();

            let mut sink = vec![];
            parsed.read_to_end(&mut sink).expect("read message");
            assert_eq!(sink, input);
            parsed.verify(pkey).expect("signature verification");
        }
    }

    #[test]
    fn test_rsa_signing_bytes() {
        let (skey, _headers) = SignedSecretKey::from_armor_single(
            fs::File::open("./tests/openpgp-interop/testcases/messages/gnupg-v1-001-decrypt.asc")
                .unwrap(),
        )
        .unwrap();
        let pkey = skey.public_key();

        let mut rng = ChaCha8Rng::seed_from_u64(0);

        let mut builder = MessageBuilder::from_bytes("hello.txt", "hello world\n".as_bytes());
        builder.sign(&*skey, Password::from("test"), HashAlgorithm::Sha256);

        let armored = builder
            .to_armored_string(&mut rng, ArmorOptions::default())
            .expect("serialize");

        // fs::write("./message-string-signed-rsa.asc", &armored).unwrap();

        let (mut parsed, _headers) =
            Message::from_armor(BufReader::new(armored.as_bytes())).unwrap();

        let mut sink = vec![];
        parsed.read_to_end(&mut sink).expect("read message");
        parsed.verify(pkey).unwrap();
    }

    #[test]
    fn test_rsa_signing_bytes_compressed() {
        let (skey, _headers) = SignedSecretKey::from_armor_single(
            fs::File::open("./tests/openpgp-interop/testcases/messages/gnupg-v1-001-decrypt.asc")
                .unwrap(),
        )
        .unwrap();
        let pkey = skey.public_key();

        for _ in 0..100 {
            let mut rng = ChaCha8Rng::seed_from_u64(0);

            let mut builder = MessageBuilder::from_bytes("hello.txt", "hello world\n".as_bytes());
            builder.compression(CompressionAlgorithm::ZLIB);

            builder.sign(&*skey, Password::from("test"), HashAlgorithm::Sha256);

            let armored = builder
                .to_armored_string(&mut rng, ArmorOptions::default())
                .expect("serialize");

            // fs::write("./message-string-signed-rsa.asc", &armored).unwrap();

            // signed_msg.verify(&*pkey).unwrap();

            let parsed = Message::from_armor(BufReader::new(armored.as_bytes()))
                .unwrap()
                .0;
            let mut decompressed = parsed.decompress().expect("decompress");
            let mut sink = vec![];
            decompressed.read_to_end(&mut sink).expect("read message");
            decompressed.verify(pkey).unwrap();
        }
    }
}
