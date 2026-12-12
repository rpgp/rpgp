//! Decryption for SEIPDv1 encrypted data packets and SED legacy encrypted data packets.
//!
//! See <https://www.rfc-editor.org/rfc/rfc9580#name-version-1-symmetrically-enc>
//! and <https://www.rfc-editor.org/rfc/rfc9580#name-symmetrically-encrypted-dat>

use std::{
    borrow::BorrowMut,
    io::{self, BufRead, Read},
};

use aes::{Aes128, Aes192, Aes256};
use blowfish::Blowfish;
use bytes::{Buf, BytesMut};
use camellia::{Camellia128, Camellia192, Camellia256};
use cast5::Cast5;
use cfb_mode::{BufDecryptor, cipher::KeyIvInit};
use cipher::{BlockCipherEncrypt, BlockSizeUser};
use des::TdesEde3;
use idea::Idea;
use log::debug;
use sha1::{Digest, Sha1};
use sm4::Sm4;
use subtle::ConstantTimeEq;
use twofish::Twofish;
use zeroize::Zeroizing;

use crate::{
    crypto::sym::SymmetricKeyAlgorithm,
    errors::{Error, Result, bail},
    parsing_reader::BufReadParsing,
    types::Seipdv1ReadMode,
    util::{fill_buffer, fill_buffer_bytes},
};

const MDC_LEN: usize = 22;
const BUFFER_SIZE: usize = 1024 * 8;

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum StreamDecryptor<R>
where
    R: BufRead,
{
    Idea(StreamDecryptorInner<Idea, R>),
    TripleDes(StreamDecryptorInner<TdesEde3, R>),
    Cast5(StreamDecryptorInner<Cast5, R>),
    Blowfish(StreamDecryptorInner<Blowfish, R>),
    Aes128(StreamDecryptorInner<Aes128, R>),
    Aes192(StreamDecryptorInner<Aes192, R>),
    Aes256(StreamDecryptorInner<Aes256, R>),
    Twofish(StreamDecryptorInner<Twofish, R>),
    Camellia128(StreamDecryptorInner<Camellia128, R>),
    Camellia192(StreamDecryptorInner<Camellia192, R>),
    Camellia256(StreamDecryptorInner<Camellia256, R>),
    Sm4(StreamDecryptorInner<Sm4, R>),
}

impl<R> BufRead for StreamDecryptor<R>
where
    R: BufRead,
{
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        match self {
            Self::Idea(i) => i.fill_buf(),
            Self::TripleDes(i) => i.fill_buf(),
            Self::Cast5(i) => i.fill_buf(),
            Self::Blowfish(i) => i.fill_buf(),
            Self::Aes128(i) => i.fill_buf(),
            Self::Aes192(i) => i.fill_buf(),
            Self::Aes256(i) => i.fill_buf(),
            Self::Twofish(i) => i.fill_buf(),
            Self::Camellia128(i) => i.fill_buf(),
            Self::Camellia192(i) => i.fill_buf(),
            Self::Camellia256(i) => i.fill_buf(),
            Self::Sm4(i) => i.fill_buf(),
        }
    }

    fn consume(&mut self, amt: usize) {
        match self {
            Self::Idea(i) => i.consume(amt),
            Self::TripleDes(i) => i.consume(amt),
            Self::Cast5(i) => i.consume(amt),
            Self::Blowfish(i) => i.consume(amt),
            Self::Aes128(i) => i.consume(amt),
            Self::Aes192(i) => i.consume(amt),
            Self::Aes256(i) => i.consume(amt),
            Self::Twofish(i) => i.consume(amt),
            Self::Camellia128(i) => i.consume(amt),
            Self::Camellia192(i) => i.consume(amt),
            Self::Camellia256(i) => i.consume(amt),
            Self::Sm4(i) => i.consume(amt),
        }
    }
}

impl<R> Read for StreamDecryptor<R>
where
    R: BufRead,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Idea(i) => i.read(buf),
            Self::TripleDes(i) => i.read(buf),
            Self::Cast5(i) => i.read(buf),
            Self::Blowfish(i) => i.read(buf),
            Self::Aes128(i) => i.read(buf),
            Self::Aes192(i) => i.read(buf),
            Self::Aes256(i) => i.read(buf),
            Self::Twofish(i) => i.read(buf),
            Self::Camellia128(i) => i.read(buf),
            Self::Camellia192(i) => i.read(buf),
            Self::Camellia256(i) => i.read(buf),
            Self::Sm4(i) => i.read(buf),
        }
    }
    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        match self {
            Self::Idea(i) => i.read_to_end(buf),
            Self::TripleDes(i) => i.read_to_end(buf),
            Self::Cast5(i) => i.read_to_end(buf),
            Self::Blowfish(i) => i.read_to_end(buf),
            Self::Aes128(i) => i.read_to_end(buf),
            Self::Aes192(i) => i.read_to_end(buf),
            Self::Aes256(i) => i.read_to_end(buf),
            Self::Twofish(i) => i.read_to_end(buf),
            Self::Camellia128(i) => i.read_to_end(buf),
            Self::Camellia192(i) => i.read_to_end(buf),
            Self::Camellia256(i) => i.read_to_end(buf),
            Self::Sm4(i) => i.read_to_end(buf),
        }
    }
}

impl<R> StreamDecryptor<R>
where
    R: BufRead,
{
    pub fn new(
        alg: SymmetricKeyAlgorithm,
        protected: bool,
        seipdv1_read_mode: Seipdv1ReadMode,
        key: &[u8],
        ciphertext: R,
    ) -> Result<Self> {
        match alg {
            SymmetricKeyAlgorithm::Plaintext => {
                bail!("'Plaintext' is not a legal cipher for encrypted data")
            }
            SymmetricKeyAlgorithm::IDEA => Ok(StreamDecryptor::Idea(StreamDecryptorInner::new(
                protected,
                seipdv1_read_mode,
                ciphertext,
                key,
            )?)),
            SymmetricKeyAlgorithm::TripleDES => Ok(StreamDecryptor::TripleDes(
                StreamDecryptorInner::new(protected, seipdv1_read_mode, ciphertext, key)?,
            )),
            SymmetricKeyAlgorithm::CAST5 => Ok(StreamDecryptor::Cast5(StreamDecryptorInner::new(
                protected,
                seipdv1_read_mode,
                ciphertext,
                key,
            )?)),
            SymmetricKeyAlgorithm::Blowfish => Ok(StreamDecryptor::Blowfish(
                StreamDecryptorInner::new(protected, seipdv1_read_mode, ciphertext, key)?,
            )),
            SymmetricKeyAlgorithm::AES128 => Ok(StreamDecryptor::Aes128(
                StreamDecryptorInner::new(protected, seipdv1_read_mode, ciphertext, key)?,
            )),
            SymmetricKeyAlgorithm::AES192 => Ok(StreamDecryptor::Aes192(
                StreamDecryptorInner::new(protected, seipdv1_read_mode, ciphertext, key)?,
            )),
            SymmetricKeyAlgorithm::AES256 => Ok(StreamDecryptor::Aes256(
                StreamDecryptorInner::new(protected, seipdv1_read_mode, ciphertext, key)?,
            )),
            SymmetricKeyAlgorithm::Twofish => Ok(StreamDecryptor::Twofish(
                StreamDecryptorInner::new(protected, seipdv1_read_mode, ciphertext, key)?,
            )),
            SymmetricKeyAlgorithm::Camellia128 => Ok(StreamDecryptor::Camellia128(
                StreamDecryptorInner::new(protected, seipdv1_read_mode, ciphertext, key)?,
            )),
            SymmetricKeyAlgorithm::Camellia192 => Ok(StreamDecryptor::Camellia192(
                StreamDecryptorInner::new(protected, seipdv1_read_mode, ciphertext, key)?,
            )),
            SymmetricKeyAlgorithm::Camellia256 => Ok(StreamDecryptor::Camellia256(
                StreamDecryptorInner::new(protected, seipdv1_read_mode, ciphertext, key)?,
            )),
            SymmetricKeyAlgorithm::Sm4 => Ok(StreamDecryptor::Sm4(StreamDecryptorInner::new(
                protected,
                seipdv1_read_mode,
                ciphertext,
                key,
            )?)),
            SymmetricKeyAlgorithm::Private10 | SymmetricKeyAlgorithm::Other(_) => {
                bail!("SymmetricKeyAlgorithm {} is unsupported", u8::from(alg))
            }
        }
    }

    pub fn into_inner(self) -> io::Result<R> {
        match self {
            Self::Idea(i) => i.into_inner(),
            Self::TripleDes(i) => i.into_inner(),
            Self::Cast5(i) => i.into_inner(),
            Self::Blowfish(i) => i.into_inner(),
            Self::Aes128(i) => i.into_inner(),
            Self::Aes192(i) => i.into_inner(),
            Self::Aes256(i) => i.into_inner(),
            Self::Twofish(i) => i.into_inner(),
            Self::Camellia128(i) => i.into_inner(),
            Self::Camellia192(i) => i.into_inner(),
            Self::Camellia256(i) => i.into_inner(),
            Self::Sm4(i) => i.into_inner(),
        }
    }

    pub fn get_ref(&self) -> io::Result<&R> {
        match self {
            Self::Idea(i) => i.get_ref(),
            Self::TripleDes(i) => i.get_ref(),
            Self::Cast5(i) => i.get_ref(),
            Self::Blowfish(i) => i.get_ref(),
            Self::Aes128(i) => i.get_ref(),
            Self::Aes192(i) => i.get_ref(),
            Self::Aes256(i) => i.get_ref(),
            Self::Twofish(i) => i.get_ref(),
            Self::Camellia128(i) => i.get_ref(),
            Self::Camellia192(i) => i.get_ref(),
            Self::Camellia256(i) => i.get_ref(),
            Self::Sm4(i) => i.get_ref(),
        }
    }

    pub fn get_mut(&mut self) -> io::Result<&mut R> {
        match self {
            Self::Idea(i) => i.get_mut(),
            Self::TripleDes(i) => i.get_mut(),
            Self::Cast5(i) => i.get_mut(),
            Self::Blowfish(i) => i.get_mut(),
            Self::Aes128(i) => i.get_mut(),
            Self::Aes192(i) => i.get_mut(),
            Self::Aes256(i) => i.get_mut(),
            Self::Twofish(i) => i.get_mut(),
            Self::Camellia128(i) => i.get_mut(),
            Self::Camellia192(i) => i.get_mut(),
            Self::Camellia256(i) => i.get_mut(),
            Self::Sm4(i) => i.get_mut(),
        }
    }
}

#[derive(derive_more::Debug)]
pub enum MaybeProtected {
    /// In "CheckFirst" mode, the message is first decrypted in full, to check the integrity
    /// protection.
    ///
    /// The maximum message size (in bytes) must be specified. If an encrypted message exceeds
    /// this limit, decryption returns an error (to avoid running out of memory).
    ProtectedCheckFirst {
        /// We use regular sha1 for MDC, not sha1_checked.
        /// Collisions are not currently a concern with MDC.
        hasher: Sha1,

        max_message_size: usize,
    },

    /// Decrypt the message in streaming mode, which releases plaintext before the message's
    /// integrity has been checked.
    ProtectedStreaming {
        /// We use regular sha1 for MDC, not sha1_checked.
        /// Collisions are not currently a concern with MDC.
        hasher: Sha1,
    },

    /// Encrypted message without integrity protection (using the legacy "Symmetrically Encrypted
    /// Data" packet)
    Unprotected { key: Zeroizing<Vec<u8>> },
}

/// State machine that reads from the encrypted input stream and performs decryption.
///
///
/// StreamDecryptorInner support three modes of operation:
/// - SEIPDv1 packets are read in "check first" mode by default (`Seipdv1ReadMode::CheckFirst`).
///   This mode only ever releases plaintext after the MDC check.
/// - SEIPDv1 packets can be read in "streaming" mode (`Seipdv1ReadMode::Streaming`).
///   This may release unauthenticated plaintext before the MDC check.
/// - SED packets are always read in streaming mode (`Unprotected`).
///
/// The state models which part of the input stream is currently being read:
///
/// - In the `Prefix` state, the block-size sized random octets plus two repeated octets are read
///   for SEIPDv1 (or the "random prefix" for SED).
/// - In the `Data` state, the encrypted plaintext is read from the input stream.
/// - In the `Done` state, the input stream has been fully processed.
///   For SEIPDv1 packets, in this state, the MDC has also been read and checked.
///
/// The decrypted plaintext can be obtained by a caller when reading from this object via
/// `std::io::Read`.
/// This happens only in the `Done` state for non-streaming SEIPDv1 mode.
/// In streaming modes, reading can happen in both the `Data` and `Done` states.
///
/// If any decrypted plaintext is currently available, it is stored in `buffer`, and can be
/// consumed by the reader from there.
#[derive(derive_more::Debug)]
pub enum StreamDecryptorInner<M, R>
where
    M: BlockCipherEncrypt,
    BufDecryptor<M>: KeyIvInit,
    R: BufRead,
{
    Prefix {
        #[debug("BufDecryptor")]
        decryptor: BufDecryptor<M>,
        prefix: BytesMut,
        source: R,
        protected: MaybeProtected,
    },
    Data {
        /// How much data has been decrypted and hashed and is available
        /// in the `buffer`, without MDC.
        data_available: usize,
        #[debug("BufDecryptor")]
        decryptor: BufDecryptor<M>,
        buffer: BytesMut,
        source: R,
        protected: MaybeProtected,
    },
    Done {
        buffer: BytesMut,
        source: R,
    },
    Error,
}

impl<M, R> StreamDecryptorInner<M, R>
where
    M: BlockCipherEncrypt,
    BufDecryptor<M>: KeyIvInit,
    R: BufRead,
{
    fn new(
        protected: bool,
        seipdv1_read_mode: Seipdv1ReadMode,
        source: R,
        key: &[u8],
    ) -> Result<Self> {
        debug!("protected decrypt stream");

        let bs = <M as BlockSizeUser>::block_size();

        // IV is all zeroes
        let iv_vec = vec![0u8; bs];

        let decryptor = BufDecryptor::<M>::new_from_slices(key, &iv_vec)?;
        let prefix_len = bs + 2;

        let protected = if protected {
            // checksum over unencrypted data
            let hasher = Sha1::default();

            match seipdv1_read_mode {
                Seipdv1ReadMode::CheckFirst { max_message_size } => {
                    MaybeProtected::ProtectedCheckFirst {
                        hasher,
                        max_message_size,
                    }
                }
                Seipdv1ReadMode::Streaming => MaybeProtected::ProtectedStreaming { hasher },
            }
        } else {
            MaybeProtected::Unprotected {
                key: key.to_vec().into(),
            }
        };

        Ok(Self::Prefix {
            decryptor,
            prefix: BytesMut::zeroed(prefix_len),
            source,
            protected,
        })
    }

    fn into_inner(self) -> io::Result<R> {
        match self {
            Self::Prefix { source, .. } => Ok(source),
            Self::Data { source, .. } => Ok(source),
            Self::Done { source, .. } => Ok(source),
            Self::Error => Err(io::Error::other("StreamDecryptorInner errored")),
        }
    }

    fn get_ref(&self) -> io::Result<&R> {
        match self {
            Self::Prefix { source, .. } => Ok(source),
            Self::Data { source, .. } => Ok(source),
            Self::Done { source, .. } => Ok(source),
            Self::Error => Err(io::Error::other("StreamDecryptorInner errored")),
        }
    }

    fn get_mut(&mut self) -> io::Result<&mut R> {
        match self {
            Self::Prefix { source, .. } => Ok(source),
            Self::Data { source, .. } => Ok(source),
            Self::Done { source, .. } => Ok(source),
            Self::Error => Err(io::Error::other("StreamDecryptorInner errored")),
        }
    }

    fn fill_inner(&mut self) -> io::Result<()> {
        if matches!(self, Self::Prefix { .. }) {
            self.advance_prefix()?;
        }
        match self {
            Self::Prefix { .. } => unreachable!("advance_prefix must transition away from Prefix"),
            Self::Data { .. } => match self.fill_data() {
                Ok(is_last_read) => {
                    if is_last_read {
                        self.finalize_data()?;
                    }
                }
                Err(e) => {
                    *self = Self::Error;
                    return Err(e);
                }
            },
            Self::Done { .. } => {}
            Self::Error => return Err(io::Error::other("decryptor is in error state")),
        }
        Ok(())
    }

    /// Reads and decrypts the CFB prefix, then transitions to the `Data` state.
    fn advance_prefix(&mut self) -> io::Result<()> {
        match std::mem::replace(self, Self::Error) {
            Self::Prefix {
                mut decryptor,
                mut prefix,
                mut source,
                mut protected,
            } => {
                let bs = <M as BlockSizeUser>::block_size();

                let read = fill_buffer(&mut source, &mut prefix, Some(bs + 2))?;
                if read < bs + 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "missing quick check",
                    ));
                }

                match protected.borrow_mut() {
                    MaybeProtected::Unprotected { key } => {
                        // legacy resyncing
                        let encrypted_prefix = prefix
                            .get(2..)
                            .ok_or_else(|| io::Error::other("prefix is too short"))?
                            .to_vec();
                        decryptor.decrypt(&mut prefix);
                        decryptor = BufDecryptor::<M>::new_from_slices(key, &encrypted_prefix)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                    }
                    MaybeProtected::ProtectedStreaming { hasher, .. }
                    | MaybeProtected::ProtectedCheckFirst { hasher, .. } => {
                        decryptor.decrypt(&mut prefix);
                        hasher.update(&prefix);
                    }
                }

                *self = Self::Data {
                    data_available: 0,
                    decryptor,
                    buffer: BytesMut::with_capacity(BUFFER_SIZE),
                    source,
                    protected,
                };
                Ok(())
            }
            _ => unreachable!("advance_prefix called in non-prefix state"),
        }
    }

    /// Fills the buffer with the next chunk of decrypted data.
    ///
    /// Returns `true` if the source is exhausted (last read).
    fn fill_data(&mut self) -> io::Result<bool> {
        let Self::Data {
            data_available,
            decryptor,
            buffer,
            source,
            protected,
        } = self
        else {
            unreachable!("fill_data called in non-data state")
        };

        // In streaming modes, if we have enough buffered data, don't read more now.
        match protected {
            MaybeProtected::ProtectedStreaming { .. } => {
                // For `Seipdv1Streaming`, keep at least MDC_LEN bytes back for the MDC check at the end
                if buffer.remaining() > MDC_LEN {
                    return Ok(false);
                }
            }
            MaybeProtected::Unprotected { .. } => {
                // For SED any amount is enough
                if buffer.has_remaining() {
                    return Ok(false);
                }
            }
            MaybeProtected::ProtectedCheckFirst { .. } => {}
        }

        let current_len = buffer.remaining();

        let is_last_read = match protected {
            MaybeProtected::ProtectedCheckFirst {
                max_message_size, ..
            } => {
                // Non-Streaming decryption: Read the entire input stream in one go.

                // Note: BytesMut grows as needed to hold all the data.
                let read = fill_buffer_bytes(&mut *source, buffer, *max_message_size)?;

                if read == *max_message_size {
                    // If the source yields more data, the message exceeds the supported size
                    // and we error out
                    if source.read_u8().is_ok() {
                        return Err(io::Error::other(
                            "Input stream too long for ProtectedCheckFirst mode",
                        ));
                    }
                }

                true
            }

            _ => {
                // Streaming decryption: read until `buffer` contains BUFFER_SIZE bytes
                let buf_size = BUFFER_SIZE;
                let to_read = buf_size - current_len;
                let read = fill_buffer_bytes(source, buffer, buf_size)?;

                read < to_read
            }
        };

        let new_data = buffer
            .get_mut(current_len..)
            .ok_or_else(|| io::Error::other("buffer shrank while filling"))?;
        decryptor.decrypt(new_data);

        match protected {
            MaybeProtected::ProtectedCheckFirst { hasher, .. }
            | MaybeProtected::ProtectedStreaming { hasher, .. } => {
                // For any valid input, the buffer must contain at least MDC_LEN bytes here
                if buffer.remaining() < MDC_LEN {
                    return Err(io::Error::other(Error::MdcError));
                }

                let start = *data_available;
                debug_assert!(buffer.len() >= MDC_LEN);
                let end = buffer.len() - MDC_LEN;
                if let Some(data) = buffer.get(start..end) {
                    hasher.update(data);

                    if !is_last_read {
                        *data_available += end - start;
                    }
                }
            }
            MaybeProtected::Unprotected { .. } => {
                if !is_last_read {
                    let start = *data_available;
                    let end = buffer.len();
                    if start < end {
                        *data_available += end - start;
                    }
                }
            }
        }

        Ok(is_last_read)
    }

    /// Verifies the MDC and transitions from the `Data` state to `Done`.
    fn finalize_data(&mut self) -> io::Result<()> {
        match std::mem::replace(self, Self::Error) {
            Self::Data {
                mut buffer,
                source,
                protected,
                ..
            } => {
                match protected {
                    MaybeProtected::ProtectedCheckFirst { mut hasher, .. }
                    | MaybeProtected::ProtectedStreaming { mut hasher, .. } => {
                        // Check the validity of the MDC in the message

                        // The MDC as found in the message.
                        // MDC is: 1 byte packet tag, 1 byte length prefix and 20 bytes SHA1 hash.
                        let msg_mdc = buffer.split_off(buffer.len() - MDC_LEN);

                        let Some((header, msg_hash)) = msg_mdc.split_first_chunk::<2>() else {
                            return Err(io::Error::other(Error::MdcError));
                        };
                        hasher.update(header);
                        let hash: [u8; 20] = hasher.finalize().into();

                        // Constant-time comparison of MDC from message against expected values
                        let mdc_ok = header[0].ct_eq(&0xD3) // MDC tag
                            & header[1].ct_eq(&0x14) // MDC length
                            & msg_hash.ct_eq(hash.as_slice());
                        if bool::from(!mdc_ok) {
                            return Err(io::Error::other(Error::MdcError));
                        }
                    }

                    MaybeProtected::Unprotected { .. } => {
                        // nothing to check
                    }
                }

                *self = Self::Done { buffer, source };
                Ok(())
            }
            _ => unreachable!("finalize_data called in non-Data state"),
        }
    }
}

impl<M, R> BufRead for StreamDecryptorInner<M, R>
where
    M: BlockCipherEncrypt,
    BufDecryptor<M>: KeyIvInit,
    R: BufRead,
{
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.fill_inner()?;
        match self {
            Self::Prefix { .. } => panic!("invalid state"),
            Self::Data {
                buffer,
                data_available,
                ..
            } => buffer
                .get(..*data_available)
                .ok_or_else(|| io::Error::other("available data exceeds the buffer")),
            Self::Done { buffer, .. } => Ok(&buffer[..]),
            Self::Error => unreachable!("error state "),
        }
    }

    fn consume(&mut self, amt: usize) {
        match self {
            Self::Prefix { .. } => panic!("invalid state"),
            Self::Data {
                buffer,
                data_available,
                ..
            } => {
                buffer.advance(amt);
                *data_available -= amt;
            }
            Self::Done { buffer, .. } => {
                buffer.advance(amt);
            }
            Self::Error => unreachable!("error state "),
        }
    }
}

impl<M, R> Read for StreamDecryptorInner<M, R>
where
    M: BlockCipherEncrypt,
    BufDecryptor<M>: KeyIvInit,
    R: BufRead,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.fill_inner()?;
        match self {
            Self::Prefix { .. } => panic!("invalid state"),
            Self::Data {
                buffer,
                data_available,
                ..
            } => {
                let to_write = buffer.take(*data_available).reader().read(buf)?;
                *data_available -= to_write;
                Ok(to_write)
            }
            Self::Done { buffer, .. } => buffer.reader().read(buf),
            Self::Error => unreachable!("error state"),
        }
    }

    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        let mut read = 0;

        loop {
            self.fill_inner()?;
            match self {
                Self::Prefix { .. } => panic!("invalid state"),
                Self::Data {
                    buffer,
                    data_available,
                    ..
                } => {
                    let to_write = *data_available;
                    let data = buffer
                        .get(..to_write)
                        .ok_or_else(|| io::Error::other("available data exceeds the buffer"))?;
                    buf.extend_from_slice(data);
                    buffer.advance(to_write);
                    *data_available -= to_write;
                    read += to_write;
                }
                Self::Done { buffer, .. } => {
                    let to_write = buffer.remaining();
                    buf.extend_from_slice(buffer);
                    buffer.clear();
                    read += to_write;
                    break;
                }
                Self::Error => unreachable!("error state "),
            }
        }
        Ok(read)
    }
}
