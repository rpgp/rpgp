use std::io::{self, BufRead, Read};

use bytes::{Buf, BytesMut};
use digest::DynDigest;
use log::debug;

use super::PacketBodyReader;
use crate::{
    composed::{Message, MessageReader, RingResult, TheRing},
    errors::{Result, bail, ensure_eq},
    packet::{
        OpsVersionSpecific, Packet, Signature, SignatureConfig, SignatureType,
        SignatureVersionSpecific,
    },
    types::Tag,
    util::{NormalizingHasher, fill_buffer_bytes},
};

const BUFFER_SIZE: usize = 8 * 1024;

/// A signature packet before reading the full message
#[derive(Debug)]
pub enum SignaturePacket {
    Ops {
        signature: crate::packet::OnePassSignature,
    },
    Signature {
        signature: Signature,
    },
}

/// A signature packet after reading the full message
#[derive(Debug)]
pub enum FullSignaturePacket {
    Ops {
        ops: crate::packet::OnePassSignature,
        signature: Signature,
    },
    Signature {
        signature: Signature,
    },
}

impl FullSignaturePacket {
    pub fn signature(&self) -> &Signature {
        match self {
            Self::Ops { signature, .. } => signature,
            Self::Signature { signature } => signature,
        }
    }
}

impl SignaturePacket {
    fn new_hasher(&self) -> Result<Option<NormalizingHasher>> {
        let hasher = match self {
            Self::Ops { signature } => {
                let mut hasher = signature.hash_algorithm().new_hasher().ok();

                if let Some(ref mut hasher) = hasher
                    && let OpsVersionSpecific::V6 { salt, .. } = signature.version_specific()
                {
                    // Salt size must match the expected length for the hash algorithm that is used
                    //
                    // See: https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3-2.10.2.1.1
                    ensure_eq!(
                        signature.hash_algorithm().salt_len(),
                        Some(salt.len()),
                        "Illegal salt length {} for a V6 Signature using {:?}",
                        salt.len(),
                        signature.hash_algorithm(),
                    );

                    hasher.update(salt.as_ref());
                }
                hasher
            }
            Self::Signature { signature } => {
                if let Some(config) = signature.config() {
                    let mut hasher = config.hash_alg.new_hasher()?;
                    if let SignatureVersionSpecific::V6 { ref salt, .. } = config.version_specific {
                        // Salt size must match the expected length for the hash algorithm that is used
                        //
                        // See: https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3-2.10.2.1.1
                        ensure_eq!(
                            config.hash_alg.salt_len(),
                            Some(salt.len()),
                            "Illegal salt length {} for a V6 Signature using {:?}",
                            salt.len(),
                            config.hash_alg,
                        );

                        hasher.update(salt.as_ref());
                    }
                    Some(hasher)
                } else {
                    None
                }
            }
        };

        let text_mode = match self {
            Self::Ops { signature } => signature.typ() == SignatureType::Text,
            Self::Signature { signature } => signature.typ() == Some(SignatureType::Text),
        };
        let hasher = hasher.map(|hasher| NormalizingHasher::new(hasher, text_mode));
        Ok(hasher)
    }
}

#[derive(derive_more::Debug)]
pub enum SignatureManyReader<'a> {
    Init {
        /// Signature packets
        packets: Vec<SignaturePacket>,
        /// Running hasher
        hashers: Vec<Option<NormalizingHasher>>,
        /// Data source
        source: Box<Message<'a>>,
    },
    Body {
        /// Signature packets
        packets: Vec<SignaturePacket>,
        /// Running hasher
        hashers: Vec<Option<NormalizingHasher>>,
        /// Data source
        source: Box<Message<'a>>,
        #[debug("{}", hex::encode(buffer))]
        buffer: BytesMut,
    },
    Done {
        /// Finalized hashes
        hashes: Vec<Option<Box<[u8]>>>,
        /// Data source
        source: Box<Message<'a>>,
        /// Final signatures
        signatures: Vec<FullSignaturePacket>,
    },
    Error,
}

impl<'a> SignatureManyReader<'a> {
    pub(crate) fn new(packets: Vec<SignaturePacket>, source: Box<Message<'a>>) -> Result<Self> {
        let hashers = packets
            .iter()
            .map(|p| p.new_hasher())
            .collect::<Result<Vec<_>>>()?;

        Ok(Self::Init {
            packets,
            hashers,
            source,
        })
    }

    pub fn num_signatures(&self) -> io::Result<usize> {
        match self {
            Self::Init { packets, .. } => Ok(packets.len()),
            Self::Body { packets, .. } => Ok(packets.len()),
            Self::Done { hashes, .. } => Ok(hashes.len()),
            Self::Error => Err(io::Error::other("SignatureOnePassManyReader errored")),
        }
    }

    pub fn num_one_pass_signatures(&self) -> io::Result<usize> {
        match self {
            Self::Init { packets, .. } | Self::Body { packets, .. } => Ok(packets
                .iter()
                .filter(|p| matches!(p, SignaturePacket::Ops { .. }))
                .count()),
            Self::Done { signatures, .. } => Ok(signatures
                .iter()
                .filter(|p| matches!(p, FullSignaturePacket::Ops { .. }))
                .count()),
            Self::Error => Err(io::Error::other("SignatureOnePassManyReader errored")),
        }
    }

    pub fn num_regular_signatures(&self) -> io::Result<usize> {
        match self {
            Self::Init { packets, .. } | Self::Body { packets, .. } => Ok(packets
                .iter()
                .filter(|p| matches!(p, SignaturePacket::Signature { .. }))
                .count()),
            Self::Done { signatures, .. } => Ok(signatures
                .iter()
                .filter(|p| matches!(p, FullSignaturePacket::Signature { .. }))
                .count()),
            Self::Error => Err(io::Error::other("SignatureOnePassManyReader errored")),
        }
    }

    pub fn hash(&self, index: usize) -> io::Result<Option<&[u8]>> {
        match self {
            Self::Init { .. } => Ok(None),
            Self::Body { .. } => Ok(None),
            Self::Done { hashes, .. } => Ok(hashes.get(index).and_then(|h| h.as_deref())),
            Self::Error => Err(io::Error::other("SignatureOnePassManyReader errored")),
        }
    }

    pub fn signature(&self, index: usize) -> io::Result<Option<&Signature>> {
        match self {
            Self::Init { .. } => Ok(None),
            Self::Body { .. } => Ok(None),
            Self::Done { signatures, .. } => Ok(signatures.get(index).map(|s| s.signature())),
            Self::Error => Err(io::Error::other("SignatureOnePassManyReader errored")),
        }
    }

    pub fn signatures(&self) -> io::Result<Option<&[FullSignaturePacket]>> {
        match self {
            Self::Init { .. } => Ok(None),
            Self::Body { .. } => Ok(None),
            Self::Done { signatures, .. } => Ok(Some(signatures)),
            Self::Error => Err(io::Error::other("SignatureOnePassManyReader errored")),
        }
    }

    pub fn get_ref(&self) -> io::Result<&Message<'a>> {
        match self {
            Self::Init { source, .. } => Ok(source),
            Self::Body { source, .. } => Ok(source),
            Self::Done { source, .. } => Ok(source),
            Self::Error => Err(io::Error::other("SignatureOnePassManyReader errored")),
        }
    }

    pub fn get_mut(&mut self) -> io::Result<&mut Message<'a>> {
        match self {
            Self::Init { source, .. } => Ok(source),
            Self::Body { source, .. } => Ok(source),
            Self::Done { source, .. } => Ok(source),
            Self::Error => Err(io::Error::other("SignatureOnePassManyReader errored")),
        }
    }

    pub fn into_inner(self) -> io::Result<PacketBodyReader<MessageReader<'a>>> {
        match self {
            Self::Init { source, .. } => source.into_inner(),
            Self::Body { source, .. } => source.into_inner(),
            Self::Done { source, .. } => source.into_inner(),
            Self::Error => Err(io::Error::other("SignatureOnePassManyReader errored")),
        }
    }

    fn fill_inner(&mut self) -> io::Result<()> {
        if matches!(self, Self::Done { .. }) {
            return Ok(());
        }

        loop {
            match std::mem::replace(self, Self::Error) {
                Self::Init {
                    packets,
                    mut hashers,
                    mut source,
                } => {
                    debug!("SignatureOnePassManyReader init");
                    let mut buffer = BytesMut::with_capacity(BUFFER_SIZE);
                    let read = fill_buffer_bytes(&mut source, &mut buffer, BUFFER_SIZE)?;

                    let data = buffer
                        .get(..read)
                        .ok_or_else(|| io::Error::other("read more than the buffer holds"))?;
                    for hasher in hashers.iter_mut().filter_map(|h| h.as_mut()) {
                        hasher.hash_buf(data);
                    }

                    *self = Self::Body {
                        packets,
                        hashers,
                        source,
                        buffer,
                    };
                }
                Self::Body {
                    packets,
                    mut hashers,
                    mut source,
                    mut buffer,
                } => {
                    debug!("SignatureOnePassManyReader body");

                    if buffer.has_remaining() {
                        *self = Self::Body {
                            packets,
                            hashers,
                            source,
                            buffer,
                        };
                        return Ok(());
                    }

                    let read = fill_buffer_bytes(&mut source, &mut buffer, BUFFER_SIZE)?;

                    let data = buffer
                        .get(..read)
                        .ok_or_else(|| io::Error::other("read more than the buffer holds"))?;
                    for hasher in hashers.iter_mut().filter_map(|h| h.as_mut()) {
                        hasher.hash_buf(data);
                    }

                    if read == 0 {
                        debug!("SignatureOnePassManyReader finish");

                        let hashers: Vec<_> =
                            hashers.into_iter().map(|h| h.map(|h| h.done())).collect();

                        let (reader, parts) = source.into_parts()?;

                        let mut packet_parser = crate::packet::PacketParser::new(reader);

                        // Find the signatures (skip padding and non-critical packets along the way)

                        let num_ops = packets
                            .iter()
                            .filter(|p| matches!(p, SignaturePacket::Ops { .. }))
                            .count();
                        let mut one_pass_signatures = Vec::with_capacity(num_ops);
                        while one_pass_signatures.len() < num_ops {
                            match packet_parser.next_ref() {
                                Some(Ok(mut body)) => {
                                    let tag = body.packet_header().tag();
                                    match tag {
                                        Tag::Padding
                                        | Tag::Marker
                                        | Tag::UnassignedNonCritical(_)
                                        | Tag::Experimental(_) => {
                                            debug!("sipping {tag:?} packet",);
                                            body.skip()?;
                                        }
                                        Tag::Signature => {
                                            let Packet::Signature(signature) = Packet::from_reader(
                                                body.packet_header(),
                                                &mut body,
                                            )
                                            .map_err(|e| {
                                                io::Error::new(io::ErrorKind::InvalidData, e)
                                            })?
                                            else {
                                                return Err(io::Error::new(
                                                    io::ErrorKind::InvalidData,
                                                    "Expected Signature packet",
                                                ));
                                            };

                                            one_pass_signatures.push(signature);
                                        }
                                        tag => {
                                            return Err(io::Error::new(
                                                io::ErrorKind::InvalidData,
                                                format!(
                                                    "missing signature packet, found {tag:?} instead",
                                                ),
                                            ));
                                        }
                                    }
                                }
                                Some(Err(err)) => {
                                    return Err(io::Error::new(io::ErrorKind::InvalidData, err));
                                }
                                None => {
                                    // no more packets
                                    return Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "missing signature packet",
                                    ));
                                }
                            }
                        }

                        // calculate final hashes
                        let mut hashes = Vec::with_capacity(packets.len());
                        let mut signatures = Vec::with_capacity(packets.len());

                        for (hasher, packet) in hashers.into_iter().zip(packets) {
                            let (ops, signature) = match packet {
                                SignaturePacket::Ops { signature: ops } => {
                                    let Some(signature) = one_pass_signatures.pop() else {
                                        return Err(io::Error::new(
                                            io::ErrorKind::UnexpectedEof,
                                            "missing signature packet",
                                        ));
                                    };
                                    (Some(ops), signature)
                                }
                                SignaturePacket::Signature { signature } => (None, signature),
                            };

                            // If Ops and Signature don't match, we consider the signature invalid.
                            // Return an empty hash to model this.
                            let is_matching =
                                ops.as_ref().is_none_or(|ops| ops.matches(&signature));
                            if !is_matching {
                                debug!("Ops and Signature don't match, rejecting this signature");
                            }
                            let hash = match (hasher, signature.config()) {
                                (Some(hasher), Some(config)) if is_matching => {
                                    Some(finalize_hash(hasher, config)?)
                                }
                                _ => None,
                            };

                            // Ensure verification pairs hashes and signatures align on their index.
                            hashes.push(hash);
                            signatures.push(match ops {
                                Some(ops) => FullSignaturePacket::Ops { ops, signature },
                                None => FullSignaturePacket::Signature { signature },
                            });
                        }

                        // reconstruct message source
                        let reader = packet_parser.into_inner();
                        let source = parts.into_message(reader);

                        *self = Self::Done {
                            signatures,
                            hashes,
                            source: Box::new(source),
                        };
                    } else {
                        *self = Self::Body {
                            packets,
                            hashers,
                            source,
                            buffer,
                        }
                    }

                    return Ok(());
                }
                Self::Done {
                    hashes,
                    source,
                    signatures,
                } => {
                    *self = Self::Done {
                        hashes,
                        source,
                        signatures,
                    };
                    return Ok(());
                }
                Self::Error => return Err(io::Error::other("SignatureOnePassManyReader errored")),
            }
        }
    }

    pub fn is_done(&self) -> bool {
        matches!(self, Self::Done { .. })
    }

    pub(crate) fn decompress(self) -> Result<Self> {
        match self {
            Self::Init {
                packets,
                hashers,
                source,
            } => {
                let source = source.decompress()?;
                Ok(Self::Init {
                    packets,
                    hashers,
                    source: Box::new(source),
                })
            }
            _ => {
                bail!("cannot decompress message that has already been read from");
            }
        }
    }

    pub(crate) fn decrypt_the_ring(
        self,
        ring: TheRing<'_>,
        abort_early: bool,
    ) -> Result<(Self, RingResult)> {
        match self {
            Self::Init {
                packets,
                hashers,
                source,
            } => {
                let (source, fps) = source.decrypt_the_ring(ring, abort_early)?;
                Ok((
                    Self::Init {
                        packets,
                        hashers,
                        source: Box::new(source),
                    },
                    fps,
                ))
            }
            _ => {
                bail!("cannot decrypt message that has already been read from");
            }
        }
    }
}

impl BufRead for SignatureManyReader<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.fill_inner()?;
        match self {
            Self::Init { .. } => unreachable!("invalid state"),
            Self::Body { buffer, .. } => Ok(&buffer[..]),
            Self::Done { .. } => Ok(&[][..]),
            Self::Error => Err(io::Error::other("SignatureOnePassManyReader errored")),
        }
    }

    fn consume(&mut self, amt: usize) {
        match self {
            Self::Init { .. } => panic!("must not be called before fill_buf"),
            Self::Body { buffer, .. } => {
                buffer.advance(amt);
            }
            Self::Done { .. } => {}
            Self::Error => log::error!("SignatureOnePassManyReader errored"),
        }
    }
}

impl Read for SignatureManyReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.fill_inner()?;
        match self {
            Self::Init { .. } => unreachable!("invalid state"),
            Self::Body { buffer, .. } => buffer.reader().read(buf),
            Self::Done { .. } => Ok(0),
            Self::Error => Err(io::Error::other("SignatureOnePassManyReader errored")),
        }
    }
}

fn finalize_hash(
    mut hasher: Box<dyn DynDigest + Send>,
    config: &SignatureConfig,
) -> io::Result<Box<[u8]>> {
    debug!("calculating final hash");
    let len = config
        .hash_signature_data(&mut hasher)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    hasher.update(
        &config
            .trailer(len)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
    );
    Ok(hasher.finalize())
}
