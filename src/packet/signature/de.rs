use std::{io::BufRead, str};

use log::{debug, warn};
use smallvec::SmallVec;

use super::{KeyFlags, Signature, SignatureType, SignatureVersion};
use crate::{
    crypto::{
        aead::AeadAlgorithm, hash::HashAlgorithm, public_key::PublicKeyAlgorithm,
        sym::SymmetricKeyAlgorithm,
    },
    errors::{Result, bail, ensure, ensure_eq, format_err, unsupported_err},
    packet::{
        Notation, PacketHeader, RevocationCode, Subpacket, SubpacketData, SubpacketLength,
        SubpacketType,
    },
    parsing_reader::BufReadParsing,
    ser::Serialize,
    types::{
        CompressionAlgorithm, ExpirationDuration, Fingerprint, KeyId, KeyVersion, Mpi,
        PacketHeaderVersion, PacketLength, RevocationKey, SignatureBytes, Tag,
    },
};

impl Signature {
    /// Parses a `Signature` packet from the given buffer
    ///
    /// Ref: <https://www.rfc-editor.org/rfc/rfc9580.html#name-signature-packet-type-id-2>
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, mut i: B) -> Result<Self> {
        Self::try_from_reader_inner(packet_header, &mut i, false)
    }

    /// Parse a signature while keeping track is the current signature is from an embedded subpacket.
    /// Additional layers of embedded subpackets are rejected to avoid deep recursion.
    fn try_from_reader_inner<B: BufRead>(
        packet_header: PacketHeader,
        mut i: B,
        is_embedded: bool,
    ) -> Result<Self> {
        let version = i.read_u8().map(SignatureVersion::from)?;

        let signature = match version {
            SignatureVersion::V2 | SignatureVersion::V3 => v3_parser(packet_header, version, i)?,
            SignatureVersion::V4 => v4_parser(packet_header, version, i, is_embedded)?,
            SignatureVersion::V6 => v6_parser(packet_header, i, is_embedded)?,
            _ => {
                let rest = i.rest()?.freeze();
                Signature::unknown(packet_header, version, rest)
            }
        };

        Ok(signature)
    }
}

/// Parse a v2 or v3 signature packet
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-version-3-signature-packet-
fn v3_parser<B: BufRead>(
    packet_header: PacketHeader,
    version: SignatureVersion,
    mut i: B,
) -> Result<Signature> {
    // One-octet length of following hashed material. MUST be 5.
    i.read_tag(&[5])?;
    // One-octet signature type.
    let typ = i.read_u8().map(SignatureType::from)?;
    // Four-octet creation time.
    let created = i.read_timestamp()?;

    // Eight-octet Key ID of signer.
    let issuer = i.read_arr::<8>().map(KeyId::from)?;
    // One-octet public-key algorithm.
    let pub_alg = i.read_u8().map(PublicKeyAlgorithm::from)?;
    // One-octet hash algorithm.
    let hash_alg = i.read_u8().map(HashAlgorithm::from)?;
    // Two-octet field holding left 16 bits of signed hash value.
    let ls_hash = i.read_arr::<2>()?;

    // The SignatureBytes comprising the signature.
    let sig = actual_signature(&pub_alg, &mut i)?;
    debug!("signature data {sig:?}");

    match version {
        SignatureVersion::V2 => Ok(Signature::v2(
            packet_header,
            typ,
            pub_alg,
            hash_alg,
            created,
            issuer,
            ls_hash,
            sig,
        )),
        SignatureVersion::V3 => Ok(Signature::v3(
            packet_header,
            typ,
            pub_alg,
            hash_alg,
            created,
            issuer,
            ls_hash,
            sig,
        )),
        _ => unreachable!("must only be called for V2/V3"),
    }
}

/// Parse a v4 signature packet
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-versions-4-and-6-signature-
fn v4_parser<B: BufRead>(
    packet_header: PacketHeader,
    version: SignatureVersion,
    mut i: B,
    is_embedded: bool,
) -> Result<Signature> {
    debug_assert_eq!(version, SignatureVersion::V4);

    // One-octet signature type.
    let typ = i.read_u8().map(SignatureType::from)?;

    if is_embedded {
        // An embedded signature may only be a primary key binding
        ensure_eq!(
            typ,
            SignatureType::KeyBinding,
            "Illegal signature type {:?} in embedded signature",
            typ
        );
    }

    // One-octet public-key algorithm.
    let pub_alg = i.read_u8().map(PublicKeyAlgorithm::from)?;
    // One-octet hash algorithm.
    let hash_alg = i.read_u8().map(HashAlgorithm::from)?;

    // Two-octet scalar octet count for following hashed subpacket data.
    // Hashed subpacket data set (zero or more subpackets).
    let hsub_len: usize = i.read_be_u16()?.into();
    let hsub_raw = i.read_take(hsub_len);
    let hsub = subpackets(packet_header.version(), hsub_len, hsub_raw, is_embedded)?;
    debug!(
        "found {} hashed subpackets in {} bytes",
        hsub.len(),
        hsub_len
    );

    // Two-octet scalar octet count for the following unhashed subpacket data.
    // Unhashed subpacket data set (zero or more subpackets).
    let usub_len: usize = i.read_be_u16()?.into();
    let usub_raw = i.read_take(usub_len);
    let usub = subpackets(packet_header.version(), usub_len, usub_raw, is_embedded)?;
    debug!(
        "found {} unhashed subpackets in {} bytes",
        usub.len(),
        usub_len
    );
    // Two-octet field holding the left 16 bits of the signed hash value.
    let ls_hash = i.read_arr::<2>()?;

    // The SignatureBytes comprising the signature.
    let sig = actual_signature(&pub_alg, i)?;
    debug!("signature data {sig:?}");

    Ok(Signature::v4(
        packet_header,
        typ,
        pub_alg,
        hash_alg,
        ls_hash,
        sig,
        hsub,
        usub,
    ))
}

/// Parse a v6 signature packet
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-versions-4-and-6-signature-
fn v6_parser<B: BufRead>(
    packet_header: PacketHeader,
    mut i: B,
    is_embedded: bool,
) -> Result<Signature> {
    // One-octet signature type.
    let typ = i.read_u8().map(SignatureType::from)?;

    if is_embedded {
        // An embedded signature may only be a primary key binding
        ensure_eq!(
            typ,
            SignatureType::KeyBinding,
            "Illegal signature type {:?} in embedded signature",
            typ
        );
    }

    // One-octet public-key algorithm.
    let pub_alg = i.read_u8().map(PublicKeyAlgorithm::from)?;
    // One-octet hash algorithm.
    let hash_alg = i.read_u8().map(HashAlgorithm::from)?;

    // Four-octet scalar octet count for following hashed subpacket data.
    // Hashed subpacket data set (zero or more subpackets).
    let hsub_len: usize = i.read_be_u32()?.try_into()?;
    let hsub_raw = i.read_take(hsub_len);
    let hsub = subpackets(packet_header.version(), hsub_len, hsub_raw, is_embedded)?;
    debug!(
        "found {} hashed subpackets in {} bytes",
        hsub.len(),
        hsub_len
    );

    // Four-octet scalar octet count for the following unhashed subpacket data.
    // Unhashed subpacket data set (zero or more subpackets).
    let usub_len: usize = i.read_be_u32()?.try_into()?;
    let usub_raw = i.read_take(usub_len);
    let usub = subpackets(packet_header.version(), usub_len, usub_raw, is_embedded)?;
    debug!(
        "found {} unhashed subpackets in {} bytes",
        usub.len(),
        usub_len
    );

    // Two-octet field holding the left 16 bits of the signed hash value.
    let ls_hash = i.read_arr::<2>()?;

    // A variable-length field containing:
    // A one-octet salt size. The value MUST match the value defined for the hash algorithm as specified in Table 23.
    // The salt; a random value of the specified size.
    let salt_len = i.read_u8()?;
    let salt = i.take_bytes(salt_len.into())?;

    if hash_alg.salt_len() != Some(salt.len()) {
        bail!(
            "Illegal salt length {} found for {:?}",
            salt.len(),
            hash_alg
        );
    }

    // The SignatureBytes comprising the signature.
    let sig = actual_signature(&pub_alg, i)?;
    debug!("signature data {sig:?}");
    Ok(Signature::v6(
        packet_header,
        typ,
        pub_alg,
        hash_alg,
        ls_hash,
        sig,
        hsub,
        usub,
        salt.to_vec(),
    ))
}

fn subpackets<B: BufRead>(
    packet_version: PacketHeaderVersion,
    len: usize,
    mut i: B,
    is_embedded: bool,
) -> Result<Vec<Subpacket>> {
    let mut packets = Vec::with_capacity(len.min(32));

    while i.has_remaining()? {
        // the subpacket length (1, 2, or 5 octets)
        let packet_len = SubpacketLength::try_from_reader(&mut i)?;
        ensure!(!packet_len.is_empty(), "empty subpacket is not allowed");
        // the subpacket type (1 octet)
        let (typ, is_critical) = i.read_u8().map(SubpacketType::from_u8)?;
        let len = packet_len.len() - 1;
        debug!("reading subpacket {typ:?}: critical? {is_critical}, len: {len}");

        let raw = i.read_take(len).rest()?.freeze();
        let mut body = &raw[..];
        let packet = match subpacket(
            typ,
            is_critical,
            packet_len,
            packet_version,
            &mut body,
            is_embedded,
        ) {
            Ok(packet) => {
                if !body.is_empty() {
                    warn!("failed to fully process subpacket: {typ:?}");
                    if is_critical {
                        bail!("invalid subpacket: {:?}", typ);
                    }
                }
                packet
            }
            // A non-critical text subpacket that isn't valid UTF-8 is ignored, but its bytes
            // are kept as they are, since they may be covered by the signature.
            Err(err @ crate::errors::Error::Utf8Error { .. }) if !is_critical => {
                warn!("ignoring invalid non-critical subpacket {typ:?}: {err}");
                Subpacket {
                    is_critical,
                    data: SubpacketData::Other(typ.as_u8(false), raw),
                    len: packet_len,
                }
            }
            Err(err) => return Err(err),
        };
        debug!("found subpacket {packet:?}");

        packets.push(packet);
    }
    Ok(packets)
}

fn subpacket<B: BufRead>(
    typ: SubpacketType,
    is_critical: bool,
    packet_len: SubpacketLength,
    packet_version: PacketHeaderVersion,
    mut body: B,
    is_embedded: bool,
) -> Result<Subpacket> {
    use super::subpacket::SubpacketType::*;

    debug!("parsing subpacket: {typ:?}");

    let res = match typ {
        SignatureCreationTime => signature_creation_time(&mut body),
        SignatureExpirationTime => signature_expiration_time(&mut body),
        ExportableCertification => exportable_certification(&mut body),
        TrustSignature => trust_signature(&mut body),
        RegularExpression => regular_expression(&mut body),
        Revocable => revocable(&mut body),
        KeyExpirationTime => key_expiration(&mut body),
        PreferredSymmetricAlgorithms => pref_sym_alg(&mut body),
        RevocationKey => revocation_key(&mut body),
        IssuerKeyId => issuer(&mut body),
        Notation => notation_data(&mut body),
        PreferredHashAlgorithms => pref_hash_alg(&mut body),
        PreferredCompressionAlgorithms => pref_com_alg(&mut body),
        KeyServerPreferences => key_server_prefs(&mut body),
        PreferredKeyServer => preferred_key_server(&mut body),
        PrimaryUserId => primary_userid(&mut body),
        PolicyURI => policy_uri(&mut body),
        KeyFlags => key_flags(&mut body),
        SignersUserID => signers_userid(&mut body),
        RevocationReason => rev_reason(&mut body),
        Features => features(&mut body),
        SignatureTarget => sig_target(&mut body),
        EmbeddedSignature => {
            ensure!(
                !is_embedded,
                "Encountered nested embedded signature subpacket"
            );
            embedded_sig(packet_version, &mut body)
        }
        IssuerFingerprint => issuer_fingerprint(&mut body),
        PreferredEncryptionModes => preferred_encryption_modes(&mut body),
        IntendedRecipientFingerprint => intended_recipient_fingerprint(&mut body),
        PreferredAead => pref_aead_alg(&mut body),
        Experimental(n) => Ok(SubpacketData::Experimental(n, body.rest()?.freeze())),
        Other(n) => Ok(SubpacketData::Other(n, body.rest()?.freeze())),
    };

    let res = res.map(|data| Subpacket {
        is_critical,
        data,
        len: packet_len,
    });

    if res.is_err() {
        warn!("invalid subpacket: {typ:?} {res:?}");
    }

    if let Ok(subpacket) = &res {
        ensure_eq!(
            packet_len.len(),
            subpacket.data.write_len() + 1,
            "Inconsistent subpacket length {} (read {} bytes of subpacket data)",
            packet_len.len(),
            subpacket.data.write_len()
        );
    }

    if body.has_remaining()? {
        bail!(
            "Inconsistent subpacket length {} (not fully consumed)",
            packet_len.len()
        );
    }

    res
}

fn actual_signature<B: BufRead>(typ: &PublicKeyAlgorithm, mut i: B) -> Result<SignatureBytes> {
    match typ {
        PublicKeyAlgorithm::RSA | &PublicKeyAlgorithm::RSASign => {
            let v = Mpi::try_from_reader(&mut i)?;
            Ok(SignatureBytes::Mpis(vec![v]))
        }
        PublicKeyAlgorithm::DSA | PublicKeyAlgorithm::ECDSA | &PublicKeyAlgorithm::EdDSALegacy => {
            let a = Mpi::try_from_reader(&mut i)?;
            let b = Mpi::try_from_reader(&mut i)?;

            Ok(SignatureBytes::Mpis(vec![a, b]))
        }

        &PublicKeyAlgorithm::Ed25519 => {
            let sig = i.take_bytes(64)?;
            Ok(SignatureBytes::Native(sig.freeze()))
        }

        &PublicKeyAlgorithm::Elgamal => {
            let a = Mpi::try_from_reader(&mut i)?;
            let b = Mpi::try_from_reader(&mut i)?;
            Ok(SignatureBytes::Mpis(vec![a, b]))
        }
        &PublicKeyAlgorithm::Private100
        | &PublicKeyAlgorithm::Private101
        | &PublicKeyAlgorithm::Private102
        | &PublicKeyAlgorithm::Private103
        | &PublicKeyAlgorithm::Private104
        | &PublicKeyAlgorithm::Private105
        | &PublicKeyAlgorithm::Private106
        | &PublicKeyAlgorithm::Private107
        | &PublicKeyAlgorithm::Private108
        | &PublicKeyAlgorithm::Private109
        | &PublicKeyAlgorithm::Private110 => {
            let v = Mpi::try_from_reader(&mut i)?;
            Ok(SignatureBytes::Mpis(vec![v]))
        }
        PublicKeyAlgorithm::ElgamalEncrypt => {
            bail!("invalid signature algorithm, encryption only elgamal");
        }
        #[cfg(feature = "pqc")]
        &PublicKeyAlgorithm::MlKem768X25519 | &PublicKeyAlgorithm::MlKem1024X448 => {
            bail!("invalid signature algorithm, ML KEM is encryption only");
        }
        _ => {
            // don't assume format, could be non-MPI
            let rest = i.rest()?.freeze();
            Ok(SignatureBytes::Native(rest))
        }
    }
}

/// Parse a Signature Creation Time subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-signature-creation-time
fn signature_creation_time<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    // 4-octet time field
    let created = i.read_timestamp()?;

    Ok(SubpacketData::SignatureCreationTime(created))
}

/// Parse an Issuer Key ID subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-issuer-key-id
fn issuer<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let key_id = i.read_arr::<8>().map(KeyId::from)?;

    Ok(SubpacketData::IssuerKeyId(key_id))
}

/// Parse a Key Expiration Time subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-key-expiration-time
fn key_expiration<B: BufRead>(i: B) -> Result<SubpacketData> {
    let duration = ExpirationDuration::try_from_reader(i)?;

    Ok(SubpacketData::KeyExpirationTime(duration))
}

/// Parse a Preferred Symmetric Ciphers for v1 SEIPD subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#preferred-v1-seipd
fn pref_sym_alg<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let mut list = SmallVec::<[SymmetricKeyAlgorithm; 8]>::new();
    while i.has_remaining()? {
        let alg = i.read_u8().map(SymmetricKeyAlgorithm::from)?;
        list.push(alg);
    }

    Ok(SubpacketData::PreferredSymmetricAlgorithms(list))
}

/// Parse a Preferred AEAD Ciphersuites subpacket (for SEIPD v2)
///
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-aead-ciphersuites
fn pref_aead_alg<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let mut list = SmallVec::<[(SymmetricKeyAlgorithm, AeadAlgorithm); 4]>::new();
    while i.has_remaining()? {
        let alg = i.read_u8().map(SymmetricKeyAlgorithm::from)?;
        let aead = i.read_u8().map(AeadAlgorithm::from)?;
        list.push((alg, aead));
    }

    Ok(SubpacketData::PreferredAeadAlgorithms(list))
}

/// Parse a Preferred Hash Algorithms subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-hash-algorithms
fn pref_hash_alg<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let mut list = SmallVec::<[HashAlgorithm; 8]>::new();
    while i.has_remaining()? {
        let alg = i.read_u8().map(HashAlgorithm::from)?;
        list.push(alg);
    }

    Ok(SubpacketData::PreferredHashAlgorithms(list))
}

/// Parse a Preferred Compression Algorithms subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-compression-algor
fn pref_com_alg<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let mut list = SmallVec::<[CompressionAlgorithm; 8]>::new();
    while i.has_remaining()? {
        let alg = i.read_u8().map(CompressionAlgorithm::from)?;
        list.push(alg);
    }

    Ok(SubpacketData::PreferredCompressionAlgorithms(list))
}

/// Parse a Signature Expiration Time subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-signature-expiration-time
fn signature_expiration_time<B: BufRead>(i: B) -> Result<SubpacketData> {
    let duration = ExpirationDuration::try_from_reader(i)?;

    Ok(SubpacketData::SignatureExpirationTime(duration))
}

/// Parse an Exportable Certification subpacket.
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-exportable-certification
fn exportable_certification<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let is_exportable = i.read_u8()? == 1;

    Ok(SubpacketData::ExportableCertification(is_exportable))
}

/// Parse a Revocable subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-revocable
fn revocable<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let is_revocable = i.read_u8()? == 1;

    Ok(SubpacketData::Revocable(is_revocable))
}

/// Parse a Trust Signature subpacket.
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-trust-signature
fn trust_signature<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let depth = i.read_u8()?;
    let value = i.read_u8()?;

    Ok(SubpacketData::TrustSignature(depth, value))
}

/// Parse a Regular Expression subpacket.
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-regular-expression
fn regular_expression<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let regex = i.rest()?.freeze();

    Ok(SubpacketData::RegularExpression(regex))
}

/// Parse a Revocation Key subpacket (Deprecated)
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-revocation-key-deprecated
fn revocation_key<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let class = i
        .read_u8()?
        .try_into()
        .map_err(|e| format_err!("invalid revocation class: {:?}", e))?;
    let algorithm = i.read_u8().map(PublicKeyAlgorithm::from)?;
    // TODO: V5 Keys have 32 octets here
    let fp = i.read_arr::<20>()?;
    let key = RevocationKey::new(class, algorithm, &fp);

    Ok(SubpacketData::RevocationKey(key))
}

/// Parse a Notation Data subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-notation-data
fn notation_data<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    // Flags
    let readable = i.read_u8().map(|v| v == 0x80)?;
    i.read_tag(&[0, 0, 0])?;
    let name_len = i.read_be_u16()?;
    let value_len = i.read_be_u16()?;
    let name = i.take_bytes(name_len.into())?.freeze();
    let value = i.take_bytes(value_len.into())?.freeze();

    Ok(SubpacketData::Notation(Notation {
        readable,
        name,
        value,
    }))
}

/// Parse a Key Server Preferences subpacket
/// https://www.rfc-editor.org/rfc/rfc9580.html#name-key-server-preferences
fn key_server_prefs<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let prefs = SmallVec::from_slice(&i.rest()?);

    Ok(SubpacketData::KeyServerPreferences(prefs))
}

/// Parse a Preferred Key Server subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-preferred-key-server
fn preferred_key_server<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let body = i.rest()?;
    let body_str = str::from_utf8(&body)?;

    Ok(SubpacketData::PreferredKeyServer(body_str.to_string()))
}

/// Parse a Primary User ID subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-primary-user-id
fn primary_userid<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let is_primary = i.read_u8()? == 1;

    Ok(SubpacketData::IsPrimary(is_primary))
}

/// Parse a Policy URI subpacket.
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-policy-uri
fn policy_uri<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let body = i.rest()?;
    let body_str = str::from_utf8(&body)?;

    Ok(SubpacketData::PolicyURI(body_str.to_string()))
}

/// Parse a Key Flags subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-key-flags
fn key_flags<B: BufRead>(i: B) -> Result<SubpacketData> {
    let flags = KeyFlags::try_from_reader(i)?;

    Ok(SubpacketData::KeyFlags(flags))
}

/// Parse a Signer's User ID subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-key-flags
fn signers_userid<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let userid = i.rest()?.freeze();

    Ok(SubpacketData::SignersUserID(userid))
}

/// Parse a Reason for Revocation subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-key-flags
fn rev_reason<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let code = i.read_u8().map(RevocationCode::from)?;
    let reason = i.rest()?.freeze();

    Ok(SubpacketData::RevocationReason(code, reason))
}

/// Parse a Features subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-features
fn features<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let features = i.rest()?;

    Ok(SubpacketData::Features(features.as_ref().into()))
}

/// Parse a Signature Target subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-signature-target
fn sig_target<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let pub_alg = i.read_u8().map(PublicKeyAlgorithm::from)?;
    let hash_alg = i.read_u8().map(HashAlgorithm::from)?;
    let hash = i.rest()?.freeze();

    Ok(SubpacketData::SignatureTarget(pub_alg, hash_alg, hash))
}

/// Parse an Embedded Signature subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-embedded-signature
fn embedded_sig<B: BufRead>(
    packet_version: PacketHeaderVersion,
    mut i: B,
) -> Result<SubpacketData> {
    // copy to bytes, to avoid recursive type explosion
    let signature_bytes = i.rest()?.freeze();
    let header = PacketHeader::from_parts(
        packet_version,
        Tag::Signature,
        PacketLength::Fixed(signature_bytes.len().try_into()?),
    )?;
    let sig = Signature::try_from_reader_inner(header, &signature_bytes[..], true)?;

    // Keep packet identical as an
    // opaque subpacket if the structured form does not re-serialize to the length it was read with.
    //
    // Third party implementations have produced embedded signatures we cannot reproduce,
    // e.g. carrying an MPI whose declared bit length does not match its value, which we normalize
    // on parse. Note that the backsig is then no longer available as a structured signature, so a
    // signing capable subkey carrying one fails to verify rather than passing silently.
    #[cfg(feature = "malformed-artifact-compat")]
    if signature_bytes.len() != sig.write_len() {
        warn!(
            "keeping embedded signature as opaque subpacket: declared length {}, re-serializes to {}",
            signature_bytes.len(),
            sig.write_len()
        );
        return Ok(SubpacketData::Other(
            SubpacketType::EmbeddedSignature.as_u8(false),
            signature_bytes,
        ));
    }

    Ok(SubpacketData::EmbeddedSignature(Box::new(sig)))
}

/// Parse an Issuer Fingerprint subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-issuer-fingerprint
fn issuer_fingerprint<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let version = i.read_u8().map(KeyVersion::from)?;

    // This subpacket is only used for v4 and newer fingerprints
    if version != KeyVersion::V4 && version != KeyVersion::V5 && version != KeyVersion::V6 {
        unsupported_err!("invalid key version {version:?}");
    }

    if let Some(fingerprint_len) = version.fingerprint_len() {
        let fingerprint = i.take_bytes(fingerprint_len)?;
        let fp = Fingerprint::new(version, &fingerprint)?;

        return Ok(SubpacketData::IssuerFingerprint(fp));
    }
    unsupported_err!("invalid key version {version:?}");
}

/// Parse a preferred encryption modes subpacket (non-RFC subpacket for GnuPG "OCB" mode)
fn preferred_encryption_modes<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let mut list = SmallVec::<[AeadAlgorithm; 2]>::new();
    while i.has_remaining()? {
        let alg = i.read_u8().map(AeadAlgorithm::from)?;
        list.push(alg);
    }

    Ok(SubpacketData::PreferredEncryptionModes(list))
}

/// Parse an Intended Recipient Fingerprint subpacket
/// Ref: https://www.rfc-editor.org/rfc/rfc9580.html#name-intended-recipient-fingerpr
fn intended_recipient_fingerprint<B: BufRead>(mut i: B) -> Result<SubpacketData> {
    let version = i.read_u8().map(KeyVersion::from)?;

    // This subpacket is only used for v4 and newer fingerprints
    if version != KeyVersion::V4 && version != KeyVersion::V5 && version != KeyVersion::V6 {
        unsupported_err!("invalid key version {version:?}");
    }

    if let Some(fingerprint_len) = version.fingerprint_len() {
        let fingerprint = i.take_bytes(fingerprint_len)?.freeze();
        let fp = Fingerprint::new(version, &fingerprint)?;

        return Ok(SubpacketData::IntendedRecipientFingerprint(fp));
    }
    unsupported_err!("invalid key version {version:?}");
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::composed::{Deserializable, DetachedSignature};

    #[test]
    fn test_subpacket_pref_sym_alg() {
        let input = vec![9, 8, 7, 3, 2];
        let res = pref_sym_alg(input.as_slice()).unwrap();
        assert_eq!(
            res,
            SubpacketData::PreferredSymmetricAlgorithms(
                input
                    .iter()
                    .map(|i| SymmetricKeyAlgorithm::from(*i))
                    .collect()
            )
        );
    }

    #[test]
    fn test_unknown_revocation_code() {
        let revocation = "-----BEGIN PGP SIGNATURE-----

wsASBCAWCgCEBYJlrwiYCRACvMqAWdPpHUcUAAAAAAAeACBzYWx0QG5vdGF0aW9u
cy5zZXF1b2lhLXBncC5vcmfPfjVZJ9PXSt4854s05WU+Tj5QZwuhA5+LEHEUborP
PxQdQnJldm9jYXRpb24gbWVzc2FnZRYhBKfuT6/w5BLl1XTGUgK8yoBZ0+kdAABi
lQEAkpvZ3A2RGtRdCne/dOZtqoX7oCCZKCPyfZS9I9roc5oBAOj4aklEBejYuTKF
SW+kj0jFDKC2xb/o8hbkTpwPtsoI
=0ajX
-----END PGP SIGNATURE-----";

        let (sig, _) = DetachedSignature::from_armor_single(revocation.as_bytes()).unwrap();

        let rc = sig.signature.revocation_reason_code();

        assert!(rc.is_some());
        assert!(matches!(rc.unwrap(), RevocationCode::Other(0x42)));
    }

    #[test]
    fn test_unparseable_noncritical_subpacket_is_kept_opaque() {
        // Policy URI and Preferred Key Server with invalid UTF-8
        for typ in [26u8, 24] {
            let mut raw = vec![3, typ, 0xff, 0xfe];

            let parsed = subpackets(PacketHeaderVersion::New, raw.len(), &raw[..], false)
                .expect("non-critical subpacket must not fail the signature");
            assert!(matches!(&parsed[0].data, SubpacketData::Other(t, b)
                if *t == typ && b[..] == [0xff, 0xfe]));

            let mut out = Vec::new();
            parsed[0].to_writer(&mut out).unwrap();
            assert_eq!(out, raw);

            // the same bytes with the critical bit set are still rejected
            raw[1] |= 0x80;
            assert!(subpackets(PacketHeaderVersion::New, raw.len(), &raw[..], false).is_err());
        }
    }

    #[test]
    fn test_signature_with_unparseable_noncritical_subpacket_verifies() {
        use rand::{SeedableRng, rngs::ChaCha8Rng};

        use crate::{
            composed::{KeyType, SecretKeyParamsBuilder},
            packet::{Packet, PacketParser, SignatureConfig},
            ser::Serialize,
            types::{KeyDetails, Password},
        };

        let mut rng = ChaCha8Rng::seed_from_u64(0);
        let key = SecretKeyParamsBuilder::default()
            .key_type(KeyType::Ed25519Legacy)
            .can_sign(true)
            .primary_user_id("alice".into())
            .build()
            .unwrap()
            .generate(&mut rng)
            .unwrap();

        let mut config =
            SignatureConfig::from_key(&mut rng, &key.primary_key, SignatureType::Binary).unwrap();
        // a Policy URI (26) that is not valid UTF-8, in the hashed area
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                key.primary_key.fingerprint(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::Other(26, vec![0xff, 0xfe].into())).unwrap(),
        ];
        let sig = config
            .sign(&key.primary_key, &Password::empty(), &b"data"[..])
            .unwrap();

        let mut bytes = Vec::new();
        Packet::from(sig).to_writer(&mut bytes).unwrap();
        let Some(Ok(Packet::Signature(parsed))) = PacketParser::new(&bytes[..]).next() else {
            panic!("signature must parse");
        };

        parsed
            .verify(key.primary_key.public_key(), &b"data"[..])
            .unwrap();
    }
}
