use std::io::BufRead;

use byteorder::{BigEndian, WriteBytesExt};
use digest::generic_array::GenericArray;
use md5::Md5;
use rand::{CryptoRng, Rng};
use rsa::traits::PublicKeyParts;
use sha1_checked::Sha1;
use sha2::Sha256;

use crate::{
    crypto::{
        self,
        hash::{HashAlgorithm, KnownDigest},
        public_key::PublicKeyAlgorithm,
    },
    errors::{Result, bail, ensure, ensure_eq, unimplemented_err, unsupported_err},
    packet::{
        KeyFlags, PacketHeader, Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData,
    },
    ser::Serialize,
    types::{
        EcdhPublicParams, EddsaLegacyPublicParams, EncryptionKey, EskType, Fingerprint, Imprint,
        KeyDetails, KeyId, KeyVersion, Mpi, Password, PkeskBytes, PublicParams, SignatureBytes,
        SigningKey, Tag, Timestamp, VerifyingKey,
    },
};

/// Public Key Packet
///
/// A "primary" public key packet, usually for use in a
/// [SignedPublicKey](crate::composed::SignedPublicKey) composed object.
///
/// See <https://www.rfc-editor.org/rfc/rfc9580.html#name-public-key-packet-type-id-6>
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct PublicKey {
    packet_header: PacketHeader,
    inner: PubKeyInner,
}

/// Public Subkey Packet
///
/// A public subkey key packet, usually for use in a
/// [SignedPublicKey](crate::composed::SignedPublicKey) composed object.
///
/// See <https://www.rfc-editor.org/rfc/rfc9580.html#name-public-subkey-packet-type-i>
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct PublicSubkey {
    packet_header: PacketHeader,
    inner: PubKeyInner,
}

impl PublicKey {
    #[doc(hidden)] // must leak for proptest to work
    pub fn from_inner(inner: PubKeyInner) -> Result<Self> {
        let len = inner.write_len();
        let packet_header = PacketHeader::new_fixed(Tag::PublicKey, len.try_into()?);
        Ok(Self {
            packet_header,
            inner,
        })
    }

    pub(super) fn from_inner_with_header(packet_header: PacketHeader, inner: PubKeyInner) -> Self {
        Self {
            packet_header,
            inner,
        }
    }

    /// Create a new `PublicKey` packet from underlying parameters.
    pub fn new(
        version: KeyVersion,
        algorithm: PublicKeyAlgorithm,
        created_at: Timestamp,
        expiration: Option<u16>,
        public_params: PublicParams,
    ) -> Result<Self> {
        let inner = PubKeyInner::new(version, algorithm, created_at, expiration, public_params)?;
        Self::from_inner(inner)
    }

    /// Create a new `PublicKey` packet from underlying parameters with a custom header.
    pub fn new_with_header(
        packet_header: PacketHeader,
        version: KeyVersion,
        algorithm: PublicKeyAlgorithm,
        created_at: Timestamp,
        legacy_v3_expiration_days: Option<u16>,
        public_params: PublicParams,
    ) -> Result<Self> {
        let inner = PubKeyInner::new(
            version,
            algorithm,
            created_at,
            legacy_v3_expiration_days,
            public_params,
        )?;

        if let Some(len) = packet_header.packet_length().maybe_len() {
            ensure_eq!(
                inner.write_len(),
                len as usize,
                "PublicKey: inconsisteng packet length"
            );
        }
        ensure_eq!(packet_header.tag(), Tag::PublicKey, "invalid tag");

        Ok(Self {
            packet_header,
            inner,
        })
    }

    /// Parses a `PublicKeyKey` packet.
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
        ensure_eq!(packet_header.tag(), Tag::PublicKey, "invalid tag");

        let inner = PubKeyInner::try_from_reader(input)?;

        Ok(Self {
            packet_header,
            inner,
        })
    }
}

impl EncryptionKey for PublicKey {
    fn encrypt<R: rand::CryptoRng + rand::Rng>(
        &self,
        rng: R,
        plain: &[u8],
        typ: EskType,
    ) -> Result<PkeskBytes> {
        encrypt(&self.inner, rng, plain, typ)
    }
}

impl PublicSubkey {
    #[doc(hidden)] // must leak for proptest to work
    pub fn from_inner(inner: PubKeyInner) -> Result<Self> {
        let len = inner.write_len();
        let packet_header = PacketHeader::new_fixed(Tag::PublicSubkey, len.try_into()?);

        Ok(Self {
            packet_header,
            inner,
        })
    }

    pub(super) fn from_inner_with_header(
        packet_header: PacketHeader,
        inner: PubKeyInner,
    ) -> Result<Self> {
        Ok(Self {
            packet_header,
            inner,
        })
    }

    /// Create a new `PublicSubkey` packet from underlying parameters.
    pub fn new(
        version: KeyVersion,
        algorithm: PublicKeyAlgorithm,
        created_at: Timestamp,
        expiration: Option<u16>,
        public_params: PublicParams,
    ) -> Result<Self> {
        let inner = PubKeyInner::new(version, algorithm, created_at, expiration, public_params)?;
        Self::from_inner(inner)
    }

    /// Create a new `PublicSubkey` packet from underlying parameters with a custom header.
    pub fn new_with_header(
        packet_header: PacketHeader,
        version: KeyVersion,
        algorithm: PublicKeyAlgorithm,
        created_at: Timestamp,
        legacy_v3_expiration_days: Option<u16>,
        public_params: PublicParams,
    ) -> Result<Self> {
        let inner = PubKeyInner::new(
            version,
            algorithm,
            created_at,
            legacy_v3_expiration_days,
            public_params,
        )?;

        if let Some(len) = packet_header.packet_length().maybe_len() {
            ensure_eq!(
                inner.write_len(),
                len as usize,
                "PublicSubkey: inconsistent packet length"
            );
        }
        ensure_eq!(packet_header.tag(), Tag::PublicSubkey, "invalid tag");
        Ok(Self {
            packet_header,
            inner,
        })
    }

    /// Parses a `PublicSubkey` packet from the given buffer.
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, input: B) -> Result<Self> {
        ensure_eq!(packet_header.tag(), Tag::PublicSubkey, "invalid tag");
        let inner = PubKeyInner::try_from_reader(input)?;

        Ok(Self {
            packet_header,
            inner,
        })
    }

    /// Produce a Subkey Binding Signature (Type ID 0x18), to bind this subkey to a primary key
    pub fn sign<R: CryptoRng + Rng, S, K>(
        &self,
        rng: R,
        primary_sec_key: &S,
        primary_pub_key: &K,
        key_pw: &Password,
        keyflags: KeyFlags,
        embedded: Option<Signature>,
    ) -> Result<Signature>
    where
        S: SigningKey,
        K: KeyDetails + Serialize,
    {
        let mut config =
            SignatureConfig::from_key(rng, primary_sec_key, SignatureType::SubkeyBinding)?;

        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
            Subpacket::regular(SubpacketData::KeyFlags(keyflags))?,
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                primary_sec_key.fingerprint(),
            ))?,
        ];

        if let Some(embedded) = embedded {
            config
                .hashed_subpackets
                .push(Subpacket::regular(SubpacketData::EmbeddedSignature(
                    Box::new(embedded),
                ))?)
        }

        // If the version of the issuer is greater than 4, this subpacket MUST NOT be included in
        // the signature.
        if primary_sec_key.version() <= KeyVersion::V4 {
            config.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
                primary_sec_key.legacy_key_id(),
            ))?];
        }

        config.sign_subkey_binding(primary_sec_key, primary_pub_key, key_pw, &self)
    }

    /// True, if this key packet is a forwardee key as defined in draft-wussler-openpgp-forwarding
    ///
    /// <https://www.ietf.org/archive/id/draft-wussler-openpgp-forwarding-00.html#name-generating-the-forwardee-ke>
    ///
    /// NOTE: this function can only check forwardee properties that exist on a key packet.
    /// However, in composed TPKs (transferable public key), draft-wussler-openpgp-forwarding
    /// additionally mandates the presence of key flags (see the link above) on binding self-signatures.
    /// Applications that deal with forwardee keys need to check these key flags separately!
    #[cfg(feature = "draft-wussler-openpgp-forwarding")]
    pub fn is_forwardee_key(&self) -> bool {
        self.inner.is_forwardee_key()
    }
}

impl EncryptionKey for PublicSubkey {
    fn encrypt<R: rand::CryptoRng + rand::Rng>(
        &self,
        rng: R,
        plain: &[u8],
        typ: EskType,
    ) -> Result<PkeskBytes> {
        encrypt(&self.inner, rng, plain, typ)
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[doc(hidden)] // must leak for proptest to work
pub struct PubKeyInner {
    version: KeyVersion,
    algorithm: PublicKeyAlgorithm,
    created_at: Timestamp,
    legacy_v3_expiration_days: Option<u16>,
    public_params: PublicParams,
}

impl PubKeyInner {
    fn try_from_reader<B: BufRead>(input: B) -> Result<Self> {
        let details = crate::packet::public_key_parser::parse(input)?;
        let (version, algorithm, created_at, expiration, public_params) = details;

        Self::new(version, algorithm, created_at, expiration, public_params)
    }

    pub fn new(
        version: KeyVersion,
        algorithm: PublicKeyAlgorithm,
        created_at: Timestamp,
        legacy_v3_expiration_days: Option<u16>,
        public_params: PublicParams,
    ) -> Result<Self> {
        // None of the ECC methods described in this document are allowed with deprecated version 3 keys.
        // (See https://www.rfc-editor.org/rfc/rfc9580.html#section-11-2)
        if (version == KeyVersion::V2 || version == KeyVersion::V3)
            && !(algorithm == PublicKeyAlgorithm::RSA
                || algorithm == PublicKeyAlgorithm::RSAEncrypt
                || algorithm == PublicKeyAlgorithm::RSASign)
        {
            // It's sufficient to throw a "soft" Error::Unsupported
            unsupported_err!(
                "Invalid algorithm {:?} for key version: {:?}",
                algorithm,
                version,
            );
        }

        // "Ed25519Legacy and Curve25519Legacy are used only in version 4 keys [..].
        // Implementations MUST NOT accept [..] version 6 key material using the deprecated OIDs."
        //
        // See https://www.rfc-editor.org/rfc/rfc9580.html#section-9.2-6
        if version != KeyVersion::V4 {
            if matches!(
                public_params,
                PublicParams::ECDH(EcdhPublicParams::Curve25519Legacy { .. })
            ) {
                bail!(
                    "ECDH over Curve25519 is illegal for key version {}",
                    u8::from(version)
                );
            }

            if matches!(public_params, PublicParams::EdDSALegacy { .. }) {
                bail!(
                    "EdDSALegacy is illegal for key version {}",
                    u8::from(version)
                );
            }
        }

        // Algorithms from RFC 9980 (PQC) are only legal in v6 keys.
        // Only "ML-KEM-768 + X25519" is also allowed in v4 keys, starting in draft version -08.
        #[cfg(feature = "pqc")]
        if version != KeyVersion::V4
            && version != KeyVersion::V6
            && matches!(public_params, PublicParams::MlKem768X25519(_))
        {
            bail!(
                "ML-KEM-768+X25519 is illegal for key version {}",
                u8::from(version)
            );
        }

        #[cfg(feature = "pqc")]
        if version != KeyVersion::V6 {
            if matches!(public_params, PublicParams::MlKem1024X448(_)) {
                bail!(
                    "ML-KEM-1024+X448 is illegal for key version {}",
                    u8::from(version)
                );
            }

            if matches!(public_params, PublicParams::MlDsa65Ed25519(_)) {
                bail!(
                    "ML-DSA-65+Ed25519 is illegal for key version {}",
                    u8::from(version)
                );
            }

            if matches!(public_params, PublicParams::MlDsa87Ed448(_)) {
                bail!(
                    "ML-DSA-87+Ed448 is illegal for key version {}",
                    u8::from(version)
                );
            }

            if matches!(public_params, PublicParams::SlhDsaShake128s(_)) {
                bail!(
                    "SLH-DSA-SHAKE-128s is illegal for key version {}",
                    u8::from(version)
                );
            }
            if matches!(public_params, PublicParams::SlhDsaShake128f(_)) {
                bail!(
                    "SLH-DSA-SHAKE-128f is illegal for key version {}",
                    u8::from(version)
                );
            }
            if matches!(public_params, PublicParams::SlhDsaShake256s(_)) {
                bail!(
                    "SLH-DSA-SHAKE-256s is illegal for key version {}",
                    u8::from(version)
                );
            }
        }

        Ok(Self {
            version,
            algorithm,
            created_at,
            legacy_v3_expiration_days,
            public_params,
        })
    }

    fn to_writer_v2_v3<W: std::io::Write>(&self, writer: &mut W) -> Result<()> {
        use crate::ser::Serialize;

        self.created_at.to_writer(writer)?;
        writer.write_u16::<BigEndian>(
            self.legacy_v3_expiration_days
                .expect("old key versions have an expiration"),
        )?;
        writer.write_u8(self.algorithm.into())?;
        self.public_params.to_writer(writer)?;

        Ok(())
    }

    fn writer_len_v2_v3(&self) -> usize {
        let mut sum = 4 + 2 + 1;
        sum += self.public_params.write_len();
        sum
    }

    fn to_writer_v4_v6<W: std::io::Write>(&self, writer: &mut W) -> Result<()> {
        use crate::ser::Serialize;

        self.created_at.to_writer(writer)?;
        writer.write_u8(self.algorithm.into())?;

        if self.version == KeyVersion::V6 {
            writer.write_u32::<BigEndian>(self.public_params.write_len().try_into()?)?;
        }

        self.public_params.to_writer(writer)?;

        Ok(())
    }

    fn writer_len_v4_v6(&self) -> usize {
        let mut sum = 4 + 1;

        if self.version == KeyVersion::V6 {
            sum += 4;
        }
        sum += self.public_params.write_len();

        sum
    }

    /// Signs a direct key signature or a revocation.
    #[allow(dead_code)]
    // TODO: Expose in public API
    fn sign<R: CryptoRng + Rng, S>(
        &self,
        mut rng: R,
        key: &S,
        key_pw: &Password,
        sig_type: SignatureType,
    ) -> Result<Signature>
    where
        S: SigningKey + Serialize,
    {
        let mut config = SignatureConfig::from_key(&mut rng, key, sig_type)?;
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
            Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint()))?,
        ];
        if key.version() <= KeyVersion::V4 {
            config.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
                key.legacy_key_id(),
            ))?];
        }

        config.sign_key(key, key_pw, &self)
    }

    /// True, if this key packet is a forwardee key as defined in draft-wussler-openpgp-forwarding
    ///
    /// <https://www.ietf.org/archive/id/draft-wussler-openpgp-forwarding-00.html#name-generating-the-forwardee-ke>
    #[cfg(feature = "draft-wussler-openpgp-forwarding")]
    fn is_forwardee_key(&self) -> bool {
        match self.public_params {
            PublicParams::ECDH(EcdhPublicParams::Curve25519Legacy { ecdh_kdf_type, .. }) => {
                matches!(ecdh_kdf_type, crate::types::EcdhKdfType::Replaced { .. })
            }
            _ => false,
        }
    }
}

pub(crate) fn encrypt<R: rand::CryptoRng + rand::Rng, K: KeyDetails>(
    key: &K,
    mut rng: R,
    plain: &[u8],
    typ: EskType,
) -> Result<PkeskBytes> {
    match key.public_params() {
        PublicParams::RSA(params) => crypto::rsa::encrypt(rng, &params.key, plain),
        PublicParams::EdDSALegacy { .. } => bail!("EdDSALegacy is only used for signing"),
        PublicParams::Ed25519 { .. } => bail!("Ed25519 is only used for signing"),
        PublicParams::Ed448 { .. } => bail!("Ed448 is only used for signing"),
        PublicParams::ECDSA { .. } => bail!("ECDSA is only used for signing"),
        PublicParams::ECDH(params) => match params {
            EcdhPublicParams::Unsupported { curve, .. } => {
                unsupported_err!("ECDH over curve {:?} is unsupported", curve)
            }
            _ => {
                if key.version() == KeyVersion::V6 {
                    // An implementation MUST NOT encrypt any message to a version 6 ECDH key over a
                    // listed curve that announces a different KDF or KEK parameter.
                    //
                    // (See https://www.rfoc-editor.org/rfc/rfc9580.html#section-11.5.1-2)
                    let curve = params.curve();
                    match params {
                        EcdhPublicParams::Curve25519Legacy { hash, alg_sym, .. }
                        | EcdhPublicParams::P256 { hash, alg_sym, .. }
                        | EcdhPublicParams::P521 { hash, alg_sym, .. }
                        | EcdhPublicParams::P384 { hash, alg_sym, .. } => {
                            if curve.hash_algo()? != *hash || curve.sym_algo()? != *alg_sym {
                                bail!(
                                    "Unsupported KDF/KEK parameters for {:?} and KeyVersion::V6: {:?}, {:?}",
                                    curve,
                                    hash,
                                    alg_sym
                                );
                            }
                        }
                        _ => unsupported_err!("{:?} for ECDH", params),
                    }
                }

                crypto::ecdh::encrypt(rng, params, key.fingerprint().as_bytes(), plain)
            }
        },
        PublicParams::X25519(params) => {
            let (sym_alg, plain) = match typ {
                EskType::V6 => (None, plain),
                EskType::V3_4 => {
                    let Some((&sym_alg, rest)) = plain.split_first() else {
                        bail!("plain may not be empty");
                    };

                    (
                        Some(sym_alg.into()), // byte 0 is the symmetric algorithm
                        rest,                 // strip symmetric algorithm
                    )
                }
            };

            let (ephemeral, session_key) = crypto::x25519::encrypt(&mut rng, &params.key, plain)?;

            Ok(PkeskBytes::X25519 {
                ephemeral,
                session_key: session_key.into(),
                sym_alg,
            })
        }
        PublicParams::X448(params) => {
            let (sym_alg, plain) = match typ {
                EskType::V6 => (None, plain),
                EskType::V3_4 => {
                    let Some((&sym_alg, rest)) = plain.split_first() else {
                        bail!("plain may not be empty");
                    };

                    (
                        Some(sym_alg.into()), // byte 0 is the symmetric algorithm
                        rest,                 // strip symmetric algorithm
                    )
                }
            };

            let (ephemeral, session_key) = crypto::x448::encrypt(&mut rng, params, plain)?;

            Ok(PkeskBytes::X448 {
                ephemeral,
                session_key: session_key.into(),
                sym_alg,
            })
        }
        PublicParams::Elgamal { .. } => unimplemented_err!("encryption with Elgamal"),
        PublicParams::DSA { .. } => bail!("DSA is only used for signing"),
        #[cfg(feature = "pqc")]
        PublicParams::MlKem768X25519(params) => {
            let (sym_alg, plain) = match typ {
                EskType::V6 => (None, plain),
                EskType::V3_4 => {
                    let Some((&sym_alg, rest)) = plain.split_first() else {
                        bail!("plain may not be empty");
                    };

                    (
                        Some(sym_alg.into()), // byte 0 is the symmetric algorithm
                        rest,                 // strip symmetric algorithm
                    )
                }
            };

            let (ecdh_ciphertext, ml_kem_ciphertext, session_key) =
                crypto::ml_kem768_x25519::encrypt(
                    &mut rng,
                    &params.x25519_key,
                    &params.ml_kem_key,
                    plain,
                )?;

            Ok(PkeskBytes::MlKem768X25519 {
                ecdh_ciphertext,
                ml_kem_ciphertext,
                session_key: session_key.into(),
                sym_alg,
            })
        }
        #[cfg(feature = "pqc")]
        PublicParams::MlKem1024X448(params) => {
            let (sym_alg, plain) = match typ {
                EskType::V6 => (None, plain),
                EskType::V3_4 => {
                    let Some((&sym_alg, rest)) = plain.split_first() else {
                        bail!("plain may not be empty");
                    };

                    (
                        Some(sym_alg.into()), // byte 0 is the symmetric algorithm
                        rest,                 // strip symmetric algorithm
                    )
                }
            };

            let (ecdh_ciphertext, ml_kem_ciphertext, session_key) =
                crypto::ml_kem1024_x448::encrypt(
                    &mut rng,
                    &params.x448_key,
                    &params.ml_kem_key,
                    plain,
                )?;

            Ok(PkeskBytes::MlKem1024X448 {
                ecdh_ciphertext,
                ml_kem_ciphertext,
                session_key: session_key.into(),
                sym_alg,
            })
        }
        #[cfg(feature = "pqc")]
        PublicParams::MlDsa65Ed25519(_) => {
            bail!("ML DSA 65 ED2519 is only used for signing")
        }
        #[cfg(feature = "pqc")]
        PublicParams::MlDsa87Ed448(_) => {
            bail!("ML DSA 87 ED448 is only used for signing")
        }
        #[cfg(feature = "pqc")]
        PublicParams::SlhDsaShake128s(_) => {
            bail!("SLH DSA Shake 128s is only used for signing")
        }
        #[cfg(feature = "pqc")]
        PublicParams::SlhDsaShake128f(_) => {
            bail!("SLH DSA Shake 128f is only used for signing")
        }
        #[cfg(feature = "pqc")]
        PublicParams::SlhDsaShake256s(_) => {
            bail!("SLH DSA Shake 256s is only used for signing")
        }
        #[cfg(feature = "pqc-nist-bp")]
        PublicParams::MlDsa65NistP384(_) => {
            bail!("ML DSA 65 NIST P384 is only used for signing")
        }
        #[cfg(feature = "pqc-nist-bp")]
        PublicParams::MlDsa87NistP521(_) => {
            bail!("ML DSA 87 NIST P521 is only used for signing")
        }
        #[cfg(feature = "pqc-nist-bp")]
        PublicParams::MlKem768NistP384(params) => {
            let (sym_alg, plain) = match typ {
                EskType::V6 => (None, plain),
                EskType::V3_4 => {
                    let Some((&sym_alg, key)) = plain.split_first() else {
                        bail!("plain may not be empty");
                    };

                    (Some(sym_alg.into()), key)
                }
            };

            let (ecdh_ciphertext, ml_kem_ciphertext, session_key) =
                crypto::ml_kem768_nistp384::encrypt(
                    &mut rng,
                    &params.nistp384_key,
                    &params.ml_kem_key,
                    plain,
                )?;

            Ok(PkeskBytes::MlKem768NistP384 {
                ecdh_ciphertext,
                ml_kem_ciphertext,
                session_key: session_key.into(),
                sym_alg,
            })
        }
        #[cfg(feature = "pqc-nist-bp")]
        PublicParams::MlKem1024NistP521(params) => {
            let (sym_alg, plain) = match typ {
                EskType::V6 => (None, plain),
                EskType::V3_4 => {
                    let Some((&sym_alg, key)) = plain.split_first() else {
                        bail!("plain may not be empty");
                    };

                    (Some(sym_alg.into()), key)
                }
            };

            let (ecdh_ciphertext, ml_kem_ciphertext, session_key) =
                crypto::ml_kem1024_nistp521::encrypt(
                    &mut rng,
                    &params.nistp521_key,
                    &params.ml_kem_key,
                    plain,
                )?;

            Ok(PkeskBytes::MlKem1024NistP521 {
                ecdh_ciphertext,
                ml_kem_ciphertext,
                session_key: session_key.into(),
                sym_alg,
            })
        }

        PublicParams::Unknown { .. } => bail!("Unknown algorithm"),
    }
}

impl crate::ser::Serialize for PublicKey {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> Result<()> {
        self.inner.to_writer(writer)
    }

    fn write_len(&self) -> usize {
        self.inner.write_len()
    }
}

impl crate::ser::Serialize for PublicSubkey {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> Result<()> {
        self.inner.to_writer(writer)
    }

    fn write_len(&self) -> usize {
        self.inner.write_len()
    }
}

impl crate::ser::Serialize for PubKeyInner {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> Result<()> {
        writer.write_u8(self.version.into())?;

        match self.version {
            KeyVersion::V2 | KeyVersion::V3 => self.to_writer_v2_v3(writer),
            KeyVersion::V4 | KeyVersion::V6 => self.to_writer_v4_v6(writer),
            KeyVersion::V5 => unimplemented_err!("V5 keys"),
            KeyVersion::Other(v) => {
                unimplemented_err!("Unsupported key version {}", v)
            }
        }
    }

    fn write_len(&self) -> usize {
        let mut sum = 1;
        sum += match self.version {
            KeyVersion::V2 | KeyVersion::V3 => self.writer_len_v2_v3(),
            KeyVersion::V4 | KeyVersion::V6 => self.writer_len_v4_v6(),
            KeyVersion::V5 => panic!("V5 keys"),
            KeyVersion::Other(v) => {
                panic!("Unsupported key version {v}")
            }
        };
        sum
    }
}

impl crate::packet::PacketTrait for PublicKey {
    fn packet_header(&self) -> &crate::packet::PacketHeader {
        &self.packet_header
    }
}

impl crate::packet::PacketTrait for PublicSubkey {
    fn packet_header(&self) -> &crate::packet::PacketHeader {
        &self.packet_header
    }
}

impl PubKeyInner {
    fn imprint<D: KnownDigest>(&self) -> Result<GenericArray<u8, D::OutputSize>> {
        let mut hasher = D::new();

        use crate::ser::Serialize;

        match self.version {
            KeyVersion::V2 | KeyVersion::V3 => {
                let mut v: Vec<u8> = Vec::new();
                self.public_params.to_writer(&mut v)?;

                hasher.update(&v);

                Ok(hasher.finalize())
            }
            KeyVersion::V4 => {
                hasher.update([0x99]);

                // A one-octet version number (4).
                let mut packet = vec![4];

                // A four-octet number denoting the time that the key was created.
                packet.extend_from_slice(&self.created_at.as_secs().to_be_bytes());

                // A one-octet number denoting the public-key algorithm of this key.
                packet.push(self.algorithm.into());

                self.public_params.to_writer(&mut packet)?;

                hasher.update((packet.len() as u16).to_be_bytes());
                hasher.update(&packet);

                Ok(hasher.finalize())
            }
            KeyVersion::V5 => unsupported_err!("Imprint for V5 keys"),
            KeyVersion::V6 => {
                // a.1) 0x9B (1 octet)
                hasher.update([0x9B]);

                // length of public parameters
                let len = self.public_params.write_len() as u32;

                // a.2) four-octet scalar octet count of (b)-(f)
                let total_len: u32 = 1 + 4 + 1 + 4 + len;
                hasher.update(total_len.to_be_bytes());

                // b) version number = 6 (1 octet);
                hasher.update([0x06]);

                // c) timestamp of key creation (4 octets);
                hasher.update(self.created_at.as_secs().to_be_bytes());

                // d) algorithm (1 octet);
                hasher.update([self.algorithm.into()]);

                // e) four-octet scalar octet count for the following key material;
                hasher.update(len.to_be_bytes());

                // f) algorithm-specific fields.
                let mut pp: Vec<u8> = vec![];
                self.public_params.to_writer(&mut pp)?;
                hasher.update(&pp);

                Ok(hasher.finalize())
            }
            KeyVersion::Other(v) => unsupported_err!("Imprint for {} keys", v),
        }
    }
}

impl KeyDetails for PubKeyInner {
    fn version(&self) -> KeyVersion {
        self.version
    }

    fn fingerprint(&self) -> Fingerprint {
        match self.version {
            KeyVersion::V2 => Fingerprint::V2(
                self.imprint::<Md5>()
                    .expect("failure is not an option")
                    .into(),
            ),
            KeyVersion::V3 => Fingerprint::V3(
                self.imprint::<Md5>()
                    .expect("failure is not an option")
                    .into(),
            ),
            KeyVersion::V4 => Fingerprint::V4(
                self.imprint::<Sha1>()
                    .expect("failure is not an option")
                    .into(),
            ),
            KeyVersion::V5 => unimplemented!("V5 keys"),
            KeyVersion::V6 => Fingerprint::V6(
                self.imprint::<Sha256>()
                    .expect("failure is not an option")
                    .into(),
            ),
            KeyVersion::Other(v) => unimplemented!("Unsupported key version {}", v),
        }
    }

    fn legacy_key_id(&self) -> KeyId {
        match self.version {
            KeyVersion::V2 | KeyVersion::V3 => match &self.public_params {
                PublicParams::RSA(params) => {
                    let n: Mpi = params.key.n().into();
                    let mut raw = [0u8; 8];
                    if let Some(low) = n.as_ref().last_chunk::<8>() {
                        raw = *low;
                    } else {
                        // unreasonably short modulus, left-pad with zeros
                        for (dst, src) in raw.iter_mut().rev().zip(n.as_ref().iter().rev()) {
                            *dst = *src;
                        }
                    }
                    raw.into()
                }
                _ => panic!("invalid key constructed: {:?}", self.public_params),
            },
            KeyVersion::V4 => {
                // Lower 64 bits
                let f = self.fingerprint();
                let raw: [u8; 8] = f.as_bytes().last_chunk().copied().unwrap_or_default();
                raw.into()
            }
            KeyVersion::V5 => unimplemented!("V5 keys"),
            KeyVersion::V6 => {
                // High 64 bits
                let f = self.fingerprint();
                let raw: [u8; 8] = f.as_bytes().first_chunk().copied().unwrap_or_default();
                raw.into()
            }
            KeyVersion::Other(v) => unimplemented!("Unsupported key version {}", v),
        }
    }

    fn algorithm(&self) -> PublicKeyAlgorithm {
        self.algorithm
    }

    fn legacy_v3_expiration_days(&self) -> Option<u16> {
        self.legacy_v3_expiration_days
    }

    fn created_at(&self) -> Timestamp {
        self.created_at
    }

    fn public_params(&self) -> &PublicParams {
        &self.public_params
    }
}

impl VerifyingKey for PubKeyInner {
    fn verify(&self, hash: HashAlgorithm, hashed: &[u8], sig: &SignatureBytes) -> Result<()> {
        match &self.public_params {
            PublicParams::RSA(params) => {
                let sig: &[Mpi] = sig.try_into()?;

                let [sig] = sig else {
                    bail!("invalid signature: expected 1 value, got {}", sig.len());
                };
                crypto::rsa::verify(&params.key, hash, hashed, sig.as_ref())
            }
            PublicParams::EdDSALegacy(params) => {
                match params {
                    EddsaLegacyPublicParams::Ed25519 { key } => {
                        let sig: &[Mpi] = sig.try_into()?;

                        let [r, s] = sig else {
                            bail!("invalid signature: expected 2 values, got {}", sig.len());
                        };

                        let r = r.as_ref();
                        let s = s.as_ref();

                        ensure!(r.len() < 33, "invalid R (len)");
                        ensure!(s.len() < 33, "invalid S (len)");

                        // add padding if the values were encoded short
                        let mut sig_bytes = vec![0u8; 32 - r.len()];
                        sig_bytes.extend_from_slice(r);
                        sig_bytes.resize(64 - s.len(), 0);
                        sig_bytes.extend_from_slice(s);

                        crypto::ed25519::verify(key, hash, hashed, &sig_bytes)
                    }
                    EddsaLegacyPublicParams::Unsupported { curve, .. } => {
                        unsupported_err!("curve {:?} for EdDSA", curve.to_string());
                    }
                }
            }
            PublicParams::Ed25519(params) => {
                crypto::ed25519::verify(&params.key, hash, hashed, sig.try_into()?)
            }
            PublicParams::Ed448(params) => {
                crypto::ed448::verify(&params.key, hash, hashed, sig.try_into()?)
            }
            #[cfg(feature = "pqc")]
            PublicParams::MlDsa65Ed25519(params) => crypto::ml_dsa65_ed25519::verify(
                &params.ed25519,
                &params.ml_dsa,
                hash,
                hashed,
                sig.try_into()?,
            ),
            #[cfg(feature = "pqc")]
            PublicParams::MlDsa87Ed448(params) => crypto::ml_dsa87_ed448::verify(
                &params.ed448,
                &params.ml_dsa,
                hash,
                hashed,
                sig.try_into()?,
            ),
            #[cfg(feature = "pqc")]
            PublicParams::SlhDsaShake128s(params) => {
                crypto::slh_dsa_shake128s::verify(&params.key, hash, hashed, sig.try_into()?)
            }
            #[cfg(feature = "pqc")]
            PublicParams::SlhDsaShake128f(params) => {
                crypto::slh_dsa_shake128f::verify(&params.key, hash, hashed, sig.try_into()?)
            }
            #[cfg(feature = "pqc")]
            PublicParams::SlhDsaShake256s(params) => {
                crypto::slh_dsa_shake256s::verify(&params.key, hash, hashed, sig.try_into()?)
            }
            #[cfg(feature = "pqc-nist-bp")]
            PublicParams::MlDsa65NistP384(params) => crypto::ml_dsa65_nistp384::verify(
                &params.nistp384,
                &params.ml_dsa,
                hash,
                hashed,
                sig.try_into()?,
            ),
            #[cfg(feature = "pqc-nist-bp")]
            PublicParams::MlDsa87NistP521(params) => crypto::ml_dsa87_nistp521::verify(
                &params.nistp521,
                &params.ml_dsa,
                hash,
                hashed,
                sig.try_into()?,
            ),

            PublicParams::X25519 { .. } => {
                bail!("X25519 can not be used for verify operations");
            }
            PublicParams::X448 { .. } => {
                bail!("X448 can not be used for verify operations");
            }
            PublicParams::ECDSA(params) => {
                let sig: &[Mpi] = sig.try_into()?;

                crypto::ecdsa::verify(params, hash, hashed, sig)
            }
            #[cfg(feature = "pqc")]
            PublicParams::MlKem768X25519(_) => {
                bail!("ML KEM 768 X25519 can not be used for verify operations");
            }
            #[cfg(feature = "pqc")]
            PublicParams::MlKem1024X448(_) => {
                bail!("ML KEM 1024 X448 can not be used for verify operations");
            }
            #[cfg(feature = "pqc-nist-bp")]
            PublicParams::MlKem768NistP384(_) => {
                bail!("ML KEM 768 NIST P384 can not be used for verify operations");
            }
            #[cfg(feature = "pqc-nist-bp")]
            PublicParams::MlKem1024NistP521(_) => {
                bail!("ML KEM 1024 NIST P521 can not be used for verify operations");
            }
            PublicParams::ECDH(
                params @ EcdhPublicParams::Curve25519Legacy { .. }
                | params @ EcdhPublicParams::P256 { .. }
                | params @ EcdhPublicParams::P384 { .. }
                | params @ EcdhPublicParams::P521 { .. },
            ) => {
                bail!("ECDH ({:?}) can not be used for verify operations", params,);
            }
            PublicParams::ECDH(
                EcdhPublicParams::Brainpool256 { .. }
                | EcdhPublicParams::Brainpool384 { .. }
                | EcdhPublicParams::Brainpool512 { .. },
            ) => {
                bail!("ECDH (unsupported: brainpool) can not be used for verify operations");
            }
            PublicParams::ECDH(EcdhPublicParams::Unsupported { curve, .. }) => {
                bail!(
                    "ECDH (unsupported: {:?}) can not be used for verify operations",
                    curve,
                );
            }
            PublicParams::Elgamal { .. } => {
                unimplemented_err!("verify Elgamal");
            }
            PublicParams::DSA(params) => {
                let sig: &[Mpi] = sig.try_into()?;
                let [r, s] = sig else {
                    bail!("invalid signature: expected 2 values, got {}", sig.len());
                };

                crypto::dsa::verify(params, hashed, r.clone().into(), s.clone().into())
            }
            PublicParams::Unknown { .. } => {
                unimplemented_err!("PublicParams::Unknown can not be used for verify operations");
            }
        }
    }
}

impl KeyDetails for PublicKey {
    fn version(&self) -> KeyVersion {
        self.inner.version()
    }

    fn fingerprint(&self) -> Fingerprint {
        self.inner.fingerprint()
    }

    fn legacy_key_id(&self) -> KeyId {
        self.inner.legacy_key_id()
    }

    fn algorithm(&self) -> PublicKeyAlgorithm {
        self.inner.algorithm()
    }

    fn created_at(&self) -> Timestamp {
        self.inner.created_at
    }

    fn legacy_v3_expiration_days(&self) -> Option<u16> {
        self.inner.legacy_v3_expiration_days
    }

    fn public_params(&self) -> &PublicParams {
        self.inner.public_params()
    }
}

impl Imprint for PublicKey {
    fn imprint<D: KnownDigest>(&self) -> Result<GenericArray<u8, D::OutputSize>> {
        self.inner.imprint::<D>()
    }
}

impl VerifyingKey for PublicKey {
    fn verify(&self, hash: HashAlgorithm, hashed: &[u8], sig: &SignatureBytes) -> Result<()> {
        self.inner.verify(hash, hashed, sig)
    }
}

impl KeyDetails for PublicSubkey {
    fn version(&self) -> KeyVersion {
        self.inner.version()
    }

    fn fingerprint(&self) -> Fingerprint {
        self.inner.fingerprint()
    }

    fn legacy_key_id(&self) -> KeyId {
        self.inner.legacy_key_id()
    }

    fn algorithm(&self) -> PublicKeyAlgorithm {
        self.inner.algorithm()
    }

    fn created_at(&self) -> Timestamp {
        self.inner.created_at()
    }

    fn legacy_v3_expiration_days(&self) -> Option<u16> {
        self.inner.legacy_v3_expiration_days()
    }

    fn public_params(&self) -> &PublicParams {
        self.inner.public_params()
    }
}

impl Imprint for PublicSubkey {
    fn imprint<D: KnownDigest>(&self) -> Result<GenericArray<u8, D::OutputSize>> {
        self.inner.imprint::<D>()
    }
}

impl VerifyingKey for PublicSubkey {
    fn verify(&self, hash: HashAlgorithm, hashed: &[u8], sig: &SignatureBytes) -> Result<()> {
        VerifyingKey::verify(&self.inner, hash, hashed, sig)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::packet::PacketTrait;

    fn v3_alg() -> BoxedStrategy<PublicKeyAlgorithm> {
        prop_oneof![Just(PublicKeyAlgorithm::RSA),].boxed()
    }
    fn v4_alg() -> BoxedStrategy<PublicKeyAlgorithm> {
        prop_oneof![
            Just(PublicKeyAlgorithm::RSA),
            Just(PublicKeyAlgorithm::DSA),
            Just(PublicKeyAlgorithm::ECDSA),
            Just(PublicKeyAlgorithm::ECDH),
            Just(PublicKeyAlgorithm::Elgamal),
            Just(PublicKeyAlgorithm::EdDSALegacy),
            Just(PublicKeyAlgorithm::Ed25519),
            Just(PublicKeyAlgorithm::X25519),
        ]
        .boxed()
    }
    fn v6_alg() -> BoxedStrategy<PublicKeyAlgorithm> {
        prop_oneof![
            Just(PublicKeyAlgorithm::RSA),
            Just(PublicKeyAlgorithm::DSA),
            Just(PublicKeyAlgorithm::ECDSA),
            Just(PublicKeyAlgorithm::Elgamal),
            Just(PublicKeyAlgorithm::Ed25519),
            Just(PublicKeyAlgorithm::X25519),
            // cfg is not working here
            // Just(PublicKeyAlgorithm::X448),
        ]
        .boxed()
    }

    impl Arbitrary for PubKeyInner {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            any::<(KeyVersion, Timestamp, u16)>()
                .prop_flat_map(|(version, created_at, expiration)| match version {
                    KeyVersion::V2 | KeyVersion::V3 => (
                        Just(version),
                        Just(created_at),
                        Just(Some(expiration)),
                        v3_alg(),
                    ),
                    KeyVersion::V4 => (Just(version), Just(created_at), Just(None), v4_alg()),
                    KeyVersion::V5 | KeyVersion::V6 => {
                        (Just(version), Just(created_at), Just(None), v6_alg())
                    }
                    KeyVersion::Other(_) => unimplemented!(),
                })
                .prop_flat_map(|(version, created_at, expiration, algorithm)| {
                    (
                        Just(version),
                        Just(algorithm),
                        Just(created_at),
                        Just(expiration),
                        any_with::<PublicParams>(algorithm),
                    )
                })
                .prop_map(|(version, algorithm, created_at, expiration, pub_params)| {
                    PubKeyInner::new(version, algorithm, created_at, expiration, pub_params)
                        .unwrap()
                })
                .boxed()
        }
    }

    impl Arbitrary for PublicKey {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            any::<PubKeyInner>()
                .prop_map(|k| PublicKey::from_inner(k).unwrap())
                .boxed()
        }
    }

    impl Arbitrary for PublicSubkey {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            any::<PubKeyInner>()
                .prop_map(|k| PublicSubkey::from_inner(k).unwrap())
                .boxed()
        }
    }

    proptest! {
        #[test]
        #[ignore]
        fn public_key_write_len(packet: PublicKey) {
            let mut buf = Vec::new();
            packet.to_writer(&mut buf)?;
            prop_assert_eq!(buf.len(), packet.write_len());
        }

        #[test]
        #[ignore]
        fn public_key_packet_roundtrip(packet: PublicKey) {
            // dyn compat
            let _: Box<&dyn KeyDetails> = Box::new(&packet);
            let _: Box<&dyn VerifyingKey> = Box::new(&packet);

            let mut buf = Vec::new();
            packet.to_writer(&mut buf)?;
            let new_packet = PublicKey::try_from_reader(*packet.packet_header(), &mut &buf[..])?;
            prop_assert_eq!(packet, new_packet);
        }

        #[test]
        #[ignore]
        fn public_sub_key_write_len(packet: PublicSubkey) {
            let mut buf = Vec::new();
            packet.to_writer(&mut buf)?;
            prop_assert_eq!(buf.len(), packet.write_len());
        }

        #[test]
        #[ignore]
        fn public_sub_key_packet_roundtrip(packet: PublicSubkey) {
            let mut buf = Vec::new();
            packet.to_writer(&mut buf)?;
            let new_packet = PublicSubkey::try_from_reader(*packet.packet_header(), &mut &buf[..])?;
            prop_assert_eq!(packet, new_packet);
        }
    }
}
