use std::io::{self, BufRead};

use byteorder::WriteBytesExt;
use bytes::{Bytes, BytesMut};
use log::debug;
#[cfg(test)]
use proptest::prelude::*;
use rand::CryptoRng;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    composed::{PlainSessionKey, RawSessionKey},
    crypto::{aead::AeadAlgorithm, sym::SymmetricKeyAlgorithm},
    errors::{
        InvalidInputSnafu, Result, bail, ensure, ensure_eq, format_err, unimplemented_err,
        unsupported_err,
    },
    packet::{PacketHeader, PacketTrait},
    parsing_reader::BufReadParsing,
    ser::Serialize,
    types::{Password, SkeskVersion, StringToKey, Tag},
};

/// Symmetric-Key Encrypted Session Key (SKESK) Packet
///
/// <https://www.rfc-editor.org/rfc/rfc9580.html#name-symmetric-key-encrypted-ses>
///
/// This packet stores an encrypted **session key**, which is used to encrypt a data packet as
/// part of a messages.
///
/// The SKESK is a password-based variation of the
/// [`PublicKeyEncryptedSessionKey`](crate::packet::PublicKeyEncryptedSessionKey) (PKESK) packet.
#[derive(derive_more::Debug, Clone, PartialEq, Eq)]
pub enum SymKeyEncryptedSessionKey {
    V4 {
        packet_header: PacketHeader,
        sym_algorithm: SymmetricKeyAlgorithm,
        s2k: StringToKey,
        #[debug("{}", hex::encode(encrypted_key))]
        encrypted_key: Bytes,
    },
    V5 {
        packet_header: PacketHeader,
        sym_algorithm: SymmetricKeyAlgorithm,
        s2k: StringToKey,
        aead: AeadProps,
        #[debug("{}", hex::encode(encrypted_key))]
        encrypted_key: Bytes,
    },
    V6 {
        packet_header: PacketHeader,
        sym_algorithm: SymmetricKeyAlgorithm,
        s2k: StringToKey,
        aead: AeadProps,
        #[debug("{}", hex::encode(encrypted_key))]
        encrypted_key: Bytes,
    },
    Other {
        packet_header: PacketHeader,
        #[debug("{:X}", version)]
        version: u8,
        #[debug("{}", hex::encode(data))]
        data: Bytes,
    },
}

/// AEAD configuration for a v6 (or v5) [`SymKeyEncryptedSessionKey`] (SKESK)
#[derive(derive_more::Debug, Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(proptest_derive::Arbitrary))]
pub enum AeadProps {
    Eax {
        #[debug("{}", hex::encode(iv))]
        iv: [u8; 16],
    },
    Ocb {
        #[debug("{}", hex::encode(iv))]
        iv: [u8; 15],
    },
    Gcm {
        #[debug("{}", hex::encode(iv))]
        iv: [u8; 12],
    },
}

impl From<&AeadProps> for AeadAlgorithm {
    fn from(value: &AeadProps) -> Self {
        match value {
            AeadProps::Eax { .. } => AeadAlgorithm::Eax,
            AeadProps::Gcm { .. } => AeadAlgorithm::Gcm,
            AeadProps::Ocb { .. } => AeadAlgorithm::Ocb,
        }
    }
}

impl AeadProps {
    fn iv(&self) -> &[u8] {
        match self {
            AeadProps::Eax { iv, .. } => iv,
            AeadProps::Ocb { iv, .. } => iv,
            AeadProps::Gcm { iv, .. } => iv,
        }
    }
}

impl SymKeyEncryptedSessionKey {
    /// Parses a `SymKeyEncryptedSessionKey` packet.
    pub fn try_from_reader<B: BufRead>(packet_header: PacketHeader, mut i: B) -> Result<Self> {
        ensure_eq!(
            packet_header.tag(),
            Tag::SymKeyEncryptedSessionKey,
            "invalid tag"
        );

        let version = i.read_u8()?;
        match version {
            4 => parse_v4(packet_header, i),
            5 => parse_v5(packet_header, i),
            6 => parse_v6(packet_header, i),
            _ => {
                let data = i.rest()?.freeze();
                Ok(Self::Other {
                    packet_header,
                    version,
                    data,
                })
            }
        }
    }

    pub fn sym_algorithm(&self) -> Option<SymmetricKeyAlgorithm> {
        match self {
            Self::V4 { sym_algorithm, .. } => Some(*sym_algorithm),
            Self::V5 { sym_algorithm, .. } => Some(*sym_algorithm),
            Self::V6 { sym_algorithm, .. } => Some(*sym_algorithm),
            Self::Other { .. } => None,
        }
    }

    pub fn s2k(&self) -> Option<&StringToKey> {
        match self {
            Self::V4 { s2k, .. } => Some(s2k),
            Self::V5 { s2k, .. } => Some(s2k),
            Self::V6 { s2k, .. } => Some(s2k),
            Self::Other { .. } => None,
        }
    }

    pub fn is_supported(&self) -> bool {
        match self {
            Self::V4 { .. } | Self::V6 { .. } | Self::V5 { .. } => true,
            Self::Other { .. } => false,
        }
    }

    pub fn version(&self) -> SkeskVersion {
        match self {
            Self::V4 { .. } => SkeskVersion::V4,
            Self::V5 { .. } => SkeskVersion::V5,
            Self::V6 { .. } => SkeskVersion::V6,
            Self::Other { version, .. } => SkeskVersion::Other(*version),
        }
    }

    pub fn decrypt(&self, key: impl AsRef<[u8]>) -> Result<PlainSessionKey> {
        debug!("decrypt session key {:?}", self.version());
        let key = key.as_ref();

        let Some(decrypted_key) = self.encrypted_key() else {
            unsupported_err!("SKESK {:?}", self.version());
        };

        let mut decrypted_key: BytesMut = decrypted_key.clone().into();
        match self {
            Self::V4 { sym_algorithm, .. } => {
                let iv = vec![0u8; sym_algorithm.block_size()];
                sym_algorithm.decrypt_with_iv_regular(key, &iv, &mut decrypted_key)?;

                let (&sym_alg, key) = decrypted_key
                    .split_first()
                    .ok_or_else(|| format_err!("decrypted session key is empty"))?;
                let sym_alg = SymmetricKeyAlgorithm::from(sym_alg);
                let key = RawSessionKey::from(key);

                // v4 SKESK decryption doesn't guarantee integrity.
                // Check plausibility of decrypted data.
                match sym_alg.key_size() {
                    // we don't know the supposed symmetric algorithm
                    0 => Err(format_err!("Unsupported symmetric algorithm {:?}", sym_alg)),

                    // the key length of the symmetric algorithm doesn't match the key we found
                    size if size != key.len() => Err(format_err!(
                        "Inconsistent key length {} for symmetric algorithm {:?}",
                        key.len(),
                        sym_alg
                    )),

                    _ => Ok(PlainSessionKey::V3_4 { key, sym_alg }),
                }
            }
            Self::V5 {
                sym_algorithm,
                aead,
                ..
            } => {
                // Initial key material is the s2k derived key.
                let ikm = key;

                let alg = AeadAlgorithm::from(aead);

                let info = [
                    Tag::SymKeyEncryptedSessionKey.encode(), // packet type
                    0x05,                                    // version
                    (*sym_algorithm).into(),
                    alg.into(),
                ];

                // AEAD decrypt
                alg.decrypt_in_place(sym_algorithm, ikm, aead.iv(), &info, &mut decrypted_key)?;

                Ok(PlainSessionKey::V5 {
                    key: RawSessionKey::from(decrypted_key.to_vec()),
                })
            }
            Self::V6 {
                sym_algorithm,
                aead,
                ..
            } => {
                // Initial key material is the s2k derived key.
                let ikm = key;
                // No salt is used
                let salt = None;
                let alg = AeadAlgorithm::from(aead);

                let info = [
                    Tag::SymKeyEncryptedSessionKey.encode(), // packet type
                    0x06,                                    // version
                    (*sym_algorithm).into(),
                    alg.into(),
                ];

                let hk = hkdf::Hkdf::<Sha256>::new(salt, ikm);
                let mut okm = [0u8; 42];
                hk.expand(&info, &mut okm).expect("42");

                // AEAD decrypt
                alg.decrypt_in_place(sym_algorithm, &okm, aead.iv(), &info, &mut decrypted_key)?;

                Ok(PlainSessionKey::V6 {
                    key: decrypted_key.to_vec().into(),
                })
            }
            Self::Other { version, .. } => {
                unsupported_err!("SKESK version {}", version);
            }
        }
    }

    pub fn encrypted_key(&self) -> Option<&Bytes> {
        match self {
            Self::V4 { encrypted_key, .. } => Some(encrypted_key),
            Self::V5 { encrypted_key, .. } => Some(encrypted_key),
            Self::V6 { encrypted_key, .. } => Some(encrypted_key),
            Self::Other { .. } => None,
        }
    }

    /// Encrypt a session key to a password as a Version 4 Symmetric Key Encrypted Session Key Packet
    ///
    /// See <https://www.rfc-editor.org/rfc/rfc9580.html#name-version-4-symmetric-key-enc>
    pub fn encrypt_v4(
        msg_pw: &Password,
        session_key: &RawSessionKey,
        s2k: StringToKey,
        alg: SymmetricKeyAlgorithm,
    ) -> Result<Self> {
        ensure!(
            s2k.uses_salt(),
            "Can not use an s2k algorithm without a salt: {:?}",
            s2k
        );

        // Implementations MUST NOT generate packets using MD5, SHA-1, or RIPEMD-160 as a hash function in an S2K KDF.
        // (See https://www.rfc-editor.org/rfc/rfc9580.html#section-9.5-3)
        ensure!(
            !s2k.known_weak_hash_algo(),
            "Weak hash algorithm in S2K not allowed for v6 {:?}",
            s2k
        );

        let key = s2k.derive_key(&msg_pw.read(), alg.key_size())?;

        let mut private_key = Zeroizing::new(Vec::with_capacity(session_key.len()));
        private_key.push(u8::from(alg));
        private_key.extend(session_key.as_ref());

        let iv = vec![0u8; alg.block_size()];
        let mut encrypted_key = private_key.to_vec();
        alg.encrypt_with_iv_regular(key.as_ref(), &iv, &mut encrypted_key)?;

        let len = 2 + s2k.write_len() + encrypted_key.len();
        let packet_header =
            PacketHeader::new_fixed(Tag::SymKeyEncryptedSessionKey, len.try_into()?);

        Ok(SymKeyEncryptedSessionKey::V4 {
            packet_header,
            s2k,
            sym_algorithm: alg,
            encrypted_key: encrypted_key.into(),
        })
    }

    /// Encrypt a session key to a password as a Version 6 Symmetric Key Encrypted Session Key Packet
    ///
    /// See <https://www.rfc-editor.org/rfc/rfc9580.html#name-version-6-symmetric-key-enc>
    pub fn encrypt_v6<R: CryptoRng + ?Sized>(
        rng: &mut R,
        msg_pw: &Password,
        session_key: &RawSessionKey,
        s2k: StringToKey,
        sym_algorithm: SymmetricKeyAlgorithm,
        aead: AeadAlgorithm,
    ) -> Result<Self> {
        ensure!(
            s2k.uses_salt(),
            "Can not use an s2k algorithm without a salt: {:?}",
            s2k
        );

        // Implementations MUST NOT generate packets using MD5, SHA-1, or RIPEMD-160 as a hash function in an S2K KDF.
        // (See https://www.rfc-editor.org/rfc/rfc9580.html#section-9.5-3)
        ensure!(
            !s2k.known_weak_hash_algo(),
            "Weak hash algorithm in S2K not allowed for v6 {:?}",
            s2k
        );

        // Initial key material is the s2k derived key.
        let ikm = s2k.derive_key(&msg_pw.read(), sym_algorithm.key_size())?;
        // No salt is used
        let salt = None;

        let info = [
            Tag::SymKeyEncryptedSessionKey.encode(), // packet type
            0x06,                                    // version
            sym_algorithm.into(),
            aead.into(),
        ];

        let hk = hkdf::Hkdf::<Sha256>::new(salt, ikm.as_ref());
        let mut okm = [0u8; 42];
        hk.expand(&info, &mut okm).expect("42");

        let Some(iv_size) = aead.iv_size() else {
            bail!("Unsupported AEAD mode {:?}", aead);
        };
        let mut iv = vec![0; iv_size];
        rng.fill_bytes(&mut iv);

        // AEAD encrypt
        let mut encrypted_key: BytesMut = session_key.as_ref().into();
        aead.encrypt_in_place(&sym_algorithm, &okm, &iv, &info, &mut encrypted_key)?;

        let aead = match aead {
            AeadAlgorithm::Eax => AeadProps::Eax {
                iv: iv.try_into().expect("checked"),
            },
            AeadAlgorithm::Ocb => AeadProps::Ocb {
                iv: iv.try_into().expect("checked"),
            },
            AeadAlgorithm::Gcm => AeadProps::Gcm {
                iv: iv.try_into().expect("checked"),
            },
            _ => {
                unimplemented_err!("AEAD {:?}", aead);
            }
        };
        let len = 3 + s2k.write_len() + 1 + aead.iv().len() + 1 + encrypted_key.len();

        let packet_header =
            PacketHeader::new_fixed(Tag::SymKeyEncryptedSessionKey, len.try_into()?);

        Ok(SymKeyEncryptedSessionKey::V6 {
            packet_header,
            sym_algorithm,
            s2k,
            aead,
            encrypted_key: encrypted_key.into(),
        })
    }
}

fn parse_v4<B: BufRead>(
    packet_header: PacketHeader,
    mut i: B,
) -> Result<SymKeyEncryptedSessionKey> {
    let sym_alg = i.read_u8().map(SymmetricKeyAlgorithm::from)?;
    let s2k = StringToKey::try_from_reader(&mut i)?;

    Ok(SymKeyEncryptedSessionKey::V4 {
        packet_header,
        sym_algorithm: sym_alg,
        s2k,
        encrypted_key: i.rest()?.freeze(),
    })
}

fn parse_v5<B: BufRead>(
    packet_header: PacketHeader,
    mut i: B,
) -> Result<SymKeyEncryptedSessionKey> {
    // A version 5 Symmetric-Key Encrypted Session Key packet consists of:
    // A one-octet version number with value 5. (parsed before this fn is called)

    // A one-octet cipher algorithm.
    let sym_alg = i.read_u8().map(SymmetricKeyAlgorithm::from)?;

    // A one-octet encryption mode number which MUST be 2 to indicate OCB.
    let mode = i.read_u8()?;

    // we only support OCB mode (it's unclear if 1 (EAX) was ever produced)
    ensure_eq!(mode, 2, "Unsupported mode {}", mode);
    let aead = AeadAlgorithm::Ocb;

    // A string-to-key (S2K) specifier, length as defined above.
    let s2k = StringToKey::try_from_reader(&mut i)?;

    // A starting initialization vector of size specified by the mode.
    let Some(iv_size) = aead.iv_size() else {
        bail!("Unsupported AEAD mode {:?}", aead);
    };
    let iv = i.take_bytes(iv_size)?;

    // An authentication tag for the encryption mode.
    let aead_tag_size = aead.tag_size().unwrap_or_default();

    // The encrypted session key itself, which is decrypted with the string-to-key object using
    // the given cipher and encryption mode.
    let esk = i.take_bytes(sym_alg.key_size() + aead_tag_size)?;

    if esk.len() < aead_tag_size {
        return Err(InvalidInputSnafu.build());
    }

    let aead = match aead {
        AeadAlgorithm::Eax => AeadProps::Eax {
            iv: iv.as_ref().try_into().expect("checked"),
        },
        AeadAlgorithm::Ocb => AeadProps::Ocb {
            iv: iv.as_ref().try_into().expect("checked"),
        },
        AeadAlgorithm::Gcm => AeadProps::Gcm {
            iv: iv.as_ref().try_into().expect("checked"),
        },
        _ => unsupported_err!("aead algorithm for v5: {:?}", aead),
    };

    Ok(SymKeyEncryptedSessionKey::V5 {
        packet_header,
        sym_algorithm: sym_alg,
        aead,
        s2k,
        encrypted_key: esk.freeze(),
    })
}

fn parse_v6<B: BufRead>(
    packet_header: PacketHeader,
    mut i: B,
) -> Result<SymKeyEncryptedSessionKey> {
    // The count octet counts the five fields before the encrypted key: the three
    // algorithm and length octets, the S2K specifier and the nonce.
    let count = i.read_u8()?;
    let mut fields = i.read_take(count.into());
    let sym_alg = fields.read_u8().map(SymmetricKeyAlgorithm::from)?;
    let aead = fields.read_u8().map(AeadAlgorithm::from)?;
    let s2k_len = fields.read_u8()?;
    let mut s2k_data = fields.read_take(s2k_len.into());
    let s2k = StringToKey::try_from_reader(&mut s2k_data)?;
    // The S2K length octet counts the specifier; bytes left in that window are refused.
    ensure!(
        !s2k_data.has_remaining()?,
        "invalid v6 SKESK: S2K length octet {} exceeds the S2K specifier",
        s2k_len
    );

    let Some(iv_size) = aead.iv_size() else {
        bail!("Unsupported AEAD mode {:?}", aead);
    };
    let iv = fields.take_bytes(iv_size)?;
    // Bytes left in the window mean the count octet is too large.
    ensure!(
        !fields.has_remaining()?,
        "invalid v6 SKESK: field count octet {} exceeds the fields",
        count
    );
    let aead_tag_size = aead.tag_size().unwrap_or_default();
    let esk = i.rest()?;
    if esk.len() < aead_tag_size {
        return Err(InvalidInputSnafu.build());
    }

    let aead = match aead {
        AeadAlgorithm::Eax => AeadProps::Eax {
            iv: iv.as_ref().try_into().expect("checked"),
        },
        AeadAlgorithm::Ocb => AeadProps::Ocb {
            iv: iv.as_ref().try_into().expect("checked"),
        },
        AeadAlgorithm::Gcm => AeadProps::Gcm {
            iv: iv.as_ref().try_into().expect("checked"),
        },
        _ => unsupported_err!("aead algorithm for v6: {:?}", aead),
    };

    Ok(SymKeyEncryptedSessionKey::V6 {
        packet_header,
        sym_algorithm: sym_alg,
        aead,
        s2k,
        encrypted_key: esk.freeze(),
    })
}

impl Serialize for SymKeyEncryptedSessionKey {
    fn to_writer<W: io::Write>(&self, writer: &mut W) -> Result<()> {
        match &self {
            SymKeyEncryptedSessionKey::V4 {
                packet_header: _,
                sym_algorithm,
                s2k,
                encrypted_key,
            } => {
                writer.write_u8(0x04)?;
                writer.write_u8((*sym_algorithm).into())?;
                s2k.to_writer(writer)?;
                writer.write_all(encrypted_key)?;
            }
            SymKeyEncryptedSessionKey::V5 {
                packet_header: _,
                sym_algorithm,
                s2k,
                aead,
                encrypted_key,
            } => {
                writer.write_u8(0x05)?;

                writer.write_u8((*sym_algorithm).into())?;
                writer.write_u8(AeadAlgorithm::from(aead).into())?;

                s2k.to_writer(writer)?;

                writer.write_all(aead.iv())?;
                writer.write_all(encrypted_key)?;
            }
            SymKeyEncryptedSessionKey::V6 {
                packet_header: _,
                sym_algorithm,
                s2k,
                aead,
                encrypted_key,
            } => {
                writer.write_u8(0x06)?;

                let s2k_len = s2k.write_len();
                let first_len = 1 + 1 + 1 + s2k_len + aead.iv().len();

                // length
                writer.write_u8(first_len.try_into()?)?;

                writer.write_u8((*sym_algorithm).into())?;
                writer.write_u8(AeadAlgorithm::from(aead).into())?;
                writer.write_u8(s2k_len.try_into()?)?;
                s2k.to_writer(writer)?;
                writer.write_all(aead.iv())?;

                writer.write_all(encrypted_key)?;
            }
            SymKeyEncryptedSessionKey::Other {
                packet_header: _,
                version,
                data,
            } => {
                writer.write_u8(*version)?;
                writer.write_all(data)?;
            }
        }
        Ok(())
    }

    fn write_len(&self) -> usize {
        let mut sum = 0;
        match self {
            SymKeyEncryptedSessionKey::V4 {
                s2k, encrypted_key, ..
            } => {
                sum += 1 + 1;
                sum += s2k.write_len();
                sum += encrypted_key.len();
            }
            SymKeyEncryptedSessionKey::V5 {
                s2k,
                aead,
                encrypted_key,
                ..
            } => {
                sum += 1; // version
                sum += 1 + 1; // sym, aead

                sum += s2k.write_len();

                sum += aead.iv().len();
                sum += encrypted_key.len();
            }
            SymKeyEncryptedSessionKey::V6 {
                s2k,
                aead,
                encrypted_key,
                ..
            } => {
                sum += 1;
                sum += 1 + 1;

                sum += s2k.write_len();
                sum += 1;
                sum += aead.iv().len();

                sum += 1;
                sum += encrypted_key.len();
            }
            SymKeyEncryptedSessionKey::Other { data, .. } => {
                sum += 1;
                sum += data.len();
            }
        }
        sum
    }
}

impl PacketTrait for SymKeyEncryptedSessionKey {
    fn packet_header(&self) -> &PacketHeader {
        match self {
            SymKeyEncryptedSessionKey::V4 { packet_header, .. } => packet_header,
            SymKeyEncryptedSessionKey::V5 { packet_header, .. } => packet_header,
            SymKeyEncryptedSessionKey::V6 { packet_header, .. } => packet_header,
            SymKeyEncryptedSessionKey::Other { packet_header, .. } => packet_header,
        }
    }
}

#[cfg(test)]
mod tests {
    use rand::{SeedableRng, rngs::ChaCha8Rng};

    use super::*;
    use crate::crypto::hash::HashAlgorithm;

    fn non_weak_hash_alg_gen() -> impl Strategy<Value = HashAlgorithm> {
        use HashAlgorithm::*;
        prop_oneof![
            Just(Sha256),
            Just(Sha384),
            Just(Sha512),
            Just(Sha224),
            Just(Sha3_256),
            Just(Sha3_512),
        ]
    }

    prop_compose! {
        fn s2k_salted_gen()(hash_alg in non_weak_hash_alg_gen(), salt in any::<[u8; 8]>()) -> StringToKey {
            StringToKey::Salted {
                hash_alg,
                salt,
            }
        }
    }

    prop_compose! {
        fn s2k_iterated_salted_gen()(hash_alg in non_weak_hash_alg_gen(), salt in any::<[u8; 8]>(), count in 1u8..10) -> StringToKey {
            StringToKey::IteratedAndSalted {
                hash_alg,
                salt,
                count,
            }
        }
    }

    prop_compose! {
        fn s2k_argon2_gen()(salt in any::<[u8; 16]>(), t in 1u8..3, p in 1u8..3) -> StringToKey {
            StringToKey::Argon2 {
                salt,
                t,
                p,
                m_enc: 8,
            }
        }
    }

    fn s2k_with_salt_gen() -> impl Strategy<Value = StringToKey> {
        prop_oneof![
            s2k_salted_gen(),
            s2k_iterated_salted_gen(),
            s2k_argon2_gen(),
        ]
    }

    fn supported_aead_gen() -> impl Strategy<Value = AeadAlgorithm> {
        prop_oneof![
            Just(AeadAlgorithm::Ocb),
            Just(AeadAlgorithm::Eax),
            Just(AeadAlgorithm::Gcm),
        ]
    }

    fn supported_sym_alg_gen() -> impl Strategy<Value = SymmetricKeyAlgorithm> {
        prop_oneof![
            Just(SymmetricKeyAlgorithm::AES128),
            Just(SymmetricKeyAlgorithm::AES192),
            Just(SymmetricKeyAlgorithm::AES256),
        ]
    }

    prop_compose! {
        fn v4_gen()(
            pw in any::<String>(),
            session_key in any::<Vec<u8>>(),
            sym_alg in supported_sym_alg_gen(),
            s2k in s2k_with_salt_gen()
        ) -> SymKeyEncryptedSessionKey {
            SymKeyEncryptedSessionKey::encrypt_v4(&pw.into(), &session_key.into(), s2k, sym_alg)
            .unwrap()
        }
    }

    prop_compose! {
        fn v6_gen()(
            pw in any::<String>(),
            session_key in any::<Vec<u8>>(),
            sym_alg in supported_sym_alg_gen(),
            aead in supported_aead_gen(),
            s2k in s2k_with_salt_gen()
        ) -> SymKeyEncryptedSessionKey {
            let mut rng = ChaCha8Rng::seed_from_u64(0);
            SymKeyEncryptedSessionKey::encrypt_v6(
                &mut rng,
                &pw.into(),
                &session_key.into(),
                s2k,
                sym_alg,
                aead,
            )
            .unwrap()
        }
    }

    impl Arbitrary for SymKeyEncryptedSessionKey {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            prop_oneof![v4_gen(), v6_gen(),].boxed()
        }
    }

    fn v6_fixture() -> (SymKeyEncryptedSessionKey, Vec<u8>) {
        let mut rng = ChaCha8Rng::seed_from_u64(0);
        let s2k = StringToKey::Salted {
            hash_alg: HashAlgorithm::Sha256,
            salt: [7; 8],
        };
        let packet = SymKeyEncryptedSessionKey::encrypt_v6(
            &mut rng,
            &"password".into(),
            &[9u8; 32].to_vec().into(),
            s2k,
            SymmetricKeyAlgorithm::AES256,
            AeadAlgorithm::Ocb,
        )
        .unwrap();
        let mut buf = Vec::new();
        packet.to_writer(&mut buf).unwrap();
        (packet, buf)
    }

    #[test]
    fn v6_accepts_correct_length_octets() {
        let (packet, buf) = v6_fixture();
        // version, count, sym alg, aead, s2k len
        assert_eq!(buf[..5], [6, 0x1C, 9, 2, 0x0A]);
        let parsed =
            SymKeyEncryptedSessionKey::try_from_reader(*packet.packet_header(), &mut &buf[..])
                .unwrap();
        assert_eq!(packet, parsed);
    }

    const COUNT_ERR: &str = "field count octet";
    const S2K_ERR: &str = "S2K length octet";
    const EOF_ERR: &str = "no more data available";

    fn parse_err(packet: &SymKeyEncryptedSessionKey, bytes: &[u8]) -> String {
        SymKeyEncryptedSessionKey::try_from_reader(*packet.packet_header(), &mut &bytes[..])
            .expect_err("packet was accepted")
            .to_string()
    }

    #[test]
    fn v6_rejects_wrong_count_octet() {
        let (packet, buf) = v6_fixture();
        // Too large: bytes are left in the count window after the nonce.
        for bad in [0x1Du8, 0xFF] {
            let mut bytes = buf.clone();
            bytes[1] = bad;
            let err = parse_err(&packet, &bytes);
            assert!(err.contains(COUNT_ERR), "count octet {bad:#x}: {err}");
        }
        // Too small: a field read runs out of data inside the window.
        for bad in [0u8, 0x1B] {
            let mut bytes = buf.clone();
            bytes[1] = bad;
            let err = parse_err(&packet, &bytes);
            assert!(err.contains(EOF_ERR), "count octet {bad:#x}: {err}");
        }
    }

    #[test]
    fn v6_rejects_wrong_s2k_length_octet() {
        let (packet, buf) = v6_fixture();
        let iv_size = AeadAlgorithm::from(buf[3]).iv_size().unwrap();
        // Larger values keep the count octet consistent so only the S2K check can fire.
        for bad in [0x0Bu8, 0x0C, 0x8A] {
            let mut bytes = buf.clone();
            bytes[4] = bad;
            bytes[1] = u8::try_from(3 + usize::from(bad) + iv_size).unwrap();
            let err = parse_err(&packet, &bytes);
            assert!(err.contains(S2K_ERR), "S2K length octet {bad:#x}: {err}");
        }
    }

    #[test]
    fn v6_short_s2k_length_octet_is_refused() {
        // Not new: the specifier read runs out of data, before the length checks.
        let (packet, buf) = v6_fixture();
        let iv_size = AeadAlgorithm::from(buf[3]).iv_size().unwrap();
        let mut bytes = buf.clone();
        bytes[4] = 0x09;
        bytes[1] = u8::try_from(3 + 9 + iv_size).unwrap();
        let err = parse_err(&packet, &bytes);
        assert!(!err.contains(COUNT_ERR) && !err.contains(S2K_ERR), "{err}");
    }

    proptest! {
        #[test]
        fn v6_wrong_count_octet(packet in v6_gen()) {
            let mut buf = Vec::new();
            packet.to_writer(&mut buf).unwrap();
            for bad in 0..=u8::MAX {
                if bad == buf[1] {
                    continue;
                }
                let mut bytes = buf.clone();
                bytes[1] = bad;
                // Too large is named by the count error, too small fails inside
                // the window; parse_err fails if either is accepted.
                let err = parse_err(&packet, &bytes);
                if bad > buf[1] {
                    prop_assert!(err.contains(COUNT_ERR), "count octet {bad:#x}: {err}");
                } else {
                    prop_assert!(err.contains(EOF_ERR), "count octet {bad:#x}: {err}");
                }
            }
        }

        #[test]
        fn v6_larger_s2k_length_octet(packet in v6_gen()) {
            let mut buf = Vec::new();
            packet.to_writer(&mut buf).unwrap();
            let iv_size = AeadAlgorithm::from(buf[3]).iv_size().unwrap();
            let real = usize::from(buf[4]);
            // The window stays inside the packet, so only leftover S2K bytes can be wrong.
            let room = buf.len() - 5 - real;
            let max = (usize::from(u8::MAX) - 3 - iv_size).min(real + room);
            for bad in real + 1..=max {
                let mut bytes = buf.clone();
                bytes[4] = u8::try_from(bad).unwrap();
                bytes[1] = u8::try_from(3 + bad + iv_size).unwrap();
                let err = parse_err(&packet, &bytes);
                prop_assert!(err.contains(S2K_ERR), "S2K length octet {bad:#x}: {err}");
            }
        }
    }

    proptest! {
        #[test]
        fn write_len(packet: SymKeyEncryptedSessionKey) {
            let mut buf = Vec::new();
            packet.to_writer(&mut buf).unwrap();
            assert_eq!(buf.len(), packet.write_len());
        }


        #[test]
        fn packet_roundtrip(packet: SymKeyEncryptedSessionKey) {
            let mut buf = Vec::new();
            packet.to_writer(&mut buf).unwrap();
            let new_packet = SymKeyEncryptedSessionKey::try_from_reader(*packet.packet_header(), &mut &buf[..]).unwrap();
            assert_eq!(packet, new_packet);
        }
    }
}
