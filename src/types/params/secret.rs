use std::io::{self, BufRead};

use zeroize::ZeroizeOnDrop;

use crate::{
    crypto::{aead::AeadAlgorithm, public_key::PublicKeyAlgorithm, sym::SymmetricKeyAlgorithm},
    errors::{InvalidInputSnafu, Result, bail},
    parsing_reader::BufReadParsing,
    types::*,
};

/// Representation of the secret parameters in a key packet.
///
/// Can either contain a password-locked [`EncryptedSecretParams`] or an unprotected
/// [`PlainSecretParams`].
#[derive(Debug, Clone, PartialEq, Eq, ZeroizeOnDrop)]
#[allow(clippy::large_enum_variant)]
pub enum SecretParams {
    Plain(PlainSecretParams),
    Encrypted(EncryptedSecretParams),
}

impl SecretParams {
    /// `true`, if the secret key material is password-locked
    pub fn is_encrypted(&self) -> bool {
        match self {
            SecretParams::Plain(_) => false,
            SecretParams::Encrypted(_) => true,
        }
    }

    pub fn from_slice(
        data: &[u8],
        key_ver: KeyVersion,
        alg: PublicKeyAlgorithm,
        params: &PublicParams,
    ) -> Result<Self> {
        let params = parse_secret_fields(key_ver, alg, params, data)?;

        // Version 6 secret keys may only use "S2K Usage" 0, 253 or 254
        //
        // See: https://www.rfc-editor.org/rfc/rfc9580.html#section-3.7.2.1-8
        if key_ver == KeyVersion::V6 && ![0, 253, 254].contains(&params.string_to_key_id()) {
            bail!(
                "Illegal S2K Usage setting {} for a V6 key",
                params.string_to_key_id()
            )
        }

        Ok(params)
    }

    /// Checks if we should expect a SHA1 checksum in the encrypted part.
    pub fn has_sha1_checksum(&self) -> bool {
        self.string_to_key_id() == 254
    }

    pub fn string_to_key_id(&self) -> u8 {
        match self {
            SecretParams::Plain(k) => k.string_to_key_id(),
            SecretParams::Encrypted(k) => k.string_to_key_id(),
        }
    }

    pub fn checksum(&self) -> Vec<u8> {
        match self {
            SecretParams::Plain(k) => k.checksum_simple(),
            SecretParams::Encrypted(k) => k.checksum(),
        }
    }

    pub fn to_writer<W: io::Write>(&self, writer: &mut W, version: KeyVersion) -> Result<()> {
        match self {
            SecretParams::Plain(k) => {
                writer.write_all(&[k.string_to_key_id()])?;
                k.to_writer(writer, version)
            }
            SecretParams::Encrypted(k) => k.to_writer(writer, version),
        }
    }

    pub fn write_len(&self, version: KeyVersion) -> usize {
        match self {
            SecretParams::Plain(k) => {
                let mut sum = 1; // s2k usage unprotected
                sum += k.write_len(version);
                sum
            }
            SecretParams::Encrypted(k) => k.write_len(version),
        }
    }
}

/// Parse the S2K specifier of an encrypted secret key.
///
/// In a version 6 packet a 1-octet count of the size of the S2K specifier precedes it (only
/// present if the S2K usage octet was 253 or 254), and the specifier is read from exactly that
/// many octets. This bounds the private and unknown S2K types (such as GnuPG's type 101 stub),
/// whose own encoding has no length, so that the IV or nonce and the encrypted key material
/// after them are not taken as part of the specifier.
fn parse_s2k<B: BufRead>(key_ver: KeyVersion, mut i: B) -> Result<StringToKey> {
    if key_ver != KeyVersion::V6 {
        return StringToKey::try_from_reader(&mut i);
    }

    let len = i.read_u8()?;
    let field = i.take_bytes(len.into())?;
    let mut field = &field[..];
    let s2k = StringToKey::try_from_reader(&mut field)?;
    if !field.is_empty() {
        bail!(
            "String2Key length {} doesn't match for s2k type {:?}",
            len,
            s2k
        );
    }

    Ok(s2k)
}

/// Parse possibly encrypted private fields of a key.
fn parse_secret_fields<B: BufRead>(
    key_ver: KeyVersion,
    alg: PublicKeyAlgorithm,
    public_params: &PublicParams,
    mut i: B,
) -> Result<SecretParams> {
    // We've already consumed the public fields, and have arrived at the private key-specific
    // part of this secret key packet
    // (see https://www.rfc-editor.org/rfc/rfc9580.html#name-secret-key-packet-formats)

    let s2k_usage = i.read_u8().map(S2kUsage::from)?;

    // TODO: use s2k_len
    let _s2k_len = if key_ver == KeyVersion::V6 && s2k_usage != S2kUsage::Unprotected {
        // Only for a version 6 packet where the secret key material is encrypted (that is,
        // where the previous octet is not zero), a 1-octet scalar octet count of the
        // cumulative length of all the following conditionally included S2K parameter fields.
        let len = i.read_u8()?;
        if len == 0 {
            return Err(InvalidInputSnafu.build());
        }
        Some(len)
    } else {
        None
    };

    let enc_params = match s2k_usage {
        // 0 is no encryption
        S2kUsage::Unprotected => S2kParams::Unprotected,
        // symmetric key algorithm
        S2kUsage::LegacyCfb(sym_alg) => {
            let iv = i.take_bytes(sym_alg.block_size())?.freeze();
            S2kParams::LegacyCfb { sym_alg, iv }
        }
        S2kUsage::Aead => {
            let sym_alg = i.read_u8().map(SymmetricKeyAlgorithm::from)?;
            let aead_mode = i.read_u8().map(AeadAlgorithm::from)?;

            let s2k = parse_s2k(key_ver, &mut i)?;

            let Some(nonce_size) = aead_mode.nonce_size() else {
                bail!("Unsupported AEAD mode {:?}", aead_mode);
            };

            let nonce = i.take_bytes(nonce_size)?.freeze();

            S2kParams::Aead {
                sym_alg,
                aead_mode,
                s2k,
                nonce,
            }
        }
        // symmetric key + string-to-key
        S2kUsage::Cfb => {
            let sym_alg = i.read_u8().map(SymmetricKeyAlgorithm::from)?;

            let s2k = parse_s2k(key_ver, &mut i)?;

            let iv = i.take_bytes(sym_alg.block_size())?.freeze();
            S2kParams::Cfb { sym_alg, s2k, iv }
        }
        S2kUsage::MalleableCfb => {
            let sym_alg = i.read_u8().map(SymmetricKeyAlgorithm::from)?;
            let s2k = StringToKey::try_from_reader(&mut i)?;
            let iv = i.take_bytes(sym_alg.block_size())?.freeze();

            S2kParams::MalleableCfb { sym_alg, s2k, iv }
        }
    };

    match s2k_usage {
        S2kUsage::Unprotected => {
            let params = PlainSecretParams::try_from_reader(i, key_ver, alg, public_params)?;
            Ok(SecretParams::Plain(params))
        }
        _ => {
            let params = EncryptedSecretParams::new(i.rest()?.freeze(), enc_params);
            Ok(SecretParams::Encrypted(params))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ed25519_public() -> PublicParams {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
        PublicParams::Ed25519(Ed25519PublicParams { key })
    }

    fn parse_v6(secret_part: &[u8]) -> Result<SecretParams> {
        SecretParams::from_slice(
            secret_part,
            KeyVersion::V6,
            PublicKeyAlgorithm::Ed25519,
            &ed25519_public(),
        )
    }

    fn write_v6(params: &SecretParams) -> Vec<u8> {
        let mut out = Vec::new();
        params.to_writer(&mut out, KeyVersion::V6).unwrap();
        assert_eq!(out.len(), params.write_len(KeyVersion::V6));
        out
    }

    fn encrypted(params: &SecretParams) -> &EncryptedSecretParams {
        match params {
            SecretParams::Encrypted(enc) => enc,
            SecretParams::Plain(_) => panic!("expected encrypted secret params"),
        }
    }

    #[test]
    fn v6_gnu_dummy_stub_roundtrip() {
        // S2K usage 254, 8 octets of parameters: cipher 0, S2K length 6, the GnuPG
        // S2K 101 (hash octet 0, "GNU", mode 1: no secret); no IV, no key material.
        let stub = [0xFE, 8, 0, 6, 101, 0, b'G', b'N', b'U', 1];
        let params = parse_v6(&stub).unwrap();

        let enc = encrypted(&params);
        assert_eq!(
            enc.string_to_key_params(),
            &S2kParams::Cfb {
                sym_alg: SymmetricKeyAlgorithm::Plaintext,
                s2k: StringToKey::Private {
                    typ: 101,
                    unknown: (&[0, b'G', b'N', b'U', 1][..]).into(),
                },
                iv: Default::default(),
            }
        );
        assert!(enc.data().is_empty());

        assert_eq!(write_v6(&params), stub);
    }

    #[test]
    fn v6_private_s2k_is_bounded_by_its_length() {
        // S2K usage 254 with AES-128: the IV and the encrypted key material after the
        // private S2K are not part of it.
        let mut secret = vec![0xFE, 24, 7, 6, 101, 0, b'G', b'N', b'U', 2];
        secret.extend(1..=16u8); // IV
        secret.extend([0xAA, 0xBB, 0xCC]); // encrypted key material
        let params = parse_v6(&secret).unwrap();

        let enc = encrypted(&params);
        let S2kParams::Cfb { s2k, iv, .. } = enc.string_to_key_params() else {
            panic!("expected CFB");
        };
        assert_eq!(
            s2k,
            &StringToKey::Private {
                typ: 101,
                unknown: (&[0, b'G', b'N', b'U', 2][..]).into(),
            }
        );
        assert_eq!(&iv[..], &(1..=16u8).collect::<Vec<_>>()[..]);
        assert_eq!(enc.data(), &[0xAA, 0xBB, 0xCC]);

        assert_eq!(write_v6(&params), secret);
    }

    #[test]
    fn v6_aead_private_s2k_is_bounded_by_its_length() {
        // S2K usage 253 with AES-128 and OCB (15 octet nonce).
        let mut secret = vec![0xFD, 24, 7, 2, 6, 101, 0, b'G', b'N', b'U', 1];
        secret.extend(1..=15u8); // nonce
        secret.extend([0x11; 16]); // encrypted key material and tag
        let params = parse_v6(&secret).unwrap();

        let enc = encrypted(&params);
        let S2kParams::Aead { s2k, nonce, .. } = enc.string_to_key_params() else {
            panic!("expected AEAD");
        };
        assert!(matches!(s2k, StringToKey::Private { typ: 101, .. }));
        assert_eq!(nonce.len(), 15);
        assert_eq!(enc.data(), &[0x11; 16]);

        assert_eq!(write_v6(&params), secret);
    }

    #[test]
    fn v6_s2k_length_must_match_the_specifier() {
        // A simple S2K (2 octets) announced as 3 octets.
        let mut secret = vec![0xFE, 21, 7, 3, 0, 8, 0];
        secret.extend([0; 16]); // IV
        assert!(parse_v6(&secret).is_err());
    }
}
