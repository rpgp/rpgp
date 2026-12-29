use std::{io, io::Write};

use byteorder::WriteBytesExt;
use bytes::{Buf, Bytes, BytesMut};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    crypto::{checksum, hash::HashAlgorithm},
    errors::{InvalidInputSnafu, Result, bail, ensure, unsupported_err},
    ser::Serialize,
    types::*,
};

/// Secret key material, in a password-locked form.
///
/// The unlocked counterpart to this type is [`PlainSecretParams`].
#[derive(Clone, PartialEq, Eq, derive_more::Debug)]
pub struct EncryptedSecretParams {
    /// The encrypted data, including the checksum.
    #[debug("{}", hex::encode(data))]
    data: Bytes,
    /// S2k Params
    s2k_params: S2kParams,
}

// Fake impl, we don't need to zeroize, as everything is encrypted
impl ZeroizeOnDrop for EncryptedSecretParams {}

impl EncryptedSecretParams {
    pub fn new(data: Bytes, s2k_params: S2kParams) -> Self {
        assert_ne!(s2k_params, S2kParams::Unprotected, "invalid string to key");
        EncryptedSecretParams { data, s2k_params }
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn string_to_key_id(&self) -> u8 {
        (&self.s2k_params).into()
    }

    pub fn string_to_key_params(&self) -> &S2kParams {
        &self.s2k_params
    }

    pub fn checksum(&self) -> Vec<u8> {
        match self.s2k_params {
            S2kParams::Unprotected => unreachable!(),
            S2kParams::External { .. } => unreachable!(),
            S2kParams::Unknown { .. } => unreachable!(),
            S2kParams::LegacyCfb { .. }
            | S2kParams::Aead { .. }
            | S2kParams::MalleableCfb { .. } => {
                // 2 octets
                self.data
                    .last_chunk::<2>()
                    .map(|c| c.to_vec())
                    .unwrap_or_default()
            }
            S2kParams::Cfb { .. } => {
                // 20 octets SHA1
                self.data
                    .last_chunk::<20>()
                    .map(|c| c.to_vec())
                    .unwrap_or_default()
            }
        }
    }

    pub fn unlock(
        &self,
        pw: &Password,
        pub_key: &(impl KeyDetails + Serialize),
        secret_tag: Option<Tag>,
    ) -> Result<PlainSecretParams> {
        // Argon2 is only used with AEAD (S2K usage octet 253).
        //
        // An implementation MUST NOT create and MUST reject as malformed any secret key packet
        // where the S2K usage octet is not AEAD (253) and the S2K specifier type is Argon2.
        //
        // Ref: https://www.rfc-editor.org/rfc/rfc9580.html#section-3.7.2.1-10
        match &self.s2k_params {
            S2kParams::Cfb { s2k, .. } | S2kParams::MalleableCfb { s2k, .. } => {
                if matches!(s2k, StringToKey::Argon2 { .. }) {
                    bail!(
                        "S2k method Argon2 is only allowed in combination with usage mode 'AEAD'"
                    );
                }
            }
            _ => {}
        }

        // For Version 6 keys: Additionally refuse legacy s2k mechanisms.
        // Those should never be generated or used.
        if pub_key.version() == KeyVersion::V6 {
            match &self.s2k_params {
                S2kParams::Aead { s2k, .. } | S2kParams::Cfb { s2k, .. } => {
                    match s2k {
                        StringToKey::Argon2 { .. }
                        | StringToKey::IteratedAndSalted { .. }
                        | StringToKey::Salted { .. } => {
                            // we'll allow these, generally
                        }
                        _ => bail!("Version 6 keys may not use the weak S2k type {:?}", s2k),
                    }

                    // Implementations MUST NOT decrypt a secret using MD5, SHA-1, or RIPEMD-160
                    // as a hash function in an S2K KDF in a version 6 (or later) packet.
                    // (See https://www.rfc-editor.org/rfc/rfc9580.html#section-9.5-3)
                    ensure!(
                        !s2k.known_weak_hash_algo(),
                        "Weak hash algorithm in S2K not allowed for v6 {:?}",
                        s2k
                    )
                }
                _ => bail!("Version 6 keys may only be encrypted with S2k usage AEAD or CFB"),
            }
        }

        // We're willing to unlock.

        let alg = pub_key.algorithm();
        let params = pub_key.public_params();

        match &self.s2k_params {
            S2kParams::Unprotected => unreachable!(),
            S2kParams::External { .. } => unreachable!(),
            S2kParams::Unknown { .. } => unreachable!(),
            S2kParams::LegacyCfb { sym_alg, iv } => {
                let s2k = StringToKey::Simple {
                    hash_alg: HashAlgorithm::Md5,
                };

                let key = s2k.derive_key(&pw.read(), sym_alg.key_size())?;

                // Decryption
                let mut plaintext: Zeroizing<Vec<u8>> = self.data.to_vec().into();
                sym_alg.decrypt_with_iv_regular(key.as_ref(), iv, &mut plaintext)?;

                // Checksum
                if plaintext.len() < 2 {
                    return Err(InvalidInputSnafu.build());
                }

                PlainSecretParams::try_from_reader(
                    plaintext.reader(),
                    pub_key.version(),
                    alg,
                    params,
                )
            }
            S2kParams::Aead {
                sym_alg,
                aead_mode,
                s2k,
                nonce,
            } => {
                match s2k {
                    StringToKey::Argon2 { .. } | StringToKey::IteratedAndSalted { .. } => {
                        let Some(tag_size) = aead_mode.tag_size() else {
                            unsupported_err!("AEAD mode: {:?}", aead_mode);
                        };

                        if self.data.len() < tag_size {
                            return Err(InvalidInputSnafu.build());
                        }

                        // derive key
                        let derived = s2k.derive_key(&pw.read(), sym_alg.key_size())?;

                        let Some(secret_tag) = secret_tag else {
                            bail!("no secret_tag provided");
                        };

                        let (okm, ad) = s2k_usage_aead(
                            derived.as_ref(),
                            secret_tag,
                            pub_key,
                            *sym_alg,
                            *aead_mode,
                        )?;

                        // AEAD decrypt
                        let mut plaintext: BytesMut = self.data.clone().into();

                        // CAUTION: The decrypted plaintext gets zeroized *manually*, below!
                        // The control flow must not be able to branch away before that zeroize call!
                        // (E.g. error cases must not be raised before zeroize)
                        aead_mode.decrypt_in_place(sym_alg, &okm, nonce, &ad, &mut plaintext)?;

                        // Parse the decrypted key material
                        let params = PlainSecretParams::try_from_reader_no_checksum(
                            &plaintext[..],
                            pub_key.version(),
                            alg,
                            pub_key.public_params(),
                        );

                        // Manually zeroize the decrypted BytesMut data
                        plaintext.zeroize();

                        params
                    }

                    _ => bail!("S2K usage AEAD is not allowed with S2K type {:?}", s2k.id()),
                }
            }
            S2kParams::Cfb { sym_alg, s2k, iv } => {
                let key = s2k.derive_key(&pw.read(), sym_alg.key_size())?;

                // Decryption
                let mut plaintext: Zeroizing<Vec<u8>> = self.data.to_vec().into();
                sym_alg.decrypt_with_iv_regular(key.as_ref(), iv, &mut plaintext)?;

                // Checksum

                // Check SHA-1 hash if it is present.
                // See <https://www.rfc-editor.org/rfc/rfc9580.html#section-5.5.3-3.5.1> for details.
                if plaintext.len() < 20 {
                    return Err(InvalidInputSnafu.build());
                }

                let (plaintext, expected_sha1) =
                    plaintext.as_slice().split_at(self.data.len() - 20);
                let calculated_sha1 = checksum::calculate_sha1([plaintext])?;
                if expected_sha1 != calculated_sha1 {
                    return Err(InvalidInputSnafu.build());
                }
                PlainSecretParams::try_from_reader_no_checksum(
                    plaintext.reader(),
                    pub_key.version(),
                    alg,
                    params,
                )
            }
            S2kParams::MalleableCfb { sym_alg, s2k, iv } => {
                let key = s2k.derive_key(&pw.read(), sym_alg.key_size())?;

                // Decryption
                let mut plaintext: Zeroizing<Vec<u8>> = self.data.to_vec().into();
                sym_alg.decrypt_with_iv_regular(key.as_ref(), iv, &mut plaintext)?;
                if plaintext.len() < 2 {
                    return Err(InvalidInputSnafu.build());
                }

                PlainSecretParams::try_from_reader(
                    plaintext.reader(),
                    pub_key.version(),
                    alg,
                    params,
                )
            }
        }
    }

    pub(crate) fn to_writer<W: io::Write>(
        &self,
        writer: &mut W,
        version: KeyVersion,
    ) -> Result<()> {
        writer.write_u8((&self.s2k_params).into())?;

        let mut s2k_params = vec![];

        let mut s2k_writer = &mut s2k_params;

        match &self.s2k_params {
            S2kParams::Unprotected => {
                panic!("encrypted secret params should not have an unencrypted identifier")
            }
            S2kParams::External { name, hint } => {
                s2k_writer.write_u8(name.len() as u8)?;
                s2k_writer.write_all(name.as_bytes())?;
                hint.to_writer(&mut s2k_writer)?
            }
            S2kParams::Unknown { data, .. } => {
                s2k_writer.write_all(data)?;
            }
            S2kParams::LegacyCfb { iv, .. } => {
                s2k_writer.write_all(iv)?;
            }
            S2kParams::Aead {
                sym_alg,
                aead_mode,
                s2k,
                nonce,
            } => {
                s2k_writer.write_u8((*sym_alg).into())?;
                s2k_writer.write_u8((*aead_mode).into())?;

                if version == KeyVersion::V6 {
                    s2k_writer.write_u8(s2k.len()?)?; // length of S2K Specifier Type
                }
                s2k.to_writer(&mut s2k_writer)?;

                s2k_writer.write_all(nonce)?;
            }
            S2kParams::Cfb { sym_alg, s2k, iv } | S2kParams::MalleableCfb { sym_alg, s2k, iv } => {
                s2k_writer.write_u8((*sym_alg).into())?;

                if version == KeyVersion::V6 && matches!(self.s2k_params, S2kParams::Cfb { .. }) {
                    s2k_writer.write_u8(s2k.len()?)?; // length of S2K Specifier Type
                }

                s2k.to_writer(&mut s2k_writer)?;

                s2k_writer.write_all(iv)?;
            }
        }

        if self.s2k_params != S2kParams::Unprotected {
            if version == KeyVersion::V6 {
                let len = s2k_params.len();
                ensure!(len <= 255, "unexpected s2k_params length {}", len);

                writer.write_u8(len.try_into()?)?;
            }
            writer.write_all(&s2k_params)?;
        }

        writer.write_all(&self.data)?;

        Ok(())
    }

    pub(crate) fn write_len(&self, version: KeyVersion) -> usize {
        let mut sum = 1;
        match &self.s2k_params {
            S2kParams::Unprotected => {
                panic!("encrypted secret params should not have an unencrypted identifier")
            }
            S2kParams::External { name, hint } => {
                sum += 1 + name.len() + hint.write_len();
            }
            S2kParams::Unknown { data, .. } => {
                sum += data.len();
            }
            S2kParams::LegacyCfb { iv, .. } => {
                sum += iv.len();
            }
            S2kParams::Aead { s2k, nonce, .. } => {
                sum += 1 + 1;

                if version == KeyVersion::V6 {
                    sum += 1;
                }
                sum += s2k.write_len();
                sum += nonce.len();
            }
            S2kParams::Cfb { s2k, iv, .. } | S2kParams::MalleableCfb { s2k, iv, .. } => {
                sum += 1;
                if version == KeyVersion::V6 && matches!(self.s2k_params, S2kParams::Cfb { .. }) {
                    sum += 1;
                }

                sum += s2k.write_len();
                sum += iv.len();
            }
        }

        if self.s2k_params != S2kParams::Unprotected && version == KeyVersion::V6 {
            sum += 1;
        }

        sum += self.data.len();
        sum
    }
}
