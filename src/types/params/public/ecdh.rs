use std::io::{self, BufRead};

use bp256::BrainpoolP256r1;
use bp384::BrainpoolP384r1;
use byteorder::WriteBytesExt;
use bytes::Bytes;

use crate::{
    crypto::{
        ecc_curve::{ECCCurve, ecc_curve_from_oid},
        hash::HashAlgorithm,
        sym::SymmetricKeyAlgorithm,
    },
    errors::{Result, bail, ensure_eq, format_err, unsupported_err},
    parsing_reader::BufReadParsing,
    ser::Serialize,
    types::{KeyVersion, Mpi},
};

/// ECDH KDF type
///
/// See <https://datatracker.ietf.org/doc/html/draft-wussler-openpgp-forwarding#name-iana-considerations>
#[derive(Debug, PartialEq, Eq, Copy, Clone, Hash)]
#[repr(u8)]
#[cfg_attr(test, derive(proptest_derive::Arbitrary))]
pub enum EcdhKdfType {
    /// 0x01: "Native fingerprint KDF"
    Native,

    /// 0xFF: "Replaced fingerprint KDF"
    #[cfg(feature = "draft-wussler-openpgp-forwarding")]
    Replaced {
        /// "Forwardee key" fingerprint, see
        /// <https://www.ietf.org/archive/id/draft-wussler-openpgp-forwarding-00.html#name-generating-the-forwardee-ke>
        replacement_fingerprint: [u8; 20],
    },
}

impl From<EcdhKdfType> for u8 {
    fn from(value: EcdhKdfType) -> Self {
        match value {
            EcdhKdfType::Native => 0x01,
            #[cfg(feature = "draft-wussler-openpgp-forwarding")]
            EcdhKdfType::Replaced { .. } => 0xff,
        }
    }
}

impl EcdhKdfType {
    /// Length the KDF parameter block, in bytes
    const fn param_len(&self) -> u8 {
        match self {
            Self::Native => 0x03,
            #[cfg(feature = "draft-wussler-openpgp-forwarding")]
            Self::Replaced { .. } => 0x17,
        }
    }
}

/// Raw ECDH public key material
#[derive(derive_more::Debug, PartialEq, Eq, Clone)]
#[cfg_attr(test, derive(proptest_derive::Arbitrary))]
pub struct EcdhPublicParams {
    pub curve_params: EcdhPublicParamsCurve,
    pub hash: HashAlgorithm,
    pub alg_sym: SymmetricKeyAlgorithm,
    pub ecdh_kdf_type: EcdhKdfType,
}

#[derive(derive_more::Debug, PartialEq, Eq, Clone)]
#[cfg_attr(test, derive(proptest_derive::Arbitrary))]
pub enum EcdhPublicParamsCurve {
    /// ECDH public parameters for a curve that we know uses Mpi representation
    Curve25519Legacy {
        #[cfg_attr(test, proptest(strategy = "tests::ecdh_curve25519_gen()"))]
        p: x25519_dalek::PublicKey,
    },
    P256 {
        #[cfg_attr(test, proptest(strategy = "tests::ecdh_p256_gen()"))]
        p: elliptic_curve::PublicKey<p256::NistP256>,
    },
    P384 {
        #[cfg_attr(test, proptest(strategy = "tests::ecdh_p384_gen()"))]
        p: elliptic_curve::PublicKey<p384::NistP384>,
    },
    P521 {
        #[cfg_attr(test, proptest(strategy = "tests::ecdh_p521_gen()"))]
        p: elliptic_curve::PublicKey<p521::NistP521>,
    },
    Brainpool256 {
        #[cfg_attr(test, proptest(strategy = "tests::bp256_pub_gen()"))]
        p: elliptic_curve::PublicKey<BrainpoolP256r1>,
    },
    Brainpool384 {
        #[cfg_attr(test, proptest(strategy = "tests::bp384_pub_gen()"))]
        p: elliptic_curve::PublicKey<BrainpoolP384r1>,
    },
    #[cfg_attr(test, proptest(skip))]
    Brainpool512 { p: Mpi },

    /// Public parameters for a curve that we don't know about (which might not use Mpi representation).
    #[cfg_attr(test, proptest(skip))]
    Unsupported {
        curve: ECCCurve,
        #[debug("{}", hex::encode(opaque))]
        opaque: Bytes,
    },
}

impl EcdhPublicParamsCurve {
    /// Get the `ECCCurve` that this key is based on
    pub fn curve(&self) -> ECCCurve {
        match &self {
            EcdhPublicParamsCurve::Curve25519Legacy { .. } => ECCCurve::Curve25519Legacy,
            EcdhPublicParamsCurve::P256 { .. } => ECCCurve::P256,
            EcdhPublicParamsCurve::P384 { .. } => ECCCurve::P384,
            EcdhPublicParamsCurve::P521 { .. } => ECCCurve::P521,
            EcdhPublicParamsCurve::Brainpool256 { .. } => ECCCurve::BrainpoolP256r1,
            EcdhPublicParamsCurve::Brainpool384 { .. } => ECCCurve::BrainpoolP384r1,
            EcdhPublicParamsCurve::Brainpool512 { .. } => ECCCurve::BrainpoolP512r1,
            EcdhPublicParamsCurve::Unsupported { curve, .. } => curve.clone(),
        }
    }

    pub fn write_len(&self) -> usize {
        let mut sum = 1 + self.curve().oid().len(); // oid len + oid

        match self {
            EcdhPublicParamsCurve::Curve25519Legacy { p, .. } => {
                let mut mpi = Vec::with_capacity(33);
                mpi.push(0x40);
                mpi.extend_from_slice(p.as_bytes());
                let mpi = Mpi::from_slice(&mpi);
                sum += mpi.write_len();
            }
            EcdhPublicParamsCurve::P256 { p, .. } => {
                let p = Mpi::from_slice(p.to_sec1_bytes().as_ref());
                sum += p.write_len();
            }
            EcdhPublicParamsCurve::P384 { p, .. } => {
                let p = Mpi::from_slice(p.to_sec1_bytes().as_ref());
                sum += p.write_len();
            }
            EcdhPublicParamsCurve::P521 { p, .. } => {
                let p = Mpi::from_slice(p.to_sec1_bytes().as_ref());
                sum += p.write_len();
            }
            EcdhPublicParamsCurve::Brainpool256 { p, .. } => {
                let p = Mpi::from_slice(p.to_sec1_bytes().as_ref());
                sum += p.write_len();
            }
            EcdhPublicParamsCurve::Brainpool384 { p, .. } => {
                let p = Mpi::from_slice(p.to_sec1_bytes().as_ref());
                sum += p.write_len();
            }
            EcdhPublicParamsCurve::Brainpool512 { p, .. } => {
                sum += p.write_len();
            }
            EcdhPublicParamsCurve::Unsupported { opaque, .. } => {
                sum += opaque.len();
            }
        };

        sum
    }
}

impl Serialize for EcdhPublicParams {
    fn to_writer<W: io::Write>(&self, writer: &mut W) -> Result<()> {
        let oid = self.curve_params.curve().oid();
        writer.write_u8(oid.len().try_into()?)?;
        writer.write_all(&oid)?;

        match &self.curve_params {
            EcdhPublicParamsCurve::Curve25519Legacy { p } => {
                let mut mpi = Vec::with_capacity(33);
                mpi.push(0x40);
                mpi.extend_from_slice(p.as_bytes());
                let mpi = Mpi::from_slice(&mpi);
                mpi.to_writer(writer)?;
            }
            EcdhPublicParamsCurve::P256 { p } => {
                let p = Mpi::from_slice(p.to_sec1_bytes().as_ref());
                p.to_writer(writer)?;
            }
            EcdhPublicParamsCurve::P384 { p } => {
                let p = Mpi::from_slice(p.to_sec1_bytes().as_ref());
                p.to_writer(writer)?;
            }
            EcdhPublicParamsCurve::P521 { p } => {
                let p = Mpi::from_slice(p.to_sec1_bytes().as_ref());
                p.to_writer(writer)?;
            }
            EcdhPublicParamsCurve::Brainpool256 { p } => {
                let p = Mpi::from_slice(p.to_sec1_bytes().as_ref());
                p.to_writer(writer)?;
            }
            EcdhPublicParamsCurve::Brainpool384 { p } => {
                let p = Mpi::from_slice(p.to_sec1_bytes().as_ref());
                p.to_writer(writer)?;
            }
            EcdhPublicParamsCurve::Brainpool512 { p } => {
                p.to_writer(writer)?;
            }
            EcdhPublicParamsCurve::Unsupported { opaque, .. } => {
                writer.write_all(opaque.as_ref())?;
            }
        }

        writer.write_u8(self.ecdh_kdf_type.param_len())?;
        writer.write_u8(self.ecdh_kdf_type.into())?;

        writer.write_u8(self.hash.into())?;
        writer.write_u8(self.alg_sym.into())?;

        #[cfg(feature = "draft-wussler-openpgp-forwarding")]
        if let EcdhKdfType::Replaced {
            replacement_fingerprint,
        } = self.ecdh_kdf_type
        {
            writer.write_all(&replacement_fingerprint[..])?; // 20 byte v4 fingerprint
        }

        Ok(())
    }

    fn write_len(&self) -> usize {
        let mut sum = self.curve_params.write_len();

        // https://www.ietf.org/archive/id/draft-wussler-openpgp-forwarding-00.html#name-generating-the-forwardee-ke
        #[cfg(feature = "draft-wussler-openpgp-forwarding")]
        if matches!(self.ecdh_kdf_type, EcdhKdfType::Replaced { .. }) {
            sum += 20
        }

        // fields and tags
        sum += 1 + 1 + 1 + 1;

        sum
    }
}

impl EcdhPublicParams {
    /// Is this key based on a curve that we know how to parse?
    ///
    /// Unsupported curves are modeled as [`Self::Unsupported`].
    /// Key packets that use such curves are handled as opaque blobs.
    pub fn is_supported(&self) -> bool {
        !matches!(self.curve_params, EcdhPublicParamsCurve::Unsupported { .. })
    }

    /// Ref: <https://www.rfc-editor.org/rfc/rfc9580.html#name-algorithm-specific-part-for-ecd>
    pub fn try_from_reader<B: BufRead>(
        mut i: B,
        _len: Option<usize>,
        version: KeyVersion,
    ) -> Result<Self> {
        let read_mpi: fn(&mut B) -> Result<Mpi> = if version < KeyVersion::V6 {
            |i| Mpi::try_from_reader(i)
        } else {
            |i| Mpi::try_from_reader_strict(i)
        };

        // a one-octet size of the following field
        // octets representing a curve OID
        let curve_len = i.read_u8()?;
        let curve_raw = i.take_bytes(curve_len.into())?;
        let curve = ecc_curve_from_oid(&curve_raw).ok_or_else(|| format_err!("invalid curve"))?;

        match curve {
            ECCCurve::Curve25519Legacy
            | ECCCurve::P256
            | ECCCurve::P384
            | ECCCurve::P521
            | ECCCurve::BrainpoolP256r1
            | ECCCurve::BrainpoolP384r1
            | ECCCurve::BrainpoolP512r1
            | ECCCurve::Unknown(_) => {
                // MPI of an EC point representing a public key
                let p = read_mpi(&mut i)?;

                // a one-octet size of the following fields
                let len_param = i.read_u8()?;

                // a one-octet value for the "KDF type".
                // defaults to 0x01, as per RFC 9580.
                // 0xff is used for "forwardee keys", see
                // <https://datatracker.ietf.org/doc/html/draft-wussler-openpgp-forwarding#name-generating-the-forwardee-ke>
                let kdf_type = i.read_u8()?;

                // a one-octet hash function ID used with a KDF
                let hash = i.read_u8().map(HashAlgorithm::from)?;

                // a one-octet algorithm ID for the symmetric algorithm used to wrap
                // the symmetric key used for the message encryption
                let alg_sym = i.read_u8().map(SymmetricKeyAlgorithm::from)?;

                let ecdh_kdf_type = match kdf_type {
                    0x01 => EcdhKdfType::Native,

                    #[cfg(feature = "draft-wussler-openpgp-forwarding")]
                    0xff => EcdhKdfType::Replaced {
                        replacement_fingerprint: i.read_arr()?,
                    },

                    typ => bail!("unexpected ECDH KDF type {}", typ),
                };

                // now we can sanity-check len_param against ecdh_kdf_type
                ensure_eq!(
                    len_param,
                    ecdh_kdf_type.param_len(),
                    "unexpected length {} for kdf type {}",
                    len_param,
                    kdf_type
                );

                let params = Self::try_from_mpi(p, curve, hash, alg_sym, ecdh_kdf_type)?;
                Ok(params)
            }
            ECCCurve::Ed25519Legacy | ECCCurve::Secp256k1 => {
                bail!("Unsupported curve {:?}", curve)
            }
        }
    }

    fn try_from_mpi(
        p: Mpi,
        curve: ECCCurve,
        hash: HashAlgorithm,
        alg_sym: SymmetricKeyAlgorithm,
        ecdh_kdf_type: EcdhKdfType,
    ) -> Result<Self> {
        // Require uncompressed SEC1 points for NistP and Brainpool
        // <https://www.rfc-editor.org/info/rfc9580/#name-ec-point-wire-formats>
        if matches!(
            curve,
            ECCCurve::P256
                | ECCCurve::P384
                | ECCCurve::P521
                | ECCCurve::BrainpoolP256r1
                | ECCCurve::BrainpoolP384r1
                | ECCCurve::BrainpoolP512r1
        ) {
            let tag = p.as_ref().first();
            if tag != Some(&0x04) {
                unsupported_err!(
                    "ECDH Curve MPI ({:?}) uses unsupported SEC1 tag {:02x?}",
                    curve,
                    tag
                );
            }
        }

        let curve_params = match curve {
            ECCCurve::Curve25519Legacy => {
                ensure_eq!(p.len(), 33, "invalid public key length");
                // public part of the ephemeral key (removes 0x40 prefix)
                let Some(public_key) = p.as_ref().get(1..) else {
                    bail!("invalid public key length");
                };

                // create montgomery point
                let mut public_key_arr = [0u8; 32];
                public_key_arr[..].copy_from_slice(public_key);

                let p = x25519_dalek::PublicKey::from(public_key_arr);
                EcdhPublicParamsCurve::Curve25519Legacy { p }
            }
            ECCCurve::P256 => {
                let p = p256::PublicKey::from_sec1_bytes(p.as_ref())?;
                EcdhPublicParamsCurve::P256 { p }
            }
            ECCCurve::P384 => {
                let p = p384::PublicKey::from_sec1_bytes(p.as_ref())?;
                EcdhPublicParamsCurve::P384 { p }
            }
            ECCCurve::P521 => {
                let p = p521::PublicKey::from_sec1_bytes(p.as_ref())?;
                EcdhPublicParamsCurve::P521 { p }
            }
            ECCCurve::BrainpoolP256r1 => {
                let p = elliptic_curve::PublicKey::from_sec1_bytes(p.as_ref())?;
                EcdhPublicParamsCurve::Brainpool256 { p }
            }
            ECCCurve::BrainpoolP384r1 => {
                let p = elliptic_curve::PublicKey::from_sec1_bytes(p.as_ref())?;
                EcdhPublicParamsCurve::Brainpool384 { p }
            }
            ECCCurve::BrainpoolP512r1 => EcdhPublicParamsCurve::Brainpool512 { p },
            curve => {
                let opaque = Bytes::from(p.to_bytes()?);
                EcdhPublicParamsCurve::Unsupported { curve, opaque }
            }
        };

        Ok(EcdhPublicParams {
            curve_params,
            hash,
            alg_sym,
            ecdh_kdf_type,
        })
    }
}

#[cfg(test)]
pub(super) mod tests {
    use elliptic_curve::Generate;
    use proptest::prelude::*;
    use rand::{Rng, SeedableRng};

    use super::*;

    proptest::prop_compose! {
        pub fn ecdh_curve25519_gen()(seed: u64) -> x25519_dalek::PublicKey {
             let mut rng = rand::rngs::ChaCha8Rng::seed_from_u64(seed);
            let mut secret_key_bytes = [0u8; 32];
            rng.fill_bytes(&mut secret_key_bytes);

            let secret = x25519_dalek::StaticSecret::from(secret_key_bytes);
            x25519_dalek::PublicKey::from(&secret)
        }
    }

    proptest::prop_compose! {
        pub fn ecdh_p256_gen()(seed: u64) -> elliptic_curve::PublicKey<p256::NistP256> {
            let mut rng = rand::rngs::ChaCha8Rng::seed_from_u64(seed);
            elliptic_curve::SecretKey::<p256::NistP256>::generate_from_rng(&mut rng).public_key()
        }
    }

    proptest::prop_compose! {
        pub fn ecdh_p384_gen()(seed: u64) -> elliptic_curve::PublicKey<p384::NistP384> {
            let mut rng = rand::rngs::ChaCha8Rng::seed_from_u64(seed);
            elliptic_curve::SecretKey::<p384::NistP384>::generate_from_rng(&mut rng).public_key()
        }
    }

    proptest::prop_compose! {
        pub fn ecdh_p521_gen()(seed: u64) -> elliptic_curve::PublicKey<p521::NistP521> {
            let mut rng = rand::rngs::ChaCha8Rng::seed_from_u64(seed);
            elliptic_curve::SecretKey::<p521::NistP521>::generate_from_rng(&mut rng).public_key()
        }
    }

    proptest::prop_compose! {
        pub fn bp256_pub_gen()(seed: u64) -> elliptic_curve::PublicKey<BrainpoolP256r1>{
            let mut rng = rand::rngs::ChaCha8Rng::seed_from_u64(seed);
            bp256::r1::SecretKey::generate_from_rng(&mut rng).public_key()
        }
    }

    proptest::prop_compose! {
        pub fn bp384_pub_gen()(seed: u64) -> elliptic_curve::PublicKey<BrainpoolP384r1>{
            let mut rng = rand::rngs::ChaCha8Rng::seed_from_u64(seed);
            bp384::r1::SecretKey::generate_from_rng(&mut rng).public_key()
        }
    }
    proptest! {
        #[test]
        fn params_write_len(params: EcdhPublicParams) {
            let mut buf = Vec::new();
            params.to_writer(&mut buf)?;
            prop_assert_eq!(buf.len(), params.write_len());
        }

        #[test]
        fn params_roundtrip(params: EcdhPublicParams) {
            let mut buf = Vec::new();
            params.to_writer(&mut buf)?;
            let new_params = EcdhPublicParams::try_from_reader(&mut &buf[..], None, KeyVersion::V4)?;
            prop_assert_eq!(params, new_params);
        }
    }
}
