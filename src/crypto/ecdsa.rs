use bytes::BytesMut;
use ecdsa::{EcdsaCurve, Signature, SigningKey, VerifyingKey};
use elliptic_curve::{
    AffinePoint, CurveArithmetic, FieldBytesSize, Generate, PrimeCurve,
    sec1::{FromSec1Point, ModulusSize, ToSec1Point},
};
use rand::CryptoRng;
use signature::hazmat::{PrehashSigner, PrehashVerifier};
use zeroize::ZeroizeOnDrop;

use crate::{
    crypto::{Signer, ecc_curve::ECCCurve, hash::HashAlgorithm},
    errors::{Error, Result, bail, ensure, unsupported_err},
    ser::Serialize,
    types::{EcdsaPublicParams, Mpi, SecretMpi, SignatureBytes},
};

#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop, derive_more::Debug)]
#[cfg_attr(test, derive(proptest_derive::Arbitrary))]
pub enum SecretKey {
    P256(
        #[debug("..")]
        #[cfg_attr(test, proptest(strategy = "tests::key_p256_gen()"))]
        p256::SecretKey,
    ),
    P384(
        #[debug("..")]
        #[cfg_attr(test, proptest(strategy = "tests::key_p384_gen()"))]
        p384::SecretKey,
    ),
    P521(
        #[debug("..")]
        #[cfg_attr(test, proptest(strategy = "tests::key_p521_gen()"))]
        p521::SecretKey,
    ),
    Secp256k1(
        #[debug("..")]
        #[cfg_attr(test, proptest(strategy = "tests::key_k256_gen()"))]
        k256::SecretKey,
    ),
    BrainpoolP256(
        #[debug("..")]
        #[cfg_attr(test, proptest(strategy = "tests::key_bp256_gen()"))]
        bp256::r1::SecretKey,
    ),
    BrainpoolP384(
        #[debug("..")]
        #[cfg_attr(test, proptest(strategy = "tests::key_bp384_gen()"))]
        bp384::r1::SecretKey,
    ),
    #[cfg_attr(test, proptest(skip))]
    Unsupported {
        #[zeroize(skip)]
        curve: ECCCurve,

        // The secret material as raw Mpi data (without Mpi length header)
        #[debug("{}", hex::encode(mpi_data))]
        mpi_data: BytesMut,
    },
}

impl TryFrom<&SecretKey> for EcdsaPublicParams {
    type Error = Error;

    fn try_from(value: &SecretKey) -> std::result::Result<Self, Self::Error> {
        match value {
            SecretKey::P256(p) => Ok(EcdsaPublicParams::P256 {
                key: p.public_key(),
            }),
            SecretKey::P384(p) => Ok(EcdsaPublicParams::P384 {
                key: p.public_key(),
            }),
            SecretKey::P521(p) => Ok(EcdsaPublicParams::P521 {
                key: p.public_key(),
            }),
            SecretKey::Secp256k1(p) => Ok(EcdsaPublicParams::Secp256k1 {
                key: p.public_key(),
            }),
            SecretKey::BrainpoolP256(p) => Ok(EcdsaPublicParams::BrainpoolP256 {
                key: p.public_key(),
            }),
            SecretKey::BrainpoolP384(p) => Ok(EcdsaPublicParams::BrainpoolP384 {
                key: p.public_key(),
            }),
            SecretKey::Unsupported { curve, .. } => {
                bail!("unsupported curve, cannot convert: {}", curve);
            }
        }
    }
}

impl SecretKey {
    /// Generate an ECDSA `SecretKey`.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R, curve: &ECCCurve) -> Result<Self> {
        match curve {
            ECCCurve::P256 => {
                let secret = p256::SecretKey::generate_from_rng(rng);
                Ok(SecretKey::P256(secret))
            }
            ECCCurve::P384 => {
                let secret = p384::SecretKey::generate_from_rng(rng);
                Ok(SecretKey::P384(secret))
            }
            ECCCurve::P521 => {
                let secret = p521::SecretKey::generate_from_rng(rng);
                Ok(SecretKey::P521(secret))
            }
            ECCCurve::Secp256k1 => {
                let secret = k256::SecretKey::generate_from_rng(rng);
                Ok(SecretKey::Secp256k1(secret))
            }
            ECCCurve::BrainpoolP256r1 => {
                let secret = bp256::r1::SecretKey::generate_from_rng(rng);
                Ok(SecretKey::BrainpoolP256(secret))
            }
            ECCCurve::BrainpoolP384r1 => {
                let secret = bp384::r1::SecretKey::generate_from_rng(rng);
                Ok(SecretKey::BrainpoolP384(secret))
            }
            _ => unsupported_err!("curve {:?} for ECDSA", curve),
        }
    }

    pub(crate) fn try_from_mpi(pub_params: &EcdsaPublicParams, d: SecretMpi) -> Result<Self> {
        match pub_params {
            EcdsaPublicParams::P256 { .. } => {
                let secret = p256::SecretKey::from_slice(d.as_ref())?;

                Ok(SecretKey::P256(secret))
            }
            EcdsaPublicParams::P384 { .. } => {
                let secret = p384::SecretKey::from_slice(d.as_ref())?;

                Ok(SecretKey::P384(secret))
            }
            EcdsaPublicParams::P521 { .. } => {
                let secret = p521::SecretKey::from_slice(d.as_ref())?;

                Ok(SecretKey::P521(secret))
            }
            EcdsaPublicParams::Secp256k1 { .. } => {
                let secret = k256::SecretKey::from_slice(d.as_ref())?;

                Ok(SecretKey::Secp256k1(secret))
            }
            EcdsaPublicParams::BrainpoolP256 { .. } => {
                let secret = bp256::r1::SecretKey::from_slice(d.as_ref())?;

                Ok(SecretKey::BrainpoolP256(secret))
            }
            EcdsaPublicParams::BrainpoolP384 { .. } => {
                let secret = bp384::r1::SecretKey::from_slice(d.as_ref())?;

                Ok(SecretKey::BrainpoolP384(secret))
            }
            EcdsaPublicParams::Unsupported { curve, .. } => {
                let mpi_data = BytesMut::from(d.as_ref());
                Ok(SecretKey::Unsupported {
                    curve: curve.clone(),
                    mpi_data,
                })
            }
        }
    }

    pub fn curve(&self) -> ECCCurve {
        match self {
            Self::P256 { .. } => ECCCurve::P256,
            Self::P384 { .. } => ECCCurve::P384,
            Self::P521 { .. } => ECCCurve::P521,
            Self::Secp256k1 { .. } => ECCCurve::Secp256k1,
            Self::BrainpoolP256 { .. } => ECCCurve::BrainpoolP256r1,
            Self::BrainpoolP384 { .. } => ECCCurve::BrainpoolP384r1,
            Self::Unsupported { curve, .. } => curve.clone(),
        }
    }

    pub(crate) fn field_size(&self) -> Option<usize> {
        match self {
            Self::P256 { .. } => Some(32),
            Self::P384 { .. } => Some(48),
            Self::P521 { .. } => Some(66),
            Self::Secp256k1 { .. } => Some(32),
            Self::BrainpoolP256 { .. } => Some(32),
            Self::BrainpoolP384 { .. } => Some(48),
            Self::Unsupported { .. } => None,
        }
    }

    fn to_mpi(&self) -> SecretMpi {
        match self {
            Self::P256(k) => SecretMpi::from_slice(k.to_bytes().as_ref()),
            Self::P384(k) => SecretMpi::from_slice(k.to_bytes().as_ref()),
            Self::P521(k) => SecretMpi::from_slice(k.to_bytes().as_ref()),
            Self::Secp256k1(k) => SecretMpi::from_slice(k.to_bytes().as_ref()),
            Self::BrainpoolP256(k) => SecretMpi::from_slice(k.to_bytes().as_ref()),
            Self::BrainpoolP384(k) => SecretMpi::from_slice(k.to_bytes().as_ref()),
            Self::Unsupported { mpi_data, .. } => SecretMpi::from_slice(mpi_data),
        }
    }

    /// Returns the secret material as raw bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::P256(k) => k.to_bytes().to_vec(),
            Self::P384(k) => k.to_bytes().to_vec(),
            Self::P521(k) => k.to_bytes().to_vec(),
            Self::Secp256k1(k) => k.to_bytes().to_vec(),
            Self::BrainpoolP256(k) => k.to_bytes().to_vec(),
            Self::BrainpoolP384(k) => k.to_bytes().to_vec(),
            Self::Unsupported { mpi_data, .. } => mpi_data.to_vec(),
        }
    }
}

impl Serialize for SecretKey {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> crate::errors::Result<()> {
        let x = self.to_mpi();
        x.to_writer(writer)
    }

    fn write_len(&self) -> usize {
        let x = self.to_mpi();
        x.write_len()
    }
}

fn ecdsa_sign<C>(secret_key: &elliptic_curve::SecretKey<C>, digest: &[u8]) -> Result<(Mpi, Mpi)>
where
    C: PrimeCurve + CurveArithmetic + EcdsaCurve,
    SigningKey<C>: PrehashSigner<Signature<C>>,
{
    let secret = SigningKey::from(secret_key);
    let signature = secret.sign_prehash(digest)?;
    let (r, s) = signature.split_bytes();
    Ok((Mpi::from_slice(&r), Mpi::from_slice(&s)))
}

impl Signer for SecretKey {
    fn sign(&self, hash: HashAlgorithm, digest: &[u8]) -> Result<SignatureBytes> {
        // We require that the signing key length is matched by the hash digest length,
        // see https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3.2-5

        // RFC 9580:
        // An ECDSA signature MUST use a hash algorithm with a digest size of at least the curve's "fsize" value [..]"
        // (See https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3.2-5)
        let min_hash_len = if matches!(self, SecretKey::P521(..)) {
            // "[..] except in the case of NIST P-521, for which at least a 512-bit hash algorithm MUST be used"
            64
        } else {
            let Some(field_size) = self.field_size() else {
                bail!("Unsupported ecdsa curve {:?}", self.curve())
            };

            field_size
        };

        ensure!(
            digest.len() >= min_hash_len,
            "Hash digest size ({:?}) must at least match key size ({:?})",
            hash,
            self
        );

        let (r, s) = match self {
            Self::P256(secret_key) => ecdsa_sign(secret_key, digest)?,
            Self::P384(secret_key) => ecdsa_sign(secret_key, digest)?,
            Self::P521(secret_key) => ecdsa_sign(secret_key, digest)?,
            Self::Secp256k1(secret_key) => ecdsa_sign(secret_key, digest)?,
            Self::BrainpoolP256(secret_key) => ecdsa_sign(secret_key, digest)?,
            Self::BrainpoolP384(secret_key) => ecdsa_sign(secret_key, digest)?,
            Self::Unsupported { curve, .. } => {
                unsupported_err!("curve {:?} for ECDSA", curve)
            }
        };

        Ok(SignatureBytes::Mpis(vec![r, s]))
    }
}

fn ecdsa_verify<const FLEN: usize, C>(
    key: &elliptic_curve::PublicKey<C>,
    hashed: &[u8],
    sig: &[Mpi],
) -> Result<()>
where
    C: CurveArithmetic + EcdsaCurve,
    FieldBytesSize<C>: ModulusSize,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
{
    let [r, s] = sig else {
        bail!("invalid signature: expected 2 values, got {}", sig.len());
    };
    let r = r.as_ref();
    let s = s.as_ref();
    ensure!(r.len() <= FLEN, "invalid R (len)");
    ensure!(s.len() <= FLEN, "invalid S (len)");
    // add padding if the values were encoded short
    let mut sig_bytes = vec![0u8; FLEN - r.len()];
    sig_bytes.extend_from_slice(r);
    sig_bytes.resize(2 * FLEN - s.len(), 0);
    sig_bytes.extend_from_slice(s);

    let sig = Signature::<C>::try_from(&sig_bytes[..])?;
    let pk = VerifyingKey::<C>::from_affine(key.as_affine().to_owned())?;

    pk.verify_prehash(hashed, &sig)?;

    Ok(())
}

/// Verify an ECDSA signature.
pub fn verify(
    p: &EcdsaPublicParams,
    hash: HashAlgorithm,
    hashed: &[u8],
    sig: &[Mpi],
) -> Result<()> {
    // NOTE: the `None` case will run into an `unsupported_err`, below, so it's ok not to consider it here
    if let Some(field_size) = p.field_size() {
        // Error out for size mismatches that would get rejected in ecdsa::hazmat::bits2field
        ensure!(
            hashed.len() >= field_size / 2,
            "Hash algorithm {:?} cannot be combined with key {:?}",
            hash,
            p
        );

        // RFC 9580:
        // An ECDSA signature MUST use a hash algorithm with a digest size of at least the curve's "fsize" value [..]"
        // (See https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3.2-5)
        let min_hash_len = if matches!(p, EcdsaPublicParams::P521 { .. }) {
            // "[..] except in the case of NIST P-521, for which at least a 512-bit hash algorithm MUST be used"
            64
        } else {
            field_size
        };

        let Some(digest_size) = hash.digest_size() else {
            bail!("ECDSA signature: invalid hash algorithm: {:?}", hash);
        };
        ensure!(
            digest_size >= min_hash_len,
            "ECDSA signature: hash algorithm {:?} is too weak for key {:?}",
            hash,
            p
        );
    }

    match p {
        EcdsaPublicParams::P256 { key, .. } => ecdsa_verify::<32, _>(key, hashed, sig),
        EcdsaPublicParams::P384 { key, .. } => ecdsa_verify::<48, _>(key, hashed, sig),
        EcdsaPublicParams::P521 { key, .. } => ecdsa_verify::<66, _>(key, hashed, sig),
        EcdsaPublicParams::Secp256k1 { key, .. } => ecdsa_verify::<32, _>(key, hashed, sig),
        EcdsaPublicParams::BrainpoolP256 { key, .. } => ecdsa_verify::<32, _>(key, hashed, sig),
        EcdsaPublicParams::BrainpoolP384 { key, .. } => ecdsa_verify::<48, _>(key, hashed, sig),
        EcdsaPublicParams::Unsupported { curve, .. } => {
            unsupported_err!("curve {:?} for ECDSA", curve.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use elliptic_curve::Generate;
    use proptest::prelude::*;
    use rand::SeedableRng;

    prop_compose! {
        pub fn key_p256_gen()(seed: u64) -> p256::SecretKey {
            let mut rng = rand::rngs::ChaCha8Rng::seed_from_u64(seed);
             p256::SecretKey::generate_from_rng(&mut rng)
        }
    }

    prop_compose! {
        pub fn key_p384_gen()(seed: u64) -> p384::SecretKey {
            let mut rng = rand::rngs::ChaCha8Rng::seed_from_u64(seed);
            p384::SecretKey::generate_from_rng(&mut rng)
        }
    }

    prop_compose! {
        pub fn key_p521_gen()(seed: u64) -> p521::SecretKey {
            let mut rng = rand::rngs::ChaCha8Rng::seed_from_u64(seed);
            p521::SecretKey::generate_from_rng(&mut rng)
        }
    }

    prop_compose! {
        pub fn key_k256_gen()(seed: u64) -> k256::SecretKey {
            let mut rng = rand::rngs::ChaCha8Rng::seed_from_u64(seed);
            k256::SecretKey::generate_from_rng(&mut rng)
        }
    }

    prop_compose! {
        pub fn key_bp256_gen()(seed: u64) -> bp256::r1::SecretKey {
            let mut rng = rand::rngs::ChaCha8Rng::seed_from_u64(seed);
            bp256::r1::SecretKey::generate_from_rng(&mut rng)
        }
    }

    prop_compose! {
        pub fn key_bp384_gen()(seed: u64) -> bp384::r1::SecretKey {
            let mut rng = rand::rngs::ChaCha8Rng::seed_from_u64(seed);
            bp384::r1::SecretKey::generate_from_rng(&mut rng)
        }
    }
}
