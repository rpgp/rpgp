use crypto_bigint::Odd;
use digest::{Digest, const_oid::AssociatedOid};
use md5::Md5;
use rand::CryptoRng;
use ripemd::Ripemd160;
use rsa::{
    BoxedUint,
    pkcs1v15::{Pkcs1v15Encrypt, Signature as RsaSignature, SigningKey, VerifyingKey},
    traits::{PrivateKeyParts, PublicKeyParts},
};
use sha1_checked::Sha1; // not used for hashing, just as a source of the OID
use sha2::{Sha224, Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_512};
use signature::{
    SignatureEncoding,
    hazmat::{PrehashSigner, PrehashVerifier},
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    crypto::{Decryptor, Signer, hash::HashAlgorithm},
    errors::{Error, Result, bail, format_err, unsupported_err},
    ser::Serialize,
    types::{Mpi, PkeskBytes, RsaPublicParams, SecretMpi, SignatureBytes},
};

/// MAX_KEY_SIZE limits rsa key size while parsing public key packets
#[cfg(not(feature = "large-rsa"))]
pub(crate) const MAX_KEY_SIZE: usize = 8192;
#[cfg(feature = "large-rsa")]
pub(crate) const MAX_KEY_SIZE: usize = 16384;

/// The MAX_KEY_SIZE_GENERATE limit applies to generating a new SecretKey
const MAX_KEY_SIZE_GENERATE: usize = 4096;

/// Private Key for RSA.
#[derive(derive_more::Debug, ZeroizeOnDrop, Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(proptest_derive::Arbitrary))]
pub struct SecretKey(
    #[debug("..")]
    #[cfg_attr(test, proptest(strategy = "tests::key_gen()"))]
    rsa::PrivateKey,
);

impl SecretKey {
    /// Generate an RSA `SecretKey`.
    ///
    /// Errors on unsupported `bit_size`s.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R, bit_size: usize) -> Result<Self> {
        if bit_size > MAX_KEY_SIZE_GENERATE {
            log::warn!("rejecting SecretKey::generate for RSA key size: {bit_size}");
            return Err(Error::InvalidKeyLength);
        }

        let key = rsa::PrivateKey::new(rng, bit_size)?;

        Ok(SecretKey(order_primes(key)?))
    }

    pub(crate) fn try_from_mpi(
        pub_params: &RsaPublicParams,
        d: SecretMpi,
        p: SecretMpi,
        q: SecretMpi,
        _u: SecretMpi,
    ) -> Result<Self> {
        let n = pub_params.key.n().clone().get();
        let secret_key = rsa::PrivateKey::from_components(
            n,
            pub_params.key.e().clone(),
            d.into(),
            vec![p.into(), q.into()],
        )?;
        Ok(Self(secret_key))
    }

    /// Returns `d`, `p`, `q`, `u` as MPIs
    fn to_mpi(&self) -> Result<(SecretMpi, SecretMpi, SecretMpi, SecretMpi)> {
        let d = self.0.d();
        let [p, q, ..] = self.0.primes() else {
            bail!("RSA private key has fewer than two primes");
        };
        let u = compute_u(p, q)?;

        Ok((
            SecretMpi::from(d),
            SecretMpi::from(p.as_ref()),
            SecretMpi::from(q.as_ref()),
            SecretMpi::from(&u),
        ))
    }

    /// Returns the modulus size in bytes.
    pub fn size(&self) -> usize {
        self.0.size()
    }

    /// Returns `d`, `p`, `q`, `u` in big endian
    pub fn to_bytes(&self) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> {
        let [p, q, ..] = self.0.primes() else {
            bail!("RSA private key has fewer than two primes");
        };
        let d = self.0.d().to_be_bytes();
        let u = compute_u(p, q)?.to_be_bytes();
        let p = p.to_be_bytes();
        let q = q.to_be_bytes();

        Ok((d.to_vec(), p.to_vec(), q.to_vec(), u.to_vec()))
    }
}

/// Orders the primes such that `p < q`, as OpenPGP requires
/// (RFC 9580, section 5.5.5.1). The `rsa` crate does not order them, and some
/// implementations (e.g. GnuPG >= 2.5.19) reject a secret key with `p > q`.
fn order_primes(key: rsa::PrivateKey) -> Result<rsa::PrivateKey> {
    let [p, q] = key.primes() else {
        bail!("RSA private key does not have two primes");
    };
    if p.as_ref() < q.as_ref() {
        return Ok(key);
    }

    let ordered = rsa::PrivateKey::from_components(
        key.n().clone().get(),
        key.e().clone(),
        key.d().clone(),
        vec![q.clone().get(), p.clone().get()],
    )?;
    Ok(ordered)
}

/// Returns `u`, the inverse of `p` modulo `q`.
fn compute_u(p: &Odd<BoxedUint>, q: &Odd<BoxedUint>) -> Result<BoxedUint> {
    let q = q.as_nz_ref();
    p.clone()
        .invert_mod(q)
        .ok_or_else(|| format_err!("RSA primes are not coprime"))
}

impl From<&SecretKey> for RsaPublicParams {
    fn from(value: &SecretKey) -> Self {
        RsaPublicParams {
            key: value.0.to_public_key(),
        }
    }
}

impl Serialize for SecretKey {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> Result<()> {
        let (d, p, q, u) = self.to_mpi()?;
        d.to_writer(writer)?;
        p.to_writer(writer)?;
        q.to_writer(writer)?;
        u.to_writer(writer)?;

        Ok(())
    }

    fn write_len(&self) -> usize {
        let mut sum = 0;
        // to_writer returns the same error.
        let Ok((d, p, q, u)) = self.to_mpi() else {
            return 0;
        };
        sum += d.write_len();
        sum += p.write_len();
        sum += q.write_len();
        sum += u.write_len();
        sum
    }
}

impl Decryptor for SecretKey {
    type EncryptionFields<'a> = &'a Mpi;

    /// RSA decryption using PKCS1v15 padding.
    fn decrypt(&self, mpi: Self::EncryptionFields<'_>) -> Result<Zeroizing<Vec<u8>>> {
        // An MPI carries no leading zero octets, so a ciphertext whose
        // value is below 2^(8 * (k - 1)) arrives shorter than the modulus
        // (about one in 256 of them). The RSA crate takes exactly k octets
        // (RFC 8017, section 7.2.2, step 1), so pad it back out, as
        // `verify` does for short signatures.
        let ciphertext = mpi.as_ref();
        let size = self.0.size();
        let m = if ciphertext.len() < size {
            let mut padded = vec![0u8; size - ciphertext.len()];
            padded.extend_from_slice(ciphertext);
            self.0.decrypt(Pkcs1v15Encrypt, &padded)?
        } else {
            self.0.decrypt(Pkcs1v15Encrypt, ciphertext)?
        };

        Ok(m.into())
    }
}

impl Signer for SecretKey {
    /// Sign using RSA, with PKCS1v15 padding.
    fn sign(&self, hash: HashAlgorithm, digest: &[u8]) -> Result<SignatureBytes> {
        let sig = match hash {
            HashAlgorithm::None => return Err(format_err!("none")),
            HashAlgorithm::Md5 => sign_int::<Md5>(self.0.clone(), digest),
            HashAlgorithm::Ripemd160 => sign_int::<Ripemd160>(self.0.clone(), digest),
            HashAlgorithm::Sha1 => sign_int::<Sha1>(self.0.clone(), digest),
            HashAlgorithm::Sha224 => sign_int::<Sha224>(self.0.clone(), digest),
            HashAlgorithm::Sha256 => sign_int::<Sha256>(self.0.clone(), digest),
            HashAlgorithm::Sha384 => sign_int::<Sha384>(self.0.clone(), digest),
            HashAlgorithm::Sha512 => sign_int::<Sha512>(self.0.clone(), digest),
            HashAlgorithm::Sha3_256 => sign_int::<Sha3_256>(self.0.clone(), digest),
            HashAlgorithm::Sha3_512 => sign_int::<Sha3_512>(self.0.clone(), digest),
            HashAlgorithm::Private10 => unsupported_err!("Private10 should not be used"),
            HashAlgorithm::Other(o) => unsupported_err!("Hash algorithm {} is unsupported", o),
        }?;

        Ok(SignatureBytes::Mpis(vec![Mpi::from_slice(&sig.to_bytes())]))
    }
}

impl From<rsa::PrivateKey> for SecretKey {
    fn from(key: rsa::PrivateKey) -> Self {
        Self(key)
    }
}

/// RSA encryption using PKCS1v15 padding.
pub fn encrypt<R: CryptoRng + ?Sized>(
    rng: &mut R,
    key: &rsa::PublicKey,
    plaintext: &[u8],
) -> Result<PkeskBytes> {
    let data = key.encrypt(rng, Pkcs1v15Encrypt, plaintext)?;

    Ok(PkeskBytes::Rsa {
        mpi: Mpi::from_slice(&data[..]),
    })
}

fn verify_int<D>(key: &rsa::PublicKey, hashed: &[u8], signature: &RsaSignature) -> Result<()>
where
    D: Digest + AssociatedOid,
{
    VerifyingKey::<D>::new(key.clone())
        .verify_prehash(hashed, signature)
        .map_err(Into::into)
}

fn sign_int<D>(key: rsa::PrivateKey, digest: &[u8]) -> Result<RsaSignature>
where
    D: Digest + AssociatedOid,
{
    SigningKey::<D>::new(key)
        .sign_prehash(digest)
        .map_err(Into::into)
}

/// Verify a RSA, PKCS1v15 padded signature.
pub fn verify(
    key: &rsa::PublicKey,
    hash: HashAlgorithm,
    hashed: &[u8],
    signature: &[u8],
) -> Result<()> {
    let signature = if signature.len() < key.size() {
        // RSA short signatures are allowed by PGP, but not by the RSA crate.
        // So we pad out the signature if we encounter a short one.
        let mut signature_padded = vec![0u8; key.size() - signature.len()];
        signature_padded.extend_from_slice(signature);
        RsaSignature::try_from(&signature_padded[..])?
    } else {
        RsaSignature::try_from(signature)?
    };

    match hash {
        HashAlgorithm::None => Err(format_err!("none")),
        HashAlgorithm::Md5 => verify_int::<Md5>(key, hashed, &signature),
        HashAlgorithm::Ripemd160 => verify_int::<Ripemd160>(key, hashed, &signature),
        HashAlgorithm::Sha1 => verify_int::<Sha1>(key, hashed, &signature),
        HashAlgorithm::Sha224 => verify_int::<Sha224>(key, hashed, &signature),
        HashAlgorithm::Sha256 => verify_int::<Sha256>(key, hashed, &signature),
        HashAlgorithm::Sha384 => verify_int::<Sha384>(key, hashed, &signature),
        HashAlgorithm::Sha512 => verify_int::<Sha512>(key, hashed, &signature),
        HashAlgorithm::Sha3_256 => verify_int::<Sha3_256>(key, hashed, &signature),
        HashAlgorithm::Sha3_512 => verify_int::<Sha3_512>(key, hashed, &signature),
        HashAlgorithm::Private10 => unsupported_err!("Private10 should not be used"),
        HashAlgorithm::Other(o) => unsupported_err!("Hash algorithm {} is unsupported", o),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rand::{Rng, SeedableRng, rngs::ChaCha8Rng};

    use super::*;
    use crate::crypto::Decryptor;

    /// OpenPGP requires `p < q` and `u = p^-1 mod q` (RFC 9580, section 5.5.5.1).
    #[test]
    fn generated_keys_have_ordered_primes() {
        for seed in 0..16 {
            let mut rng = ChaCha8Rng::seed_from_u64(seed);
            let key = SecretKey::generate(&mut rng, 1024).expect("key");

            let (_d, p, q, u) = key.to_mpi().expect("mpis");
            let p: BoxedUint = p.into();
            let q: BoxedUint = q.into();
            assert!(p < q, "seed {seed}: p must be smaller than q");

            let q = Odd::new(q).expect("odd prime");
            let inverse = p.invert_mod(q.as_nz_ref()).expect("coprime");
            assert_eq!(BoxedUint::from(u), inverse, "seed {seed}");
        }
    }

    /// A ciphertext whose MPI is shorter than the modulus (its leading
    /// octets were zero) decrypts like any other.
    #[test]
    fn decrypts_a_ciphertext_shorter_than_the_modulus() {
        let mut rng = ChaCha8Rng::seed_from_u64(0);
        let key = SecretKey::generate(&mut rng, 1024).expect("key");
        let public = key.0.to_public_key();

        let mut short = 0;
        while short < 3 {
            let mut session_key = [0u8; 33];
            rng.fill_bytes(&mut session_key);
            let PkeskBytes::Rsa { mpi } =
                encrypt(&mut rng, &public, &session_key).expect("encrypt")
            else {
                panic!("an RSA PKESK");
            };
            if mpi.len() < key.size() {
                short += 1;
            }
            assert_eq!(
                key.decrypt(&mpi).expect("decrypts").as_slice(),
                session_key,
                "a {}-octet ciphertext for a {}-octet modulus",
                mpi.len(),
                key.size()
            );
        }
    }

    #[test]
    fn secret_key_with_primes_narrower_than_their_limbs_round_trips() {
        let mut rng = ChaCha8Rng::seed_from_u64(0);
        let key = SecretKey::generate(&mut rng, 1032).expect("key");
        let [p, _q, ..] = key.0.primes() else {
            panic!("two primes");
        };
        assert!(p.to_be_bytes().starts_with(&[0]));

        let mut serialized = Vec::new();
        key.to_writer(&mut serialized).expect("serializes");
        assert_eq!(serialized.len(), key.write_len());

        let mut reader = &serialized[..];
        let d = SecretMpi::try_from_reader_strict(&mut reader).expect("d");
        let p = SecretMpi::try_from_reader_strict(&mut reader).expect("p");
        let q = SecretMpi::try_from_reader_strict(&mut reader).expect("q");
        let u = SecretMpi::try_from_reader_strict(&mut reader).expect("u");
        assert!(reader.is_empty());

        let public = RsaPublicParams {
            key: key.0.to_public_key(),
        };
        let parsed = SecretKey::try_from_mpi(&public, d, p, q, u).expect("parses");
        assert_eq!(parsed, key);
    }

    prop_compose! {
        pub fn key_gen()(seed: u64) -> rsa::PrivateKey {
            let mut rng = rand::rngs::ChaCha8Rng::seed_from_u64(seed);
            rsa::PrivateKey::new_unchecked(&mut rng, 512).unwrap()
        }
    }
}
