use std::io::{self, BufRead};

use rsa::traits::PublicKeyParts;

use crate::{
    errors::Result,
    ser::Serialize,
    types::{KeyVersion, Mpi},
};

/// Raw RSA public key material
#[derive(Debug, PartialEq, Eq, Clone)]
#[cfg_attr(test, derive(proptest_derive::Arbitrary))]
pub struct RsaPublicParams {
    #[cfg_attr(test, proptest(strategy = "tests::rsa_pub_gen()"))]
    pub key: rsa::PublicKey,
}

impl RsaPublicParams {
    pub fn try_from_reader<B: BufRead>(mut i: B, version: KeyVersion) -> Result<Self> {
        let read_mpi: fn(&mut B) -> Result<Mpi> = if version < KeyVersion::V6 {
            |i| Mpi::try_from_reader_lenient(i)
        } else {
            |i| Mpi::try_from_reader(i)
        };

        let n = read_mpi(&mut i)?;
        let e = read_mpi(&mut i)?;

        let params = RsaPublicParams::try_from_mpi(n, e)?;
        Ok(params)
    }

    fn try_from_mpi(n: Mpi, e: Mpi) -> Result<Self> {
        let key = rsa::PublicKey::new_with_size_limits(
            n.into(),
            e.into(),
            0..=crate::crypto::rsa::MAX_KEY_SIZE,
        )?;

        Ok(RsaPublicParams { key })
    }
}

impl From<rsa::PublicKey> for RsaPublicParams {
    fn from(key: rsa::PublicKey) -> Self {
        RsaPublicParams { key }
    }
}
impl Serialize for RsaPublicParams {
    fn to_writer<W: io::Write>(&self, writer: &mut W) -> Result<()> {
        let n: Mpi = self.key.n().into();
        let e: Mpi = self.key.e().into();

        n.to_writer(writer)?;
        e.to_writer(writer)?;
        Ok(())
    }

    fn write_len(&self) -> usize {
        let n: Mpi = self.key.n().into();
        let e: Mpi = self.key.e().into();

        let mut sum = n.write_len();
        sum += e.write_len();
        sum
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rand::SeedableRng;

    use super::*;

    prop_compose! {
        pub fn rsa_pub_gen()(seed: u64) -> rsa::PublicKey {
            let mut rng = rand::rngs::ChaCha8Rng::seed_from_u64(seed);
            rsa::PrivateKey::new(&mut rng, 1024).unwrap().to_public_key()
        }
    }

    proptest! {
        #[test]
        #[ignore]
        fn params_write_len(params: RsaPublicParams) {
            let mut buf = Vec::new();
            params.to_writer(&mut buf)?;
            prop_assert_eq!(buf.len(), params.write_len());
        }

        #[test]
        #[ignore]
        fn params_roundtrip(params: RsaPublicParams) {
            let mut buf = Vec::new();
            params.to_writer(&mut buf)?;
            let new_params = RsaPublicParams::try_from_reader(&mut &buf[..], KeyVersion::V4)?;
            prop_assert_eq!(params, new_params);
        }
    }
}
