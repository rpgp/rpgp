use std::io::{self, BufRead};

use dsa::BoxedUint;

use crate::{
    errors::{Result, ensure},
    ser::Serialize,
    types::{KeyVersion, Mpi},
};

/// Raw DSA public key material
#[derive(Debug, PartialEq, Clone)]
#[cfg_attr(test, derive(proptest_derive::Arbitrary))]
pub struct DsaPublicParams {
    #[cfg_attr(test, proptest(strategy = "tests::dsa_pub_gen()"))]
    pub key: dsa::VerifyingKey,
}

// Missing currently, see https://github.com/RustCrypto/signatures/issues/881.
impl Eq for DsaPublicParams {}

impl DsaPublicParams {
    // NIST <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-4.pdf> (Section 4.2)
    // limits L and N (the bit lengths of p and q, respectively) to 3072/256.
    //
    // However, some OpenPGP keys with 4096 seem to exist in practice, so we allow those.
    const MAX_L_BITS: usize = 4096;
    const MAX_N_BITS: usize = 256;
    // Keys in the wild also use N between the FIPS lengths 160, 224 and 256, so only the smallest
    // FIPS length is enforced.
    const MIN_N_BITS: u32 = 160;

    pub fn try_from_reader<B: BufRead>(mut i: B, version: KeyVersion) -> Result<Self> {
        let read_mpi: fn(&mut B) -> Result<Mpi> = if version < KeyVersion::V6 {
            |i| Mpi::try_from_reader_lenient(i)
        } else {
            |i| Mpi::try_from_reader(i)
        };

        let p = read_mpi(&mut i)?;
        let q = read_mpi(&mut i)?;
        let g = read_mpi(&mut i)?;
        let y = read_mpi(&mut i)?;

        // Cap the lengths of these Mpis to avoid inputs that could cause (slightly)
        // expensive calculations.

        // The prime `p` is limited to L, `q` to N
        ensure!(
            p.len() * 8 <= Self::MAX_L_BITS,
            "p is too long ({} bytes)",
            p.len()
        );
        ensure!(
            q.len() * 8 <= Self::MAX_N_BITS,
            "q is too long ({} bytes)",
            q.len()
        );
        // `g` and `y` are both "mod p", so they are limited to the concrete length of `p`
        ensure!(g.len() <= p.len(), "g is longer than p ({} bytes)", g.len());
        ensure!(y.len() <= p.len(), "y is longer than p ({} bytes)", y.len());

        let params = DsaPublicParams::try_from_mpi(p, q, g, y)?;
        Ok(params)
    }

    pub(crate) fn try_from_mpi(p: Mpi, q: Mpi, g: Mpi, y: Mpi) -> Result<Self> {
        let components = dsa::Components::from_components_unchecked(p.into(), q.into(), g.into())?;
        let (p, q, g) = (components.p(), components.q(), components.g());

        // A short `q`, a `g` of 1, or a `g` whose order does not divide `q` lets anyone forge
        // signatures.
        ensure!(
            q.bit_width() >= Self::MIN_N_BITS,
            "q is too short ({} bits)",
            q.bit_width()
        );
        let one = BoxedUint::one();
        let nz_one = one
            .as_nz_vartime()
            .expect("Invariant violation, one is non-zero");
        ensure!(
            g > nz_one && *g < (p.clone()).into() && g.pow_mod(q, p) == **nz_one,
            "g does not generate a subgroup of order q"
        );

        let key = dsa::VerifyingKey::from_components(components, y.into())?;

        Ok(DsaPublicParams { key })
    }
}

impl Serialize for DsaPublicParams {
    fn to_writer<W: io::Write>(&self, writer: &mut W) -> Result<()> {
        let c = self.key.components();
        let p: Mpi = c.p().into();
        p.to_writer(writer)?;
        let q: Mpi = c.q().into();
        q.to_writer(writer)?;
        let g: Mpi = c.g().into();
        g.to_writer(writer)?;
        let y: Mpi = self.key.y().into();
        y.to_writer(writer)?;

        Ok(())
    }

    fn write_len(&self) -> usize {
        let mut sum = 0;

        let c = self.key.components();
        let p: Mpi = c.p().into();
        sum += p.write_len();
        let q: Mpi = c.q().into();
        sum += q.write_len();
        let g: Mpi = c.g().into();
        sum += g.write_len();
        let y: Mpi = self.key.y().into();
        sum += y.write_len();
        sum
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rand::SeedableRng;

    use super::*;

    prop_compose! {
        pub fn dsa_pub_gen()(seed: u64) -> dsa::VerifyingKey {
            let mut rng = rand::rngs::ChaCha8Rng::seed_from_u64(seed);
            #[allow(deprecated)]
            let Ok(components) = dsa::Components::try_generate_from_rng_with_key_size(&mut rng, dsa::KeySize::DSA_1024_160);
            let Ok(signing_key) = dsa::SigningKey::try_generate_from_rng_with_components(&mut rng, components);
            signing_key.verifying_key().clone()
        }
    }

    proptest! {
        #[test]
        #[ignore]
        fn params_write_len(params: DsaPublicParams) {
            let mut buf = Vec::new();
            params.to_writer(&mut buf)?;
            prop_assert_eq!(buf.len(), params.write_len());
        }

        #[test]
        #[ignore]
        fn params_roundtrip(params: DsaPublicParams) {
            let mut buf = Vec::new();
            params.to_writer(&mut buf)?;
            let new_params = DsaPublicParams::try_from_reader(&mut &buf[..], KeyVersion::V4)?;
            prop_assert_eq!(params, new_params);
        }
    }

    /// Parses a hex string into an [`Mpi`].
    fn mpi(hex: &str) -> Mpi {
        Mpi::from_slice(&hex::decode(hex).unwrap())
    }

    #[test]
    fn test_try_from_mpi_rejects_g_of_one() {
        let p = mpi(concat!(
            "86F5CA03DCFEB225063FF830A0C769B9DD9D6153AD91D7CE27F787C43278B447",
            "E6533B86B18BED6E8A48B784A14C252C5BE0DBF60B86D6385BD2F12FB763ED88",
            "73ABFD3F5BA2E0A8C0A59082EAC056935E529DAF7C610467899C77ADEDFC846C",
            "881870B7B19B2B58F9BE0521A17002E3BDD6B86685EE90B3D9A1B02B782B1779",
        ));
        let q = mpi("996F967F6C8E388D9E28D01E205FBA957A5698B1");
        let g = mpi(concat!(
            "07B0F92546150B62514BB771E2A0C0CE387F03BDA6C56B505209FF25FD3C133D",
            "89BBCD97E904E09114D9A7DEFDEADFC9078EA544D2E401AEECC40BB9FBBF78FD",
            "87995A10A1C27CB7789B594BA7EFB5C4326A9FE59A070E136DB77175464ADCA4",
            "17BE5DCE2F40D10A46A3A3943F26AB7FD9C0398FF8C76EE0A56826A8A88F1DBD",
        ));
        let y = mpi(concat!(
            "5DF5E01DED31D0297E274E1691C192FE5868FEF9E19A84776454B100CF16F653",
            "92195A38B90523E2542EE61871C0440CB87C322FC4B4D2EC5E1E7EC766E1BE8D",
            "4CE935437DC11C3C8FD426338933EBFE739CB3465F4D3668C5E473508253B1E6",
            "82F65CBDC4FAE93C2EA212390E54905A86E2223170B44EAA7DA5DD9FFCFB7F3B",
        ));

        assert!(DsaPublicParams::try_from_mpi(p.clone(), q.clone(), g, y.clone()).is_ok());
        assert!(DsaPublicParams::try_from_mpi(p, q, mpi("01"), y).is_err());
    }

    #[test]
    fn test_try_from_mpi_rejects_short_q() {
        let params = DsaPublicParams::try_from_mpi(mpi("07"), mpi("03"), mpi("02"), mpi("02"));

        assert!(params.is_err());
    }

    #[test]
    fn test_try_from_mpi_rejects_g_of_order_two() {
        let q = mpi("8000000000000000000000000000000000000001");
        let params = DsaPublicParams::try_from_mpi(mpi("07"), q, mpi("06"), mpi("02"));

        assert!(params.is_err());
    }
}
