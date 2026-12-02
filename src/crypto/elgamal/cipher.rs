//! Elgamal encryption and decryption (RFC 9580, section 5.1.4). The `elgamal` feature enables
//! this module.

use crypto_bigint::{
    BoxedUint, Odd,
    modular::{BoxedMontyForm, BoxedMontyParams},
};
use rand::{CryptoRng, Rng};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};
use zeroize::Zeroizing;

use super::SecretKey;
use crate::{
    crypto::Decryptor,
    errors::{Result, bail, ensure, format_err},
    types::{ElgamalPublicParams, Mpi, PkeskBytes},
};

/// An Elgamal-encrypted session key, `c1 = g^k mod p` and `c2 = m * y^k mod p`.
pub struct EncryptionFields<'a> {
    pub first: &'a Mpi,
    pub second: &'a Mpi,
}

/// EME-PKCS1-v1_5 needs at least eight bytes of nonzero padding (RFC 8017, section 7.2.2).
const MIN_PADDING_LEN: usize = 8;

impl Decryptor for SecretKey {
    type EncryptionFields<'a> = EncryptionFields<'a>;

    /// Computes `m = c2 * (c1^x)^-1 mod p` and strips the EME-PKCS1-v1_5 padding. The
    /// exponentiation, the inversion and the padding check don't branch on secret data.
    fn decrypt(&self, data: Self::EncryptionFields<'_>) -> Result<Zeroizing<Vec<u8>>> {
        let p = prime(&self.public)?;
        let precision = p.bits_precision();

        let c1 = BoxedUint::from_be_slice(data.first.as_ref(), precision)
            .map_err(|_| format_err!("Elgamal c1 is larger than p"))?;
        let c2 = BoxedUint::from_be_slice(data.second.as_ref(), precision)
            .map_err(|_| format_err!("Elgamal c2 is larger than p"))?;
        ensure!(
            bool::from(c1.is_nonzero()) && c1 < *p.as_ref() && c2 < *p.as_ref(),
            "Elgamal ciphertext is out of range"
        );

        let x = Zeroizing::new(
            BoxedUint::from_be_slice(&self.x, precision)
                .map_err(|_| format_err!("Elgamal secret exponent is larger than p"))?,
        );
        let params = BoxedMontyParams::new(p.clone());
        let shared = Zeroizing::new(BoxedMontyForm::new(c1, &params).pow(&x));
        let Some(shared_inverse) = Option::<BoxedMontyForm>::from(shared.invert()) else {
            bail!("Elgamal shared secret is not invertible");
        };
        let shared_inverse = Zeroizing::new(shared_inverse);
        let m = Zeroizing::new((BoxedMontyForm::new(c2, &params) * &*shared_inverse).retrieve());

        let block_len = block_len(&p)?;
        let bytes = Zeroizing::new(m.to_be_bytes());
        let Some(block) = bytes
            .len()
            .checked_sub(block_len)
            .and_then(|start| bytes.get(start..))
        else {
            bail!("Elgamal decryption produced an oversized block");
        };
        eme_pkcs1v15_decode(block)
    }
}

/// Pads the session key with EME-PKCS1-v1_5, then computes `c1 = g^k mod p` and
/// `c2 = m * y^k mod p` for a fresh secret `k`. Both exponentiations are constant-time in `k`.
///
/// Algorithm 20 (sign and encrypt) keys are refused. RFC 9580 deprecates them.
pub fn encrypt<R: CryptoRng + Rng>(
    mut rng: R,
    public: &ElgamalPublicParams,
    plain: &[u8],
) -> Result<PkeskBytes> {
    ensure!(
        public.is_encrypt_only(),
        "refusing to encrypt to a sign-and-encrypt (algorithm 20) Elgamal key"
    );
    let p = prime(public)?;
    let precision = p.bits_precision();
    let block_len = block_len(&p)?;

    let g = BoxedUint::from_be_slice(public.g().as_ref(), precision)
        .map_err(|_| format_err!("Elgamal generator is larger than p"))?;
    let y = BoxedUint::from_be_slice(public.y().as_ref(), precision)
        .map_err(|_| format_err!("Elgamal public value is larger than p"))?;
    let one = BoxedUint::one_with_precision(precision);
    ensure!(
        g > one && g < *p.as_ref() && y > one && y < *p.as_ref(),
        "Elgamal public key is out of range"
    );

    let block = eme_pkcs1v15_encode(&mut rng, block_len, plain)?;
    let m = Zeroizing::new(
        BoxedUint::from_be_slice(&block, precision)
            .map_err(|_| format_err!("Elgamal message is larger than p"))?,
    );
    let k = random_exponent(&mut rng, &p, block_len)?;

    let params = BoxedMontyParams::new(p);
    let c1 = BoxedMontyForm::new(g, &params).pow(&k).retrieve();
    let y_k = Zeroizing::new(BoxedMontyForm::new(y, &params).pow(&k));
    let c2 = (BoxedMontyForm::new((*m).clone(), &params) * &*y_k).retrieve();

    Ok(PkeskBytes::Elgamal {
        first: Mpi::from_slice(&c1.to_be_bytes()),
        second: Mpi::from_slice(&c2.to_be_bytes()),
    })
}

/// The key's prime. Montgomery arithmetic needs it to be odd.
fn prime(public: &ElgamalPublicParams) -> Result<Odd<BoxedUint>> {
    let p = BoxedUint::from_be_slice_vartime(public.p().as_ref());
    let Some(p) = Option::<Odd<BoxedUint>>::from(p.to_odd()) else {
        bail!("Elgamal prime is not odd");
    };
    Ok(p)
}

/// Length in bytes of an encoded block, which is the length of `p`.
fn block_len(p: &Odd<BoxedUint>) -> Result<usize> {
    usize::try_from(p.as_ref().bit_width_vartime().div_ceil(8))
        .map_err(|_| format_err!("Elgamal prime is too large"))
}

/// Picks `k` below `2^(bits(p) - 1)` by clearing its top bits, which keeps it under `p - 1`
/// without a comparison or reduction that could leak `k`. That leaves `bits(p) - 1` random bits,
/// far more than the discrete logarithm problem needs.
fn random_exponent<R: CryptoRng + Rng>(
    rng: &mut R,
    p: &Odd<BoxedUint>,
    block_len: usize,
) -> Result<Zeroizing<BoxedUint>> {
    let bits = p.as_ref().bit_width_vartime();
    let unused_bits = u32::try_from(block_len * 8)
        .ok()
        .and_then(|total| total.checked_sub(bits - 1))
        .filter(|unused| (1..=8).contains(unused))
        .ok_or_else(|| format_err!("Elgamal prime has an unexpected length"))?;
    let mut bytes = Zeroizing::new(vec![0u8; block_len]);
    loop {
        rng.fill_bytes(&mut bytes);
        if let Some(top) = bytes.first_mut() {
            *top &= (0xFF_u16 >> unused_bits) as u8;
        }
        let k = Zeroizing::new(
            BoxedUint::from_be_slice(&bytes, p.bits_precision())
                .map_err(|_| format_err!("Elgamal exponent is larger than p"))?,
        );
        if bool::from(k.is_nonzero()) {
            return Ok(k);
        }
    }
}

/// Encodes `0x00 || 0x02 || PS || 0x00 || M` with random nonzero padding `PS`.
fn eme_pkcs1v15_encode<R: CryptoRng + Rng>(
    rng: &mut R,
    block_len: usize,
    message: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let Some(padding_len) = block_len
        .checked_sub(3 + message.len())
        .filter(|len| *len >= MIN_PADDING_LEN)
    else {
        bail!("session key is too long for this Elgamal key");
    };
    let mut block = Zeroizing::new(Vec::with_capacity(block_len));
    block.extend_from_slice(&[0x00, 0x02]);
    let mut padding = vec![0u8; padding_len];
    rng.fill_bytes(&mut padding);
    for byte in padding.iter_mut() {
        while *byte == 0 {
            *byte = rng.r#gen();
        }
    }
    block.extend_from_slice(&padding);
    block.push(0x00);
    block.extend_from_slice(message);
    Ok(block)
}

/// Strips `0x00 || 0x02 || PS || 0x00 || M`, where `PS` is at least eight nonzero bytes. The
/// check doesn't branch on the block's contents. Whether it passed, and the length of `M`, are
/// the only things it reveals.
fn eme_pkcs1v15_decode(block: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(
        block.len() >= 11,
        "Elgamal decryption produced a block that is too short"
    );
    let Some(([first, second], rest)) = block.split_first_chunk::<2>() else {
        bail!("Elgamal decryption produced a block that is too short");
    };
    let Ok(len) = u32::try_from(block.len()) else {
        bail!("Elgamal decryption produced a block that is too long");
    };

    let mut valid = first.ct_eq(&0x00) & second.ct_eq(&0x02);
    let mut looking = Choice::from(1u8);
    let mut separator = 0u32;
    for (i, byte) in (2u32..len).zip(rest) {
        let is_zero = byte.ct_eq(&0x00);
        separator.conditional_assign(&i, looking & is_zero);
        looking &= !is_zero;
    }
    valid &= !looking;
    valid &= separator.ct_gt(&(1 + MIN_PADDING_LEN as u32));

    if !bool::from(valid) {
        bail!("Elgamal decryption failed");
    }
    let message = usize::try_from(separator + 1)
        .ok()
        .and_then(|start| block.get(start..))
        .ok_or_else(|| format_err!("Elgamal decryption failed"))?;
    Ok(Zeroizing::new(message.to_vec()))
}

#[cfg(test)]
mod tests {
    use num_bigint::{BigUint, RandBigInt};
    use rand::{Rng, SeedableRng};
    use rand_chacha::ChaCha8Rng;

    use super::*;
    use crate::ser::Serialize;

    /// RFC 2409, section 6.2 (1024-bit MODP group 2).
    const MODP_1024: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";
    /// RFC 3526, section 3 (2048-bit MODP group 14).
    const MODP_2048: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";

    fn encode(block_len: usize, message: &[u8], rng: &mut impl Rng) -> Vec<u8> {
        let mut block = vec![0x00, 0x02];
        block.extend((0..block_len - 3 - message.len()).map(|_| rng.gen_range(1..=255u8)));
        block.push(0x00);
        block.extend_from_slice(message);
        block
    }

    fn key(p: &BigUint, x: &BigUint) -> SecretKey {
        let g = BigUint::from(2u8);
        let y = g.modpow(x, p);
        let mut public = Vec::new();
        for value in [p, &g, &y] {
            Mpi::from_slice(&value.to_bytes_be())
                .to_writer(&mut public)
                .unwrap();
        }
        let public = ElgamalPublicParams::try_from_reader(&public[..], true).unwrap();
        SecretKey::try_from_mpi(public, Mpi::from_slice(&x.to_bytes_be()))
    }

    /// `num-bigint-dig` encrypts and this module decrypts.
    #[test]
    fn decrypts_what_an_independent_implementation_encrypts() {
        let mut rng = ChaCha8Rng::seed_from_u64(0);
        for prime in [MODP_1024, MODP_2048] {
            let p = BigUint::parse_bytes(prime.as_bytes(), 16).unwrap();
            let block_len = p.bits().div_ceil(8);
            for _ in 0..16 {
                let x = rng.gen_biguint_range(&BigUint::from(2u8), &(&p - 1u8));
                let secret = key(&p, &x);
                let y = BigUint::from(2u8).modpow(&x, &p);

                let mut session = vec![9u8];
                session.extend((0..34).map(|_| rng.r#gen::<u8>()));
                let m = BigUint::from_bytes_be(&encode(block_len, &session, &mut rng));

                let k = rng.gen_biguint_range(&BigUint::from(2u8), &(&p - 1u8));
                let c1 = BigUint::from(2u8).modpow(&k, &p);
                let c2 = (&m * y.modpow(&k, &p)) % &p;

                let decrypted = secret
                    .decrypt(EncryptionFields {
                        first: &Mpi::from_slice(&c1.to_bytes_be()),
                        second: &Mpi::from_slice(&c2.to_bytes_be()),
                    })
                    .expect("decrypt");
                assert_eq!(decrypted.as_slice(), session.as_slice());
            }
        }
    }

    fn public(p: &BigUint, x: &BigUint, encrypt_only: bool) -> ElgamalPublicParams {
        let g = BigUint::from(2u8);
        let y = g.modpow(x, p);
        let mut bytes = Vec::new();
        for value in [p, &g, &y] {
            Mpi::from_slice(&value.to_bytes_be())
                .to_writer(&mut bytes)
                .unwrap();
        }
        ElgamalPublicParams::try_from_reader(&bytes[..], encrypt_only).unwrap()
    }

    /// This module encrypts and `num-bigint-dig` decrypts.
    #[test]
    fn an_independent_implementation_decrypts_what_it_encrypts() {
        let mut rng = ChaCha8Rng::seed_from_u64(3);
        for prime in [MODP_1024, MODP_2048] {
            let p = BigUint::parse_bytes(prime.as_bytes(), 16).unwrap();
            for _ in 0..16 {
                let x = rng.gen_biguint_range(&BigUint::from(2u8), &(&p - 1u8));
                let mut session = vec![9u8];
                session.extend((0..34).map(|_| rng.r#gen::<u8>()));

                let PkeskBytes::Elgamal { first, second } =
                    encrypt(&mut rng, &public(&p, &x, true), &session).expect("encrypt")
                else {
                    panic!("not an Elgamal PKESK");
                };
                let c1 = BigUint::from_bytes_be(first.as_ref());
                let c2 = BigUint::from_bytes_be(second.as_ref());
                assert!(c1 < p && c2 < p);

                let m = (c2 * c1.modpow(&(&p - 1u8 - &x), &p)) % &p;
                let mut block = vec![0u8; p.bits().div_ceil(8)];
                let m = m.to_bytes_be();
                let start = block.len() - m.len();
                block[start..].copy_from_slice(&m);
                assert_eq!(
                    eme_pkcs1v15_decode(&block).unwrap().as_slice(),
                    session.as_slice()
                );
            }
        }
    }

    #[test]
    fn refuses_to_encrypt_to_a_sign_and_encrypt_key() {
        let mut rng = ChaCha8Rng::seed_from_u64(4);
        let p = BigUint::parse_bytes(MODP_1024.as_bytes(), 16).unwrap();
        let key = public(&p, &BigUint::from(12345u32), false);
        assert!(encrypt(&mut rng, &key, b"session key").is_err());
    }

    #[test]
    fn refuses_a_session_key_too_long_for_the_padding() {
        let mut rng = ChaCha8Rng::seed_from_u64(5);
        assert!(eme_pkcs1v15_encode(&mut rng, 128, &[0xAA; 117]).is_ok());
        assert!(eme_pkcs1v15_encode(&mut rng, 128, &[0xAA; 118]).is_err());
    }

    #[test]
    fn encodes_nonzero_padding_that_decodes_back() {
        let mut rng = ChaCha8Rng::seed_from_u64(6);
        for len in [0, 1, 35, 117] {
            let message = vec![0x5A; len];
            let block = eme_pkcs1v15_encode(&mut rng, 128, &message).unwrap();
            assert_eq!(block.len(), 128);
            assert_eq!(&block[..2], &[0x00, 0x02]);
            assert!(block[2..2 + 128 - 3 - len].iter().all(|byte| *byte != 0));
            assert_eq!(
                eme_pkcs1v15_decode(&block).unwrap().as_slice(),
                message.as_slice()
            );
        }
    }

    #[test]
    fn rejects_a_ciphertext_outside_the_group() {
        let p = BigUint::parse_bytes(MODP_1024.as_bytes(), 16).unwrap();
        let secret = key(&p, &BigUint::from(12345u32));
        let one = Mpi::from_slice(&[1]);
        for c1 in [BigUint::from(0u8), p.clone(), &p + 1u8] {
            let result = secret.decrypt(EncryptionFields {
                first: &Mpi::from_slice(&c1.to_bytes_be()),
                second: &one,
            });
            assert!(result.is_err(), "c1 = {c1:x}");
        }
    }

    #[test]
    fn decodes_a_well_formed_block() {
        let mut rng = ChaCha8Rng::seed_from_u64(1);
        let block = encode(128, b"session key", &mut rng);
        assert_eq!(
            eme_pkcs1v15_decode(&block).unwrap().as_slice(),
            b"session key"
        );

        let minimum_padding = [
            &[0x00, 0x02][..],
            &[0xAA; 8][..],
            &[0x00][..],
            &[0xBB; 117][..],
        ]
        .concat();
        assert_eq!(
            eme_pkcs1v15_decode(&minimum_padding).unwrap().as_slice(),
            &[0xBB; 117][..]
        );
    }

    #[test]
    fn rejects_malformed_blocks() {
        let mut rng = ChaCha8Rng::seed_from_u64(2);
        let good = encode(128, b"session key", &mut rng);

        let mut leading_byte = good.clone();
        leading_byte[0] = 0x01;
        let mut block_type = good.clone();
        block_type[1] = 0x01;
        let no_separator = [&[0x00, 0x02][..], &[0xAA; 126][..]].concat();
        let short_padding = [
            &[0x00, 0x02][..],
            &[0xAA; 7][..],
            &[0x00][..],
            &[0xBB; 118][..],
        ]
        .concat();

        for (name, block) in [
            ("leading byte", leading_byte),
            ("block type", block_type),
            ("no separator", no_separator),
            ("seven bytes of padding", short_padding),
            ("too short", vec![0x00, 0x02, 0x00]),
        ] {
            assert!(eme_pkcs1v15_decode(&block).is_err(), "{name}");
        }
    }
}
