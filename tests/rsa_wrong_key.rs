use pgp::{
    composed::{
        Deserializable, Esk, Message, MessageBuilder, PlainSessionKey, RawSessionKey,
        SignedSecretKey, TheRing,
    },
    crypto::{
        Decryptor,
        aead::{AeadAlgorithm, ChunkSize},
        checksum, rsa,
        sym::SymmetricKeyAlgorithm,
    },
    packet::{PacketTrait, PublicKeyEncryptedSessionKey},
    types::{
        DecryptionKey, EskType, KeyDetails, Password, PkeskBytes, PlainSecretParams, PublicParams,
        SecretParams,
    },
};
use rand::{SeedableRng, rngs::ChaCha8Rng};

fn setup_bob() -> SignedSecretKey {
    let armored = std::fs::read_to_string("tests/draft-bre-openpgp-samples-00/bob.sec.asc")
        .expect("failed to read the key");
    let (key, _headers) =
        SignedSecretKey::from_armor_single(armored.as_bytes()).expect("failed to parse the key");
    key
}

fn setup_other_rsa_key() -> SignedSecretKey {
    let armored = std::fs::read_to_string("tests/unit-tests/hsm/alice-rsa4096.priv")
        .expect("failed to read the key");
    let (key, _headers) =
        SignedSecretKey::from_armor_single(armored.as_bytes()).expect("failed to parse the key");
    key
}

fn setup_with_checksum(key: &[u8]) -> Vec<u8> {
    let mut plaintext = key.to_vec();
    plaintext.extend_from_slice(&checksum::calculate_simple(key).to_be_bytes());
    plaintext
}

fn setup_rsa_pkesk(rng: &mut ChaCha8Rng, key: &impl KeyDetails, plaintext: &[u8]) -> PkeskBytes {
    let PublicParams::RSA(params) = key.public_params() else {
        panic!("expected an RSA key");
    };
    rsa::encrypt(rng, &params.key, plaintext).expect("failed to encrypt")
}

fn decrypt_with_whole_key(raw: &[u8], key: &SignedSecretKey) -> pgp::errors::Result<Vec<u8>> {
    decrypt_with_ring(raw, vec![key])
}

fn decrypt_with_ring(raw: &[u8], keys: Vec<&SignedSecretKey>) -> pgp::errors::Result<Vec<u8>> {
    let message = Message::from_bytes(raw)?;
    let ring = TheRing {
        secret_keys: keys,
        ..Default::default()
    };
    let (mut message, _) = message.decrypt_the_ring(ring, true)?;
    let data = message.as_data_vec()?;
    Ok(data)
}

#[test]
fn anonymous_seipdv2_decrypts_when_rsa_primary_key_accepts_garbage() {
    let bob = setup_bob();
    let raw = std::fs::read("tests/rsa_wrong_key_anonymous_seipdv2.pgp").unwrap();

    let message = Message::from_bytes(&raw[..]).unwrap();
    let Message::Encrypted { esk, .. } = &message else {
        panic!("expected an encrypted message");
    };
    let Esk::PublicKeyEncryptedSessionKey(pkesk) = &esk[0] else {
        panic!("expected a PKESK");
    };
    assert!(matches!(
        pkesk,
        PublicKeyEncryptedSessionKey::V6 {
            fingerprint: None,
            ..
        }
    ));
    let PkeskBytes::Rsa { mpi } = pkesk.values().unwrap() else {
        panic!("expected an RSA PKESK");
    };
    let SecretParams::Plain(PlainSecretParams::RSA(primary)) = bob.primary_key.secret_params()
    else {
        panic!("expected an unlocked RSA primary key");
    };
    let garbage = primary.decrypt(mpi).unwrap();
    let (key, sum) = garbage.split_last_chunk::<2>().unwrap();
    checksum::simple(*sum, key).unwrap();
    assert_eq!(key.len(), 148);

    assert_eq!(decrypt_with_whole_key(&raw, &bob).unwrap(), b"hello");
}

#[test]
fn anonymous_seipdv2_skips_session_key_of_another_cipher() {
    let mut rng = ChaCha8Rng::seed_from_u64(1);
    let bob = setup_bob();

    let mut builder = MessageBuilder::from_bytes("", b"hello".to_vec()).seipd_v2(
        &mut rng,
        SymmetricKeyAlgorithm::AES128,
        AeadAlgorithm::Ocb,
        ChunkSize::default(),
    );
    builder
        .encrypt_to_key_anonymous(&mut rng, &bob.secret_subkeys[0].public_key())
        .unwrap();
    let message = builder.to_vec(&mut rng).unwrap();

    let aes192_key = RawSessionKey::from(vec![7u8; 24]);
    let pkesk = PublicKeyEncryptedSessionKey::from_session_key_v6(
        &mut rng,
        &aes192_key,
        bob.primary_key.public_key(),
        true,
    )
    .unwrap();
    let mut raw = Vec::new();
    pkesk.to_writer_with_header(&mut raw).unwrap();
    raw.extend_from_slice(&message);

    let accepted = bob
        .primary_key
        .decrypt(&Password::empty(), pkesk.values().unwrap(), EskType::V6)
        .unwrap()
        .unwrap();
    assert_eq!(accepted, PlainSessionKey::V6 { key: aes192_key });

    assert_eq!(decrypt_with_whole_key(&raw, &bob).unwrap(), b"hello");
}

#[test]
fn anonymous_seipdv2_skips_session_key_of_another_cipher_from_another_key_in_the_ring() {
    let mut rng = ChaCha8Rng::seed_from_u64(4);
    let bob = setup_bob();
    let other = setup_other_rsa_key();

    let mut builder = MessageBuilder::from_bytes("", b"hello".to_vec()).seipd_v2(
        &mut rng,
        SymmetricKeyAlgorithm::AES128,
        AeadAlgorithm::Ocb,
        ChunkSize::default(),
    );
    builder
        .encrypt_to_key_anonymous(&mut rng, &bob.secret_subkeys[0].public_key())
        .unwrap();
    let message = builder.to_vec(&mut rng).unwrap();

    let aes256_key = RawSessionKey::from(vec![5u8; 32]);
    let pkesk = PublicKeyEncryptedSessionKey::from_session_key_v6(
        &mut rng,
        &aes256_key,
        other.secret_subkeys[0].public_key(),
        true,
    )
    .unwrap();
    let mut raw = Vec::new();
    pkesk.to_writer_with_header(&mut raw).unwrap();
    raw.extend_from_slice(&message);

    let accepted = other.secret_subkeys[0]
        .key
        .decrypt(&Password::empty(), pkesk.values().unwrap(), EskType::V6)
        .unwrap()
        .unwrap();
    assert_eq!(accepted, PlainSessionKey::V6 { key: aes256_key });

    assert_eq!(
        decrypt_with_ring(&raw, vec![&other, &bob]).unwrap(),
        b"hello"
    );
    assert_eq!(
        decrypt_with_ring(&raw, vec![&bob, &other]).unwrap(),
        b"hello"
    );
}

#[test]
fn v6_session_key_of_no_cipher_is_rejected() {
    let mut rng = ChaCha8Rng::seed_from_u64(2);
    let bob = setup_bob();
    let subkey = &bob.secret_subkeys[0];

    for (len, is_accepted) in [
        (0, false),
        (15, false),
        (16, true),
        (24, true),
        (32, true),
        (33, false),
    ] {
        let plaintext = setup_with_checksum(&vec![9u8; len]);
        let values = setup_rsa_pkesk(&mut rng, subkey.public_key(), &plaintext);
        let result = subkey
            .key
            .decrypt(&Password::empty(), &values, EskType::V6)
            .unwrap();
        assert_eq!(result.is_ok(), is_accepted, "length {len}");
    }
}

#[test]
fn v3_session_key_of_unknown_algorithm_is_rejected() {
    let mut rng = ChaCha8Rng::seed_from_u64(3);
    let bob = setup_bob();
    let subkey = &bob.secret_subkeys[0];

    let mut unknown = vec![200u8];
    unknown.extend_from_slice(&setup_with_checksum(&[]));
    let values = setup_rsa_pkesk(&mut rng, subkey.public_key(), &unknown);
    let result = subkey
        .key
        .decrypt(&Password::empty(), &values, EskType::V3_4)
        .unwrap();
    assert!(result.is_err());

    let mut aes128 = vec![u8::from(SymmetricKeyAlgorithm::AES128)];
    aes128.extend_from_slice(&setup_with_checksum(&[9u8; 16]));
    let values = setup_rsa_pkesk(&mut rng, subkey.public_key(), &aes128);
    let result = subkey
        .key
        .decrypt(&Password::empty(), &values, EskType::V3_4)
        .unwrap();
    assert!(result.is_ok());
}
