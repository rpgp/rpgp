//! Encryption and decryption with Elgamal (algorithm 16) subkeys.
//!
//! GnuPG 2.5.24 made the keys and messages in `tests/elgamal`. Each key is a DSA 2048 primary
//! with a 1024, 2048 or 3072-bit Elgamal subkey, and the 2048-bit key has the passphrase
//! `elgamal`. The `*.default.asc` messages use GnuPG's default OCB encryption. The
//! `*.seipdv1.asc` ones use SEIPDv1, made after dropping AEAD from the keys' preferences.

#![cfg(feature = "elgamal")]

use pgp::{
    composed::{
        DecryptionOptions, Deserializable, Message, MessageBuilder, SignedSecretKey, TheRing,
    },
    crypto::sym::SymmetricKeyAlgorithm,
    types::Password,
};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;

const PLAINTEXT: &str = "Hello, Elgamal.\n";

fn decrypt(key_file: &str, password: &str, msg: Message<'_>) -> pgp::errors::Result<String> {
    let (key, _) = SignedSecretKey::from_armor_file(key_file)?;
    let password = Password::from(password);
    let ring = TheRing {
        secret_keys: vec![&key],
        key_passwords: vec![&password],
        decrypt_options: DecryptionOptions::new().enable_gnupg_aead(),
        ..Default::default()
    };
    let (msg, _) = msg.decrypt_the_ring(ring, true)?;
    let mut msg = msg.decompress()?;
    Ok(msg.as_data_string()?)
}

fn decrypt_file(key_file: &str, password: &str, msg_file: &str) -> pgp::errors::Result<String> {
    let (msg, _) = Message::from_armor_file(msg_file)?;
    decrypt(key_file, password, msg)
}

#[test]
fn decrypts_gnupg_messages_to_elgamal_subkeys() {
    let _ = pretty_env_logger::try_init();

    for (bits, password) in [(1024, ""), (2048, "elgamal"), (3072, "")] {
        for format in ["default", "seipdv1"] {
            let key = format!("tests/elgamal/elg{bits}.sec.asc");
            let msg = format!("tests/elgamal/elg{bits}.{format}.asc");
            let plain =
                decrypt_file(&key, password, &msg).unwrap_or_else(|err| panic!("{msg}: {err:?}"));
            assert_eq!(plain, PLAINTEXT, "{msg}");
        }
    }
}

#[test]
fn decrypts_a_message_with_a_hidden_recipient() {
    let _ = pretty_env_logger::try_init();

    let plain = decrypt_file(
        "tests/elgamal/elg1024.sec.asc",
        "",
        "tests/elgamal/elg1024.hidden-recipient.asc",
    )
    .expect("decrypt");
    assert_eq!(plain, PLAINTEXT);
}

#[test]
fn decrypts_a_message_to_the_carol_sample_key() {
    let _ = pretty_env_logger::try_init();

    let plain =
        decrypt_file("tests/carol.sec.asc", "", "tests/elgamal/carol.asc").expect("decrypt");
    assert_eq!(plain, PLAINTEXT);
}

#[test]
fn rejects_the_wrong_elgamal_key() {
    let _ = pretty_env_logger::try_init();

    let result = decrypt_file(
        "tests/elgamal/elg2048.sec.asc",
        "elgamal",
        "tests/elgamal/elg1024.seipdv1.asc",
    );
    assert!(result.is_err());
}

#[test]
fn rejects_a_corrupted_session_key_instead_of_panicking() {
    let _ = pretty_env_logger::try_init();

    let original = std::fs::read("tests/elgamal/elg1024.seipdv1.gpg").unwrap();
    let plain = decrypt(
        "tests/elgamal/elg1024.sec.asc",
        "",
        Message::from_bytes(&original[..]).unwrap(),
    )
    .expect("the unmodified message decrypts");
    assert_eq!(plain, PLAINTEXT);

    // The PKESK starts with 3 header bytes and 10 bytes of version, key id and algorithm, followed
    // by two 1024-bit MPIs. Offset 50 lands in c1 and offset 200 in c2.
    for offset in [50, 200] {
        let mut corrupted = original.clone();
        corrupted[offset] ^= 0x01;
        let result = decrypt(
            "tests/elgamal/elg1024.sec.asc",
            "",
            Message::from_bytes(&corrupted[..]).unwrap(),
        );
        assert!(
            result.is_err(),
            "a flipped bit at offset {offset} must not decrypt"
        );
    }
}

#[test]
fn encrypts_to_elgamal_subkeys_and_decrypts_again() {
    let _ = pretty_env_logger::try_init();
    let mut rng = ChaCha8Rng::seed_from_u64(0);

    for (bits, password) in [(1024, ""), (2048, "elgamal"), (3072, "")] {
        let key_file = format!("tests/elgamal/elg{bits}.sec.asc");
        let (key, _) = SignedSecretKey::from_armor_file(&key_file).unwrap();
        let public = key.to_public_key();

        let mut builder = MessageBuilder::from_bytes("", PLAINTEXT.as_bytes())
            .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
        builder
            .encrypt_to_key(&mut rng, &public.public_subkeys[0])
            .unwrap();
        let encrypted = builder.to_vec(&mut rng).unwrap();

        let msg = Message::from_bytes(&encrypted[..]).unwrap();
        let plain =
            decrypt(&key_file, password, msg).unwrap_or_else(|err| panic!("{bits}: {err:?}"));
        assert_eq!(plain, PLAINTEXT, "{bits}");
    }
}
