//! A certificate without a self-signature on its primary key must fail verification.

use std::fs::File;

use pgp::{
    composed::{Deserializable, SignedPublicKey, SignedSecretKey},
    packet::{PacketParser, PacketTrait},
    ser::Serialize,
    types::Tag,
};

/// Loads the certificate and returns it, and a copy without the signatures before the first tag.
fn load_and_strip(path: &str, tag: Tag) -> (SignedPublicKey, SignedPublicKey) {
    let (key, _) = SignedSecretKey::from_armor_single(File::open(path).unwrap()).unwrap();
    let cert = SignedPublicKey::from(key);

    let mut stripped = Vec::new();
    let mut is_before_tag = true;
    for packet in PacketParser::new(&*cert.to_bytes().unwrap()) {
        let packet = packet.unwrap();
        is_before_tag &= packet.tag() != tag;
        if !is_before_tag || packet.tag() != Tag::Signature {
            stripped.extend(packet.to_bytes().unwrap());
        }
    }

    (cert, SignedPublicKey::from_bytes(&*stripped).unwrap())
}

#[test]
fn v4_key_without_self_signature_fails() {
    let (cert, stripped) =
        load_and_strip("tests/rfc9580/v4-ed25519-x25519/tsk.asc", Tag::PublicSubkey);
    cert.verify_bindings().expect("valid key");

    assert!(stripped.details.users.is_empty());
    assert_eq!(stripped.public_subkeys.len(), 1);
    stripped.verify_bindings().expect_err("no self-signature");
}

#[test]
fn v6_key_without_direct_key_signature_fails() {
    let (cert, stripped) = load_and_strip("tests/rfc9580/v6-ed448-x448/tsk.asc", Tag::UserId);
    cert.verify_bindings().expect("valid key");

    assert_eq!(stripped.details.users.len(), 1);
    stripped
        .verify_bindings()
        .expect_err("no direct key signature");
}
