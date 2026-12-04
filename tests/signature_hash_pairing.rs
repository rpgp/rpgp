use std::fs::File;

use bytes::Bytes;
use pgp::{
    composed::{Deserializable, Message, SignedPublicKey, SignedSecretKey},
    crypto::hash::HashAlgorithm,
    packet::{
        LiteralData, OnePassSignature, PacketHeader, PacketTrait, Signature, SignatureConfig,
        SignatureType, SignatureVersion, Subpacket, SubpacketData,
    },
    ser::Serialize,
    types::{KeyDetails, Password, Tag, Timestamp},
};

const DATA: &[u8] = b"pay alice 10 EUR";
const CREATED: u32 = 1_700_000_000;

fn setup_key() -> (SignedSecretKey, SignedPublicKey) {
    let (sk, _) = SignedSecretKey::from_armor_single(
        File::open("tests/rfc9580/v4-ed25519-x25519/tsk.asc").unwrap(),
    )
    .unwrap();
    let pk = SignedPublicKey::from(sk.clone());
    (sk, pk)
}

fn sign(sk: &SignedSecretKey) -> Signature {
    let mut config =
        SignatureConfig::v4(SignatureType::Binary, sk.algorithm(), HashAlgorithm::Sha256);
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            CREATED,
        )))
        .unwrap(),
    ];
    config
        .sign(&sk.primary_key, &Password::empty(), DATA)
        .unwrap()
}

fn with_signature_of(config: SignatureConfig, source: &Signature) -> Signature {
    Signature::from_config(
        config,
        source.signed_hash_value().unwrap(),
        source.signature().unwrap().clone(),
    )
    .unwrap()
}

/// Returns an empty signature packet with a version no current OpenPGP specification defines.
fn unknown_version_signature() -> Signature {
    Signature::unknown(
        PacketHeader::new_fixed(Tag::Signature, 1),
        SignatureVersion::Other(99),
        Bytes::new(),
    )
}

/// Returns the data a v4 User ID certification signs (RFC 9580, section 5.2.4).
fn certified_data(key: &[u8], user_id: &[u8]) -> Vec<u8> {
    // The key: 0x99, its 2-octet length and its body.
    let mut data = vec![0x99];
    data.extend_from_slice(&u16::try_from(key.len()).unwrap().to_be_bytes());
    data.extend_from_slice(key);
    // The User ID: 0xB4, its 4-octet length and the User ID.
    data.push(0xB4);
    data.extend_from_slice(&u32::try_from(user_id.len()).unwrap().to_be_bytes());
    data.extend_from_slice(user_id);
    data
}

fn literal(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    LiteralData::from_bytes("", data.to_vec().into())
        .unwrap()
        .to_writer_with_header(&mut out)
        .unwrap();
    out
}

fn read(bytes: &[u8]) -> Message<'_> {
    let mut msg = Message::from_bytes(bytes).unwrap();
    msg.as_data_vec().unwrap();
    msg
}

/// A copy of a genuine signature with a forged creation time must not verify.
#[test]
fn forged_copy_after_unknown_signature_fails() {
    let (sk, pk) = setup_key();
    let genuine = sign(&sk);
    let mut config = genuine.config().unwrap().clone();
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            1_000_000_000,
        )))
        .unwrap(),
    ];
    let forged = with_signature_of(config, &genuine);

    let mut bytes = Vec::new();
    for signature in [&unknown_version_signature(), &genuine, &forged] {
        signature.to_writer_with_header(&mut bytes).unwrap();
    }
    bytes.extend(literal(DATA));
    let msg = read(&bytes);

    // Index 1 pairs the genuine hash with the genuine signature.
    // The copy at index 2 fails against its own hash.
    let verified = msg.verify_nested_explicit(1, &pk.primary_key).unwrap();
    assert_eq!(verified.created().map(|t| t.as_secs()), Some(CREATED));
    msg.verify_nested_explicit(2, &pk.primary_key).unwrap_err();
}

/// A public certification relabelled as a binary signature must not verify.
#[test]
fn certification_after_unknown_signature_fails() {
    let (_, pk) = setup_key();
    let user = &pk.details.users[0];
    let certification = &user.signatures[0];
    let mut config = certification.config().unwrap().clone();
    config.typ = SignatureType::Binary;
    let relabelled = with_signature_of(config, certification);

    // The literal data repeats the bytes the certification signs, so its hash matches.
    let certified = certified_data(&pk.primary_key.to_bytes().unwrap(), user.id.id());

    let mut bytes = Vec::new();
    for signature in [&unknown_version_signature(), certification, &relabelled] {
        signature.to_writer_with_header(&mut bytes).unwrap();
    }
    bytes.extend(literal(&certified));
    let msg = read(&bytes);

    // Only the type check rejects the certification, and the shift applied it to the
    // relabelled copy.
    for index in 0..3 {
        msg.verify_nested_explicit(index, &pk.primary_key)
            .unwrap_err();
    }
}

/// A one-pass signature without a hasher must still consume its trailing signature.
#[test]
fn one_pass_signature_without_hasher_keeps_its_signature() {
    let (sk, pk) = setup_key();
    let genuine = sign(&sk);
    let ops = |hash| {
        OnePassSignature::v3(
            SignatureType::Binary,
            hash,
            sk.algorithm(),
            sk.legacy_key_id(),
        )
    };

    // Trailing signatures pair with one-pass signatures in reverse order. The unknown
    // signature belongs to the first one-pass signature, the one without a hasher.
    let mut bytes = Vec::new();
    ops(HashAlgorithm::Private10)
        .to_writer_with_header(&mut bytes)
        .unwrap();
    ops(HashAlgorithm::Sha256)
        .to_writer_with_header(&mut bytes)
        .unwrap();
    bytes.extend(literal(DATA));
    genuine.to_writer_with_header(&mut bytes).unwrap();
    unknown_version_signature()
        .to_writer_with_header(&mut bytes)
        .unwrap();
    let msg = read(&bytes);

    msg.verify_nested_explicit(1, &pk.primary_key).unwrap();
}
