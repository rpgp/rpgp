#[macro_use]
extern crate log;
#[macro_use]
extern crate pretty_assertions;
#[macro_use]
extern crate smallvec;

use std::{fs::File, io::Read, path::Path};

use buffer_redux::BufReader;
use pgp::{
    armor,
    composed::{
        Deserializable, DetachedSignature, Message, MessageBuilder, PublicOrSecret,
        SignedPublicKey, SignedSecretKey,
    },
    crypto::{
        aead::{AeadAlgorithm, ChunkSize},
        ecdh,
        ecdsa::SecretKey as ECDSASecretKey,
        hash::HashAlgorithm,
        public_key::PublicKeyAlgorithm,
        sym::SymmetricKeyAlgorithm,
    },
    errors::Error,
    packet::{
        KeyFlags, KnownFeatures, PacketHeader, PacketTrait, Signature, SignatureConfig,
        SignatureType, Subpacket, SubpacketData, UserAttribute, UserId,
    },
    ser::Serialize,
    types::{
        CompressionAlgorithm, DecryptionKey, EcdhPublicParamsCurve, EskType, Fingerprint, Imprint,
        KeyDetails, KeyId, KeyVersion, Mpi, PacketHeaderVersion, PacketLength, Password,
        PkeskBytes, PlainSecretParams, PublicParams, S2kParams, SecretParams, SignedUser,
        StringToKey, Tag, Timestamp,
    },
};
use rand::{SeedableRng, rngs::ChaCha20Rng};
use rsa::traits::PublicKeyParts;
use testresult::TestResult;

fn read_file<P: AsRef<Path> + ::std::fmt::Debug>(path: P) -> File {
    // Open the path in read-only mode, returns `io::Result<File>`
    match File::open(&path) {
        // The `description` method of `io::Error` returns a string that
        // describes the error
        Err(why) => panic!("couldn't open {path:?}: {why}"),
        Ok(file) => file,
    }
}

fn get_test_key(name: &str) -> File {
    read_file(Path::new("./tests/openpgp-interop/testcases/keys").join(name))
}

#[derive(Debug, Default, PartialEq, Eq, Clone)]
struct DumpResult {
    valid_count: usize,
    parse_err_count: usize,
    verify_err_count: usize,
    unimpl_count: usize,
    total_count: usize,
}

fn test_parse_dump(i: usize, expected: DumpResult) {
    let _ = pretty_env_logger::try_init();

    let f = Path::new("./tests/tests/sks-dump/").join(format!("000{i}.pgp"));

    let mut actual = DumpResult::default();

    for (j, key) in SignedPublicKey::from_file_many(f).unwrap().enumerate() {
        if j % 1000 == 0 {
            warn!("key {i}: {j}");
        }
        actual.total_count += 1;
        let key = match key {
            Ok(ref key) => key,
            Err(err) => {
                warn!("parsing failed: {i}:{j}: {err:?}");
                actual.parse_err_count += 1;
                continue;
            }
        };

        if let Err(err) = key.verify_bindings() {
            match err {
                // Skip these for now
                Error::Unimplemented { message, .. } => {
                    warn!("unimplemented: {i}:{j} {message:?}");
                    actual.unimpl_count += 1;
                }
                _ => {
                    warn!(
                        "verification failed: {}:{}: public key {}: {:?}",
                        i,
                        j,
                        hex::encode(key.legacy_key_id()),
                        err
                    );
                    actual.verify_err_count += 1;
                }
            }
            continue;
        }

        // roundtrip
        {
            // serialize and check we get the same thing
            let serialized = key.to_armored_bytes(None.into()).unwrap();

            // and parse them again
            let (key2, _headers) =
                SignedPublicKey::from_string(std::str::from_utf8(&serialized[..]).unwrap())
                    .expect("failed to parse round2 - string");

            if key != &key2 {
                warn!(
                    "roundtrip not possible: {}:{}: {}",
                    i,
                    j,
                    hex::encode(key.legacy_key_id())
                );
                actual.parse_err_count += 1;
                continue;
            }

            // and parse them again (buffered)
            let (key2, _headers) = SignedPublicKey::from_armor_single(&serialized[..])
                .expect("failed to parse round2 - bytes");
            assert_eq!(key, &key2, "bytes");
        }

        actual.valid_count += 1;
    }

    assert_eq!(expected, actual);
}

macro_rules! parse_dumps {
    ( $( ($name:ident, $num:expr, $count:expr, $unimpl:expr, $parse_err:expr, $verify_err:expr, $total:expr), )* ) => {
        $(
            #[test]
            #[ignore]
            fn $name() {
                test_parse_dump($num, DumpResult {
                    valid_count: $count,
                    unimpl_count: $unimpl,
                    parse_err_count: $parse_err,
                    verify_err_count: $verify_err,
                    total_count: $total,
                });
            }
        )*
    };
}

parse_dumps!(
    (
        test_parse_dumps_0,
        0,
        17_608,
        // Hash::Other(4)
        0,
        23,
        3362,
        20_993
    ),
    (
        test_parse_dumps_1,
        1,
        17_457,
        // - Hash::Other(4)
        // - Elgamal verify
        6,
        11,
        3522,
        20_996
    ),
    (
        test_parse_dumps_2,
        2,
        17_483,
        // - Hash::Other(4)
        // - Hash::Other(5)
        // - Elgamal verify
        3,
        20,
        3485,
        20_991
    ),
    (
        test_parse_dumps_3,
        3,
        17_560,
        // - Hash::Other(4)
        // - Elgamal verify
        5,
        13,
        3420,
        20_998
    ),
    (
        test_parse_dumps_4,
        4,
        17_499,
        // - Elgamal verify - gets hidden?
        2,
        7,
        3484,
        20_992
    ),
    (
        test_parse_dumps_5,
        5,
        17_533,
        // - Hash::Other(4)
        // - Elgamal verify
        7,
        19,
        3443,
        21_002
    ),
    (
        test_parse_dumps_6,
        6,
        17_588,
        // - Elgamal verify
        1,
        14,
        3392,
        20_995
    ),
    (
        test_parse_dumps_7,
        7,
        17_609,
        // - Elgamal verify
        3,
        17,
        3377,
        21_006
    ),
    (
        test_parse_dumps_8,
        8,
        17_619,
        // - Hash::Other(5)
        // - Elgamal verify
        5,
        10,
        3367,
        21_001
    ),
    (
        test_parse_dumps_9,
        9,
        17_467,
        // - Hash::Other(5)
        // - Elgamal verify
        2,
        21,
        3519,
        21_009
    ),
);

#[test]
fn test_parse_gnupg_v1() {
    let _ = pretty_env_logger::try_init();

    for i in 1..5 {
        let name = format!("gnupg-v1-00{i}.asc");
        let mut file = get_test_key(&name);
        let mut buf = vec![];
        file.read_to_end(&mut buf).unwrap();

        let input = ::std::str::from_utf8(buf.as_slice()).expect("failed to convert to string");
        let (pk, headers) = SignedPublicKey::from_string(input).expect("failed to parse key");
        match pk.verify_bindings() {
            // Skip these for now
            Err(Error::Unimplemented { message, .. }) => {
                warn!("verification failed: {message:?}");
            }
            Err(err) => panic!("{err:?}"),
            // all good
            Ok(_) => {}
        }

        // serialize and check we get the same thing
        let serialized = pk.to_armored_bytes(Some(&headers).into()).unwrap();

        // and parse them again
        let (pk2, headers2) =
            SignedPublicKey::from_armor_single(&serialized[..]).expect("failed to parse round2");
        assert_eq!(headers, headers2);
        assert_eq!(pk, pk2);
    }
}

#[test]
fn test_parse_openpgp_sample_rsa_private() {
    let p = Path::new("./tests/openpgp/samplekeys/rsa-primary-auth-only.sec.asc");
    let mut file = read_file(p.to_path_buf());

    let mut buf = vec![];
    file.read_to_end(&mut buf).expect("failed to read file");

    let input = ::std::str::from_utf8(buf.as_slice()).expect("failed to convert to string");
    let (key, _headers) = SignedSecretKey::from_string(input).expect("failed to parse key");
    key.verify_bindings().expect("invalid key");

    let pkey = key.primary_key;
    assert_eq!(pkey.version(), KeyVersion::V4);
    assert_eq!(pkey.algorithm(), PublicKeyAlgorithm::RSA);

    assert_eq!(
        pkey.secret_params().checksum(),
        hex::decode("2c46").expect("failed hex encoding")
    );

    pkey.unlock(&"".into(), |_pub_params, unlocked_key| {
        match unlocked_key {
            PlainSecretParams::RSA(_k) => {}
            _ => panic!("unexpected params type {unlocked_key:?}"),
        }
        Ok(())
    })
    .expect("failed to unlock")
    .unwrap();

    let pub_key = pkey.public_key();
    assert_eq!(pub_key.legacy_key_id(), pkey.legacy_key_id());
}

#[test]
fn test_parse_details() {
    let _ = pretty_env_logger::try_init();

    let file = File::open("./tests/openpgp-interop/testcases/keys/gnupg-v1-003.asc").unwrap();
    let (key, _headers) = SignedPublicKey::from_armor_single(file).expect("failed to parse key");
    key.verify_bindings().expect("invalid key");

    assert_eq!(
        hex::encode(key.primary_key.fingerprint().as_bytes()),
        "56c65c513a0d1b9cff532d784c073ae0c8445c0c"
    );

    assert_eq!(
        key.primary_key.legacy_key_id().as_ref(),
        &hex::decode("4c073ae0c8445c0c").unwrap()[..]
    );

    let primary_n = Mpi::from_slice(&hex::decode("a54cfa9142fb75265322055b11f750f49af37b64c67ad830ed7443d6c20477b0492ee9090e4cb8b0c2c5d49e87dff5ac801b1aaadb319eee9d3d29b25bd9aa634b126c0e5da4e66b414e9dbdde5dea0e38c5bfe7e5f7fdb9f4c1b1f39ed892dd4e0873a0df66ff46fd9236d291c276ce69fb972f5ef24746b6794a0f70e0694667b9de57353330c732733cc6d5f24cd772c5c7d5bdb77dc0a5b6e9d3ee0372146778cda6144976e33066fc57bfb515ef397b3aa882c0bde02d19f7a32df7b1195cb0f32e6e7455ac199fa434355f0fa43230e5237e9a6e0ff6ad5b21b4d892c6fc3842788ba48b020ee85edd135cff2808780e834b5d94cc2c2b5fa747167a20814589d7f030ee9f8a669737bdb063e6b0b88ab0fd7454c03f69678a1dd99442cfd0bf620bc5b6896cd6e2b51fdecf54c7e6368c11c70f302444ec9d5a17ceaacb4a9ac3c37db3478f8fb04a679f0957a3697e8d90152008927c751b34160c72e757efc85053dd86738931fd351cf134266e436efd64a14b35869040108082847f7f5215628e7f66513809ae0f66ea73d01f5fd965142cdb7860276d4c20faf716c40ae0632d3b180137438cb95257327607038fb3b82f76556e8dd186b77c2f51b0bfdd7552f168f2c4eb90844fdc05cf239a57690225903399783ad3736891edb87745a1180e04741526384045c2de03c463c43b27d5ab7ffd6d0ecccc249f").unwrap());

    let pk = key.primary_key;
    assert_eq!(pk.version(), KeyVersion::V4);
    assert_eq!(pk.algorithm(), PublicKeyAlgorithm::RSA);

    match pk.public_params() {
        PublicParams::RSA(public_params) => {
            assert_eq!(Mpi::from(public_params.key.n().clone()), primary_n);
            assert_eq!(public_params.key.e(), &rsa::BoxedUint::from(0x0001_0001u64));
        }
        _ => panic!("wrong public params: {:?}", pk.public_params()),
    }

    assert_eq!(pk.created_at(), Timestamp::from_secs(14_0207_0261));
    assert_eq!(pk.legacy_v3_expiration_days(), None);

    // TODO: examine subkey details
    assert_eq!(key.public_subkeys.len(), 1, "missing subkey");

    let issuer = Subpacket::regular(SubpacketData::IssuerKeyId(KeyId::from([
        0x4C, 0x07, 0x3A, 0xE0, 0xC8, 0x44, 0x5C, 0x0C,
    ])))
    .unwrap();
    let mut key_flags = KeyFlags::default();
    key_flags.set_certify(true);
    key_flags.set_sign(true);

    let p_sym_algs = smallvec![
        SymmetricKeyAlgorithm::AES256,
        SymmetricKeyAlgorithm::AES192,
        SymmetricKeyAlgorithm::AES128,
        SymmetricKeyAlgorithm::CAST5,
        SymmetricKeyAlgorithm::TripleDES,
    ];
    let p_com_algs = smallvec![
        CompressionAlgorithm::ZLIB,
        CompressionAlgorithm::BZip2,
        CompressionAlgorithm::ZIP,
    ];
    let p_hash_algs = smallvec![
        HashAlgorithm::Sha256,
        HashAlgorithm::Sha1,
        HashAlgorithm::Sha384,
        HashAlgorithm::Sha512,
        HashAlgorithm::Sha224,
    ];

    let packet_header = PacketHeader::from_parts(
        PacketHeaderVersion::Old,
        Tag::Signature,
        PacketLength::Fixed(568),
    )
    .unwrap();
    let sig1 = Signature::v4(
        packet_header,
        SignatureType::CertPositive,
        PublicKeyAlgorithm::RSA,
        HashAlgorithm::Sha1,
        [0x7c, 0x63],
        vec![Mpi::from_slice(&[
            0x15, 0xb5, 0x4f, 0xca, 0x11, 0x7f, 0x1b, 0x1d, 0xc0, 0x7a, 0x05, 0x97, 0x25, 0x10,
            0x4b, 0x6a, 0x76, 0x12, 0xf8, 0x89, 0x48, 0x76, 0x74, 0xeb, 0x8b, 0x22, 0xcf, 0xeb,
            0x95, 0x80, 0x70, 0x97, 0x1b, 0x92, 0x7e, 0x35, 0x8f, 0x5d, 0xc8, 0xae, 0x22, 0x0d,
            0x19, 0xdd, 0xd3, 0x38, 0x6c, 0xbb, 0x2f, 0x25, 0xa7, 0xcb, 0x8d, 0x2d, 0x11, 0x6b,
            0x05, 0xc5, 0x77, 0xce, 0xa8, 0x86, 0xa0, 0xfc, 0xb5, 0x43, 0x26, 0x70, 0xec, 0x26,
            0xdf, 0x56, 0x1c, 0xff, 0xe1, 0xe9, 0x13, 0x72, 0x18, 0xae, 0x7f, 0xf8, 0x1c, 0x0f,
            0x5f, 0x2e, 0x37, 0xb5, 0xdf, 0xd9, 0x6b, 0x17, 0x8c, 0x87, 0xc7, 0x30, 0x75, 0x7f,
            0x25, 0xb3, 0xbf, 0xfa, 0xcd, 0x93, 0xe6, 0x93, 0x31, 0xba, 0x06, 0x14, 0x91, 0xbf,
            0x8a, 0xf2, 0x15, 0x80, 0xac, 0xdd, 0xc9, 0xaf, 0x8e, 0xf7, 0xbd, 0x95, 0x77, 0x3b,
            0xb8, 0x02, 0x1a, 0x29, 0x9b, 0x96, 0x01, 0xd9, 0x28, 0x76, 0xa4, 0xb4, 0xf0, 0x2a,
            0x18, 0x1b, 0x76, 0x70, 0xa0, 0x5f, 0x39, 0x54, 0xc1, 0x9e, 0x5d, 0x77, 0x1f, 0x43,
            0x61, 0x84, 0x0e, 0xed, 0x4e, 0x86, 0x9f, 0x99, 0x57, 0xe1, 0x69, 0x27, 0xd6, 0xfc,
            0x0b, 0x46, 0x98, 0x31, 0x89, 0xe5, 0xc8, 0xc6, 0xc9, 0x89, 0x08, 0x49, 0x3a, 0xd2,
            0xff, 0x56, 0x2c, 0xe0, 0xf6, 0x7f, 0xb0, 0x72, 0x23, 0xf1, 0x52, 0x3c, 0x5f, 0x8d,
            0x81, 0xc4, 0xd0, 0xba, 0xd5, 0x6d, 0x57, 0x71, 0x46, 0xc6, 0x85, 0xe6, 0x35, 0xfa,
            0x12, 0x09, 0x8f, 0x30, 0x0d, 0x7e, 0x78, 0xc0, 0x0c, 0xc2, 0xd5, 0x20, 0x3e, 0xd0,
            0x03, 0x28, 0x01, 0x06, 0xf2, 0xef, 0x93, 0xf8, 0x09, 0x1d, 0xf8, 0x4f, 0x61, 0xe0,
            0xdc, 0x03, 0x4b, 0x70, 0xbd, 0x15, 0x6f, 0xf0, 0x72, 0xeb, 0x93, 0xb2, 0x65, 0x5a,
            0x65, 0xea, 0xf5, 0x05, 0xcb, 0x97, 0x89, 0xa3, 0xf7, 0x95, 0xdf, 0x26, 0xae, 0xae,
            0x1c, 0x71, 0xfe, 0x8c, 0x83, 0xda, 0x30, 0x69, 0xfd, 0x10, 0x28, 0x22, 0xd7, 0x9d,
            0x02, 0xe2, 0x2d, 0xb3, 0x31, 0x34, 0x9c, 0x0f, 0x4a, 0xf6, 0xff, 0x77, 0xeb, 0x64,
            0xa1, 0x6e, 0x97, 0x07, 0xbf, 0x66, 0x92, 0xec, 0xce, 0x65, 0xe3, 0x55, 0x73, 0x33,
            0x6a, 0xb9, 0xed, 0x5d, 0xdd, 0x36, 0x41, 0x2e, 0xc9, 0xea, 0x1c, 0x3f, 0x9d, 0x0c,
            0x95, 0x22, 0xa8, 0x46, 0xcd, 0x25, 0xf1, 0xd4, 0x5d, 0x70, 0x48, 0xca, 0x85, 0x53,
            0xe2, 0xcd, 0x2e, 0x45, 0x7f, 0xeb, 0x98, 0x21, 0x95, 0xfa, 0xa9, 0x8a, 0x6b, 0x3e,
            0x56, 0x82, 0x4e, 0x16, 0xf6, 0xab, 0x6e, 0xfd, 0x7c, 0x96, 0xf1, 0x15, 0xab, 0x50,
            0x80, 0x19, 0xbb, 0x46, 0x98, 0x18, 0x58, 0x4e, 0x98, 0xc5, 0x58, 0x23, 0x41, 0x89,
            0xeb, 0xb9, 0x21, 0x74, 0x56, 0xeb, 0xfe, 0x68, 0x5e, 0x79, 0xde, 0x12, 0x07, 0xfb,
            0xfa, 0x13, 0xe3, 0x44, 0x33, 0xfb, 0x22, 0xa7, 0x83, 0x37, 0xf0, 0x9f, 0xf8, 0xd7,
            0xc2, 0xab, 0x6e, 0x2b, 0x51, 0xda, 0x47, 0xe0, 0x3b, 0x3f, 0xdb, 0x2a, 0x4a, 0x22,
            0xb4, 0xfb, 0xa0, 0x32, 0xb6, 0x9d, 0x37, 0xeb, 0x82, 0x3d, 0xbb, 0x2d, 0x8f, 0x13,
            0xbf, 0x28, 0xe1, 0x0e, 0x01, 0x6f, 0x7c, 0x6e, 0x52, 0x78, 0x88, 0xb5, 0xf3, 0x28,
            0x51, 0x9c, 0x07, 0x1b, 0x29, 0x60, 0xda, 0x27, 0x56, 0xe1, 0x88, 0x97, 0x1c, 0xf3,
            0x1d, 0x64, 0x28, 0x14, 0xf6, 0xf7, 0x29, 0x53, 0x95, 0x9a, 0x1e, 0x51, 0x75, 0x03,
            0xbd, 0x1f, 0x26, 0x92, 0xda, 0x85, 0x52, 0x71, 0x15, 0x9d, 0x7e, 0xa4, 0x7e, 0xc2,
            0xd1, 0xcd, 0xb4, 0x56, 0xb3, 0x9a, 0x92, 0x0c, 0x4c, 0x0e, 0x40, 0x8d, 0xf3, 0x4d,
            0xb9, 0x49, 0x6f, 0x55, 0xc6, 0xb9, 0xf5, 0x1a,
        ])]
        .into(),
        vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(
                Timestamp::from_secs(1402070261), // "2014-06-06T15:57:41Z"
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(key_flags.clone())).unwrap(),
            Subpacket::regular(SubpacketData::PreferredSymmetricAlgorithms(
                p_sym_algs.clone(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::PreferredHashAlgorithms(p_hash_algs.clone()))
                .unwrap(),
            Subpacket::regular(SubpacketData::PreferredCompressionAlgorithms(
                p_com_algs.clone(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::Features(KnownFeatures::from(0x01).into())).unwrap(),
            Subpacket::regular(SubpacketData::KeyServerPreferences(smallvec![128])).unwrap(),
        ],
        vec![issuer.clone()],
    );

    let u1 = SignedUser::new(
        UserId::from_str(
            PacketHeaderVersion::Old,
            "john doe (test) <johndoe@example.com>",
        )
        .unwrap(),
        vec![sig1],
    );

    let packet_header = PacketHeader::from_parts(
        PacketHeaderVersion::Old,
        Tag::Signature,
        PacketLength::Fixed(568),
    )
    .unwrap();
    let sig2 = Signature::v4(
        packet_header,
        SignatureType::CertPositive,
        PublicKeyAlgorithm::RSA,
        HashAlgorithm::Sha1,
        [0xca, 0x6c],
        vec![Mpi::from_slice(&[
            0x49, 0xa0, 0xb5, 0x41, 0xbd, 0x33, 0xa8, 0xda, 0xda, 0x6e, 0xb1, 0xe5, 0x28, 0x74,
            0x18, 0xee, 0x39, 0xc8, 0x8d, 0xfd, 0x39, 0xe8, 0x3b, 0x09, 0xdc, 0x9d, 0x04, 0x91,
            0x5d, 0x66, 0xb8, 0x1d, 0x04, 0x0a, 0x90, 0xe7, 0xa6, 0x84, 0x9b, 0xb1, 0x06, 0x4f,
            0x3f, 0xaa, 0xc5, 0x64, 0x53, 0xf8, 0xaf, 0xe1, 0xaa, 0x6f, 0xba, 0x9d, 0xd4, 0xa0,
            0x58, 0xc4, 0x39, 0x39, 0xee, 0xb6, 0xcd, 0x7d, 0xd4, 0x04, 0xab, 0xa2, 0x30, 0x3d,
            0xab, 0xf5, 0xb1, 0x2c, 0x28, 0xa7, 0xd7, 0xba, 0x59, 0x0c, 0xe9, 0xa2, 0xe9, 0x40,
            0x76, 0xcd, 0xce, 0xf5, 0x77, 0x7d, 0xf5, 0x0c, 0x90, 0x8b, 0x13, 0x44, 0xb4, 0xe1,
            0x1d, 0xf2, 0x41, 0x71, 0xd6, 0xb0, 0x90, 0xed, 0x97, 0x5c, 0x6b, 0x60, 0x4b, 0xb6,
            0xda, 0xb4, 0x19, 0xb5, 0x26, 0x35, 0xbe, 0xed, 0xda, 0x6e, 0x14, 0x91, 0x77, 0x76,
            0x52, 0x78, 0xbb, 0xe1, 0xfa, 0x25, 0x34, 0xcb, 0x55, 0x0a, 0x25, 0x61, 0x43, 0x3a,
            0x45, 0xae, 0x6b, 0xe9, 0x26, 0xa8, 0x56, 0x62, 0xd4, 0x27, 0x1f, 0xb7, 0x6c, 0xdc,
            0xd6, 0x3c, 0x2c, 0x52, 0x6c, 0xae, 0x84, 0x9b, 0xc1, 0x30, 0x15, 0xe8, 0xa1, 0x69,
            0x33, 0x9d, 0xe1, 0x3d, 0xba, 0x6f, 0x34, 0xa7, 0x65, 0x98, 0x86, 0x81, 0x7c, 0x08,
            0x9c, 0x6a, 0xb7, 0x39, 0x93, 0xe7, 0x93, 0x43, 0x08, 0x83, 0xea, 0x43, 0x95, 0xf2,
            0x6c, 0x16, 0x02, 0x1b, 0xb9, 0xbb, 0xe5, 0x69, 0xf1, 0x6a, 0xd0, 0xc5, 0xa6, 0x77,
            0x33, 0x42, 0xe1, 0x40, 0x01, 0x2a, 0x92, 0x9d, 0x27, 0xb3, 0x75, 0x2d, 0x67, 0xd4,
            0xec, 0x77, 0xc5, 0xaa, 0x49, 0xe3, 0x62, 0x9d, 0x92, 0xaa, 0x74, 0x38, 0xec, 0x72,
            0x3c, 0x54, 0x3d, 0xa9, 0x9e, 0x52, 0x6e, 0x58, 0xd5, 0x22, 0x3c, 0x40, 0xaf, 0xc8,
            0x25, 0xda, 0x5f, 0x6b, 0xb8, 0x63, 0x43, 0x1d, 0x2d, 0x6c, 0x14, 0x9a, 0xe4, 0x7c,
            0xce, 0xc7, 0x27, 0x1f, 0xc2, 0x77, 0xc0, 0x6e, 0x10, 0xfb, 0x79, 0x8b, 0x2e, 0x5a,
            0x25, 0x4e, 0x60, 0x41, 0xbb, 0xcf, 0x08, 0x92, 0x24, 0x98, 0x58, 0xec, 0xc5, 0xcc,
            0xd5, 0x61, 0xe0, 0x86, 0x3b, 0x9d, 0xad, 0x00, 0x58, 0x81, 0x33, 0x10, 0x17, 0x35,
            0x5c, 0x10, 0x66, 0x2b, 0x0d, 0x36, 0x18, 0x76, 0x92, 0x7b, 0xd4, 0xe9, 0x40, 0x22,
            0x92, 0x69, 0xea, 0xc3, 0x8f, 0xf2, 0x45, 0x36, 0xa3, 0xa5, 0x70, 0xcd, 0xb9, 0xc2,
            0x09, 0x02, 0x4b, 0x3f, 0xa1, 0x78, 0x54, 0xc1, 0xc3, 0xfd, 0xec, 0x97, 0x80, 0xac,
            0x4a, 0x83, 0x45, 0x35, 0x0d, 0x6d, 0x73, 0xb8, 0xe9, 0xa0, 0xf0, 0x44, 0x47, 0xa9,
            0xd2, 0xb9, 0x25, 0xd1, 0xb2, 0xda, 0xcb, 0x7a, 0x63, 0x2f, 0x46, 0xaf, 0x3e, 0x61,
            0x11, 0xfc, 0xe1, 0xfd, 0x88, 0xb4, 0xdb, 0x69, 0xd1, 0x19, 0x3f, 0x48, 0x67, 0x2a,
            0xe6, 0xf2, 0x4d, 0x1a, 0xdd, 0x8d, 0xab, 0xd1, 0x79, 0x12, 0xee, 0xb3, 0x21, 0xe8,
            0x91, 0xdb, 0x91, 0x47, 0xab, 0x0c, 0x5b, 0x68, 0x60, 0x1a, 0x05, 0x4d, 0xe0, 0xe8,
            0x66, 0x63, 0x3d, 0xe9, 0x35, 0xb0, 0x94, 0x66, 0x01, 0x5f, 0x21, 0x1a, 0x74, 0xc6,
            0x43, 0xce, 0xc1, 0xf8, 0x96, 0x51, 0x76, 0x20, 0xaa, 0x7b, 0x6e, 0xf0, 0x86, 0x47,
            0x41, 0x3c, 0x8a, 0xb1, 0x27, 0x07, 0x20, 0x34, 0xa7, 0xe7, 0x4a, 0x50, 0xed, 0x25,
            0xf2, 0xaf, 0xa6, 0x94, 0x72, 0xde, 0x0f, 0x43, 0x74, 0x22, 0x6d, 0x02, 0x7b, 0x6f,
            0x5a, 0xe8, 0x4a, 0x93, 0x98, 0xf3, 0xe2, 0xdb, 0xbc, 0x9f, 0xb1, 0x83, 0x92, 0x8b,
            0xba, 0x8b, 0xe0, 0xe4, 0x6b, 0x77, 0x0f, 0x35, 0xcb, 0x3f, 0x3e, 0xf5, 0x98, 0x37,
            0x99, 0xed, 0x79, 0xd8, 0x76, 0xdf, 0x13, 0x9e,
        ])]
        .into(),
        vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(
                Timestamp::from_secs(1402071706), // 2014-06-06T16:21:46Z
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(key_flags.clone())).unwrap(),
            Subpacket::regular(SubpacketData::PreferredSymmetricAlgorithms(
                p_sym_algs.clone(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::PreferredHashAlgorithms(p_hash_algs.clone()))
                .unwrap(),
            Subpacket::regular(SubpacketData::PreferredCompressionAlgorithms(
                p_com_algs.clone(),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::Features(KnownFeatures::from(0x01).into())).unwrap(),
            Subpacket::regular(SubpacketData::KeyServerPreferences(smallvec![128])).unwrap(),
        ],
        vec![issuer.clone()],
    );

    let u2 = SignedUser::new(
        UserId::from_str(
            PacketHeaderVersion::Old,
            "john doe <johndoe@seconddomain.com>",
        )
        .unwrap(),
        vec![sig2],
    );

    assert_eq!(key.details.users.len(), 2);
    assert_eq!(key.details.users[0], u1);
    assert_eq!(key.details.users[1], u2);
    assert_eq!(key.details.user_attributes.len(), 1);
    let ua = &key.details.user_attributes[0];
    match &ua.attr {
        UserAttribute::Image { data, .. } => {
            assert_eq!(data.len(), 1156);
        }
        _ => panic!("not here"),
    }

    let packet_header = PacketHeader::from_parts(
        PacketHeaderVersion::Old,
        Tag::Signature,
        PacketLength::Fixed(568),
    )
    .unwrap();
    let sig3 = Signature::v4(
        packet_header,
        SignatureType::CertPositive,
        PublicKeyAlgorithm::RSA,
        HashAlgorithm::Sha1,
        [0x02, 0x0c],
        vec![Mpi::from_slice(&[
            0x5b, 0x4b, 0xeb, 0xff, 0x1a, 0x89, 0xc2, 0xe1, 0x80, 0x20, 0x26, 0x3b, 0xf4, 0x4d,
            0x2d, 0x46, 0xba, 0x96, 0x78, 0xb2, 0x88, 0xf8, 0xf9, 0xd5, 0xf1, 0x5f, 0x7d, 0x45,
            0xeb, 0xbc, 0x25, 0x2e, 0x1b, 0x2f, 0x8e, 0xd4, 0xa9, 0x6e, 0x64, 0xfa, 0x97, 0x09,
            0xab, 0xd2, 0xab, 0x50, 0x04, 0x09, 0xa9, 0x33, 0x62, 0x00, 0xb8, 0x38, 0xf5, 0x53,
            0xb8, 0xe9, 0x43, 0xed, 0x59, 0x7f, 0x2f, 0xf9, 0x8f, 0xc7, 0xe1, 0xbb, 0x78, 0xdc,
            0xec, 0x12, 0x1a, 0xec, 0x17, 0x52, 0x86, 0xba, 0x2a, 0x1f, 0xd5, 0x2a, 0x99, 0x63,
            0x1c, 0x2f, 0x28, 0xa1, 0xb2, 0x9c, 0xb9, 0x76, 0x06, 0x06, 0x28, 0xc6, 0xe9, 0xbf,
            0xdb, 0x36, 0x87, 0xbe, 0x9e, 0xc7, 0x74, 0x7d, 0x4d, 0x5b, 0x10, 0x5c, 0x46, 0x65,
            0x20, 0x76, 0x0b, 0x5c, 0xc3, 0xe8, 0xe1, 0x55, 0xbb, 0xaf, 0x94, 0x6f, 0x44, 0x92,
            0xd5, 0xb5, 0x87, 0xc0, 0x42, 0x77, 0x5e, 0xc2, 0x04, 0x7e, 0x3d, 0x32, 0x60, 0x0f,
            0x26, 0x5c, 0x71, 0xd9, 0xaa, 0xa3, 0x2f, 0xe0, 0x65, 0xd3, 0xd2, 0xd0, 0x3e, 0x72,
            0xd3, 0x7c, 0xbe, 0x71, 0x94, 0xc3, 0xb5, 0x52, 0x1a, 0x9f, 0x72, 0x06, 0xb0, 0x0f,
            0xc9, 0xbb, 0x8a, 0xf3, 0xcf, 0xf6, 0x09, 0xd7, 0x63, 0x3d, 0x6b, 0x7c, 0xbc, 0x8b,
            0x05, 0x01, 0x1f, 0x22, 0x31, 0xf9, 0x8e, 0x53, 0xc8, 0xb8, 0x7b, 0x9e, 0x96, 0xc2,
            0xe5, 0x09, 0xac, 0xa5, 0xf4, 0xb8, 0xdb, 0xea, 0xdd, 0x79, 0x44, 0x17, 0x57, 0xa9,
            0x4d, 0xf5, 0xb9, 0x34, 0xcd, 0xc1, 0x3f, 0xeb, 0xe3, 0x6a, 0x80, 0x5c, 0xac, 0x83,
            0xcc, 0xf4, 0x7c, 0xbf, 0xac, 0xfd, 0x29, 0xee, 0x1f, 0x34, 0xc0, 0x4a, 0x08, 0x10,
            0x24, 0xe7, 0x04, 0x25, 0x3a, 0x7f, 0xff, 0x4b, 0x64, 0xc1, 0xf9, 0x7e, 0xc1, 0xb3,
            0xc1, 0x25, 0x0f, 0xf1, 0xb1, 0xf2, 0x66, 0x8d, 0x22, 0x8b, 0x56, 0x6f, 0x51, 0xf2,
            0xe4, 0x91, 0x5f, 0xc8, 0xc3, 0x55, 0xa2, 0xc8, 0x08, 0x1e, 0xd8, 0x4f, 0x07, 0x69,
            0x25, 0xb1, 0x96, 0xbb, 0x23, 0xe8, 0x7c, 0x5b, 0x4e, 0xe6, 0x0b, 0x32, 0x2b, 0x34,
            0xc1, 0x71, 0xee, 0x52, 0xbd, 0xf4, 0xf1, 0x67, 0x98, 0x57, 0xeb, 0x01, 0x32, 0x01,
            0x74, 0x49, 0xe5, 0xab, 0xfc, 0x79, 0xfe, 0x8a, 0x7c, 0xad, 0x95, 0xc9, 0xc2, 0x60,
            0x81, 0x2b, 0xf3, 0x45, 0x4b, 0x0b, 0xd0, 0xf4, 0xb1, 0x51, 0x75, 0x94, 0xe4, 0x6e,
            0xf0, 0x00, 0xb5, 0x51, 0xbd, 0x86, 0x74, 0xdb, 0xbe, 0xb9, 0xaa, 0x06, 0x70, 0x2a,
            0xd9, 0x6d, 0x69, 0x9f, 0xf1, 0x9a, 0x17, 0x64, 0xdd, 0x8e, 0xb4, 0xf8, 0x1a, 0x5a,
            0xbe, 0xdd, 0x0d, 0x78, 0x9d, 0x8c, 0x16, 0x7d, 0x99, 0xa6, 0xaf, 0xc5, 0x04, 0x3e,
            0xd7, 0x35, 0xe8, 0x1a, 0xc2, 0x6a, 0xce, 0x51, 0x38, 0x9a, 0x4c, 0x9c, 0x8b, 0xc3,
            0xaa, 0x48, 0x94, 0xda, 0x03, 0xae, 0xca, 0x93, 0x94, 0x70, 0x1a, 0x76, 0x02, 0x0d,
            0x21, 0x42, 0xe5, 0x7b, 0x9b, 0x4e, 0x59, 0x06, 0xd8, 0x72, 0xeb, 0xfe, 0x8d, 0x30,
            0xfc, 0x77, 0x67, 0x0c, 0x01, 0x46, 0xcf, 0x24, 0x19, 0x9c, 0x63, 0xe3, 0x8f, 0x35,
            0xc9, 0x53, 0x0c, 0x70, 0x55, 0x03, 0x3d, 0x67, 0x32, 0xfb, 0x86, 0xd0, 0x8b, 0x61,
            0x7f, 0x6f, 0xd4, 0xbc, 0xfd, 0xd6, 0x08, 0x4b, 0xee, 0xa1, 0x0c, 0x6c, 0x84, 0x3b,
            0xe1, 0xa8, 0x24, 0x87, 0x17, 0xa8, 0x67, 0xba, 0x03, 0xe7, 0xf7, 0xbb, 0xb4, 0x3d,
            0xbb, 0xa0, 0x5e, 0x76, 0xd6, 0x01, 0xe1, 0xa4, 0x9a, 0x14, 0x43, 0xcd, 0x99, 0xa0,
            0x2e, 0xa2, 0xda, 0x81, 0xe2, 0x9c, 0xab, 0x22, 0x41, 0x02, 0xcc, 0x2f, 0xca, 0xc5,
            0xf7, 0x26, 0x65, 0x7d, 0x0b, 0xcc, 0xab, 0x26,
        ])]
        .into(),
        vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(
                Timestamp::from_secs(1402070743), // 2014-06-06T16:05:43Z
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(key_flags)).unwrap(),
            Subpacket::regular(SubpacketData::PreferredSymmetricAlgorithms(p_sym_algs)).unwrap(),
            Subpacket::regular(SubpacketData::PreferredHashAlgorithms(p_hash_algs)).unwrap(),
            Subpacket::regular(SubpacketData::PreferredCompressionAlgorithms(p_com_algs)).unwrap(),
            Subpacket::regular(SubpacketData::Features(KnownFeatures::from(0x01).into())).unwrap(),
            Subpacket::regular(SubpacketData::KeyServerPreferences(smallvec![128])).unwrap(),
        ],
        vec![issuer],
    );

    assert_eq!(ua.signatures, vec![sig3]);
}

#[test]
fn encrypted_private_key() {
    let p = Path::new("./tests/openpgp-interop/testcases/messages/gnupg-v1-001-decrypt.asc");
    let mut file = read_file(p.to_path_buf());

    let mut buf = vec![];
    file.read_to_end(&mut buf).unwrap();

    let input = ::std::str::from_utf8(buf.as_slice()).expect("failed to convert to string");
    let (key, _headers) = SignedSecretKey::from_string(input).expect("failed to parse key");
    key.verify_bindings().expect("invalid key");

    let pub_key = key.public_key();
    assert_eq!(pub_key.legacy_key_id(), key.legacy_key_id());

    let pp = key.primary_key.secret_params().clone();

    match &pp {
        SecretParams::Plain(_) => panic!("should be encrypted"),
        SecretParams::Encrypted(pp) => {
            let S2kParams::Cfb { sym_alg, s2k, iv } = pp.string_to_key_params() else {
                panic!("unexpected s2k param: {pp:?}");
            };
            assert_eq!(
                iv,
                &hex::decode("2271f718af70d3bd9d60c2aed9469b67").unwrap()[..]
            );

            match s2k {
                StringToKey::IteratedAndSalted {
                    hash_alg,
                    salt,
                    count,
                } => {
                    assert_eq!(*hash_alg, HashAlgorithm::Sha256);
                    assert_eq!(salt, &hex::decode("CB18E77884F2F055").unwrap()[..]);
                    assert_eq!(*count, 96u8); // This is an encoded iteration count
                }
                s => panic!("unexpected s2k type {s:?}"),
            }

            assert_eq!(sym_alg, &SymmetricKeyAlgorithm::AES128);
        }
    }

    key.unlock(
        &"test".into(),
        |_pub_params, k| {
            info!("{k:?}");
            match k {
                PlainSecretParams::RSA(k) => {
                    let (d, p, q, _u) = k.to_bytes().unwrap();
                    assert_eq!(hex::encode_upper(&d), "33DE47E3421E1442CE9BFA9FA1ACC68D657594604FA7719CC91817F78D604B0DA38CD206D9D571621C589E3DF19CA2BB0C5F045EAC2C25AEB2BCE0D00E2E29538F8239F8A499EAF872497809E524A9EDA88E7ECEE78DF722E33DD62C9E204FE0F90DCF6F4247D1F7C8CE3BB3F0A4BAB23CFD95D41BC8A39C22C99D5BC38BC51D");
                    assert_eq!(hex::encode_upper(&p), "C62B8CD033331BFF171188C483B5B87E41A84415A004A83A4109014A671A5A3DA0A467CDB786F0BB75354245DA0DFFF53B6E25A44E28CBFF8CC1AC58A968AF57");
                    assert_eq!(hex::encode_upper(&q), "C831D89F49E642383C115413B2CB5F6EC09012B50C1E8596877E8F7B88C82C8F14FC354C21B6032BEF78B3C5EC92E434BEB2436B12C7C9FEDEFD866678DBED77");
                }
                _ => panic!("wrong key format"),
            }
            Ok(())
        },
    ).unwrap().unwrap();
}

fn get_test_fingerprint(filename: &str) -> (serde_json::Value, SignedPublicKey) {
    let mut asc = read_file(
        Path::new(&format!(
            "./tests/openpgp-interop/testcases/keys/{filename}.asc"
        ))
        .to_path_buf(),
    );
    let json_file = read_file(
        Path::new(&format!(
            "./tests/openpgp-interop/testcases/keys/{filename}.json"
        ))
        .to_path_buf(),
    );

    let mut asc_string = String::new();
    asc.read_to_string(&mut asc_string).unwrap();
    let (key, _headers) = SignedPublicKey::from_string(&asc_string).unwrap();

    let json: serde_json::Value = serde_json::from_reader(json_file).unwrap();

    (json, key)
}

#[test]
fn test_fingerprint_rsa() {
    let (json, key) = get_test_fingerprint("gnupg-v1-003");
    assert_eq!(
        json["expected_fingerprint"],
        hex::encode(key.fingerprint().as_bytes())
    );

    key.verify_bindings().expect("invalid key");
}

#[test]
fn test_fingerprint_dsa() {
    let (json, key) = get_test_fingerprint("gnupg-v1-001");

    assert_eq!(
        json["expected_fingerprint"],
        hex::encode(key.fingerprint().as_bytes())
    );
}

#[test]
fn test_fingerprint_ecdsa() {
    let (json, key) = get_test_fingerprint("e2e-001");
    assert_eq!(
        json["expected_fingerprint"],
        hex::encode(key.fingerprint().as_bytes())
    );

    // TODO: signature mismatch
    // key.verify().expect("invalid key");
}

#[test]
fn test_fingerprint_ecdh() {
    let (json, key) = get_test_fingerprint("gnupg-v1-001");
    key.verify_bindings().expect("invalid key");

    assert_eq!(
        json["expected_subkeys"].as_array().unwrap()[0]
            .as_object()
            .unwrap()["expected_fingerprint"],
        hex::encode(key.public_subkeys[0].key.fingerprint().as_bytes())
    );
}

#[test]
fn test_fingerprint_elgamel() {
    let (json, key) = get_test_fingerprint("gnupg-v1-001");

    assert_eq!(
        json["expected_subkeys"].as_array().unwrap()[0]
            .as_object()
            .unwrap()["expected_fingerprint"],
        hex::encode(key.public_subkeys[0].key.fingerprint().as_bytes())
    );
}

fn test_parse_openpgp_key(key: &str, verify: bool, match_raw: bool, pw: &'static str) {
    let _ = pretty_env_logger::try_init();

    let f = read_file(Path::new("./tests/openpgp/").join(key));
    let (pk, headers) = PublicOrSecret::from_armor_many(f).unwrap();
    let pk: Vec<PublicOrSecret> = pk.collect::<Result<_, _>>().unwrap();
    assert!(!pk.is_empty(), "no keys found");

    if match_raw {
        let mut f = read_file(Path::new("./tests/openpgp/").join(key));
        let mut orig = String::new();
        f.read_to_string(&mut orig).unwrap();

        // strip any additional metadata
        if let Some(pos) = orig.find("----") {
            orig = orig[pos..].into();
        }

        {
            let mut dearmor = armor::Dearmor::new(BufReader::new(orig.as_bytes()));
            let mut orig = Vec::new();
            dearmor.read_to_end(&mut orig).unwrap();

            let ser = pk.to_bytes().unwrap();
            assert_eq!(hex::encode(orig), hex::encode(ser));
        }

        let mut ser = Vec::new();
        let typ = match pk[0] {
            PublicOrSecret::Public(_) => armor::BlockType::PublicKey,
            PublicOrSecret::Secret(_) => armor::BlockType::PrivateKey,

            #[cfg(feature = "draft-ietf-openpgp-persistent-symmetric-keys-03")]
            PublicOrSecret::PersistentSymmetric(_) => {
                panic!("PersistentSymmetric is not expected here")
            }
        };
        armor::write(&pk, typ, &mut ser, Some(&headers), true).unwrap();
        let ser_str = std::str::from_utf8(&ser).unwrap();

        // normalize line endings
        let orig = orig.replace("\r\n", "\n").replace('\r', "\n");
        let ser_str = ser_str
            .to_string()
            .replace("\r\n", "\n")
            .replace('\r', "\n");

        assert_eq!(orig, ser_str);
    }

    for parsed in pk {
        // serialize and check we get the same thing
        let serialized = parsed.to_armored_bytes(Some(&headers).into()).unwrap();

        // println!("{}", ::std::str::from_utf8(&serialized).unwrap());

        // and parse them again
        let (iter2, headers2) =
            PublicOrSecret::from_armor_many(&serialized[..]).expect("failed to parse round2");

        assert_eq!(headers, headers2);
        assert_eq!(iter2.count(), 1);

        if verify {
            parsed.verify_bindings().expect("invalid key");

            match parsed {
                PublicOrSecret::Secret(sec) => {
                    sec.unlock(&pw.into(), |_, _| Ok(())).unwrap().unwrap();
                }
                PublicOrSecret::Public(_) => {
                    // Nothing todo
                }

                #[cfg(feature = "draft-ietf-openpgp-persistent-symmetric-keys-03")]
                PublicOrSecret::PersistentSymmetric(_) => {
                    panic!("PersistentSymmetric is not expected here")
                }
            }
        }

        // assert_eq!(&parsed, parsed2[0].as_ref().unwrap());
    }
}

fn test_parse_openpgp_key_bin(key: &str, verify: bool) {
    let f = read_file(Path::new("./tests/openpgp/").join(key));
    let pk = PublicOrSecret::from_bytes_many(BufReader::new(f)).unwrap();
    for key in pk {
        let parsed = key.expect("failed to parse key");
        if verify {
            parsed.verify_bindings().expect("invalid key");
        }

        // serialize and check we get the same thing
        let serialized = parsed.to_armored_bytes(None.into()).unwrap();

        // and parse them again
        let parsed2 = PublicOrSecret::from_armor_many(&serialized[..])
            .expect("failed to parse round2")
            .0
            .collect::<Vec<_>>();
        assert_eq!(parsed2.len(), 1);
        assert_eq!(&parsed, parsed2[0].as_ref().unwrap());
    }
}

macro_rules! openpgp_key_bin {
    ($name:ident, $path:expr, $verify:expr) => {
        #[test]
        fn $name() {
            test_parse_openpgp_key_bin($path, $verify);
        }
    };
}

macro_rules! openpgp_key {
    ($name:ident, $path:expr, $verify:expr, $match_raw:expr) => {
        #[test]
        fn $name() {
            test_parse_openpgp_key($path, $verify, $match_raw, "");
        }
    };
    ($name:ident, $path:expr, $verify:expr, $match_raw:expr, $pw:expr) => {
        #[test]
        fn $name() {
            test_parse_openpgp_key($path, $verify, $match_raw, $pw);
        }
    };
}

openpgp_key!(
    key_openpgp_samplekeys_e6,
    "samplekeys/E657FB607BB4F21C90BB6651BC067AF28BC90111.asc",
    true,
    true
);
openpgp_key!(
    key_openpgp_samplekeys_authenticate_only_pub,
    "samplekeys/authenticate-only.pub.asc",
    true,
    true
);
openpgp_key!(
    key_openpgp_samplekeys_authenticate_only_sec,
    "samplekeys/authenticate-only.sec.asc",
    false, // secret unlocking doesn't work
    true,
    ""
);
openpgp_key!(
    key_openpgp_samplekeys_dda252ebb8ebe1af_1,
    "samplekeys/dda252ebb8ebe1af-1.asc",
    true,
    true
);
openpgp_key!(
    key_openpgp_samplekeys_dda252ebb8ebe1af_2,
    "samplekeys/dda252ebb8ebe1af-2.asc",
    true,
    true
);
openpgp_key!(
    key_openpgp_samplekeys_e2e_p256_1_clr,
    "samplekeys/e2e-p256-1-clr.asc",
    false, // signature mismatch
    false  // packet lengths are not minimally encoded
);
openpgp_key!(
    key_openpgp_samplekeys_e2e_p256_1_prt,
    "samplekeys/e2e-p256-1-prt.asc",
    false, // signature mismatch
    false, // packet lengths are not minimally encoded
    "a"
);
openpgp_key!(
    key_openpgp_samplekeys_ecc_sample_1_pub,
    "samplekeys/ecc-sample-1-pub.asc",
    true,
    true
);
openpgp_key!(
    key_openpgp_samplekeys_ecc_sample_1_sec,
    "samplekeys/ecc-sample-1-sec.asc",
    true,
    true,
    "ecc"
);
openpgp_key!(
    key_openpgp_samplekeys_ecc_sample_2_pub,
    "samplekeys/ecc-sample-2-pub.asc",
    true,
    false // packet lengths are not minimally encoded
);
openpgp_key!(
    key_openpgp_samplekeys_ecc_sample_2_sec,
    "samplekeys/ecc-sample-2-sec.asc",
    false, // no self-signatures
    false, // unsigned subkey & userid
    "ecc"
);
openpgp_key!(
    key_openpgp_samplekeys_ecc_sample_3_pub,
    "samplekeys/ecc-sample-3-pub.asc",
    false, // ECDSA P521 is not yet supported
    false  // packet lengths are not minimally encoded
);
openpgp_key!(
    key_openpgp_samplekeys_ecc_sample_3_sec,
    "samplekeys/ecc-sample-3-sec.asc",
    false, // ECDSA P521 is not supported yet
    false, // unsigned subkey & userid
    "ecc"
);
openpgp_key!(
    key_openpgp_samplekeys_ecc_sample_4_pub,
    "samplekeys/ecc-sample-4-pub.asc",
    true,
    false
);
openpgp_key!(
    key_openpgp_samplekeys_ecc_sample_4_sec,
    "samplekeys/ecc-sample-4-sec.asc",
    true,
    false,
    "ecc"
);
openpgp_key!(
    key_openpgp_samplekeys_ed25519_cv25519_sample_1,
    "samplekeys/ed25519-cv25519-sample-1.asc",
    true,
    true
);
openpgp_key!(
    key_openpgp_samplekeys_eddsa_sample_1_pub,
    "samplekeys/eddsa-sample-1-pub.asc",
    true,
    true
);
openpgp_key!(
    key_openpgp_samplekeys_eddsa_sample_1_sec,
    "samplekeys/eddsa-sample-1-sec.asc",
    true,
    true,
    "abc"
);
openpgp_key!(
    key_openpgp_samplekeys_issue2346,
    "samplekeys/issue2346.pgp",
    true,
    true
);
openpgp_key_bin!(
    key_openpgp_samplekeys_no_creation_time,
    "samplekeys/no-creation-time.pgp",
    false
);
openpgp_key!(
    key_openpgp_samplekeys_rsa_primary_auth_only_pub,
    "samplekeys/rsa-primary-auth-only.pub.asc",
    true,
    true
);
openpgp_key!(
    key_openpgp_samplekeys_rsa_primary_auth_only_sec,
    "samplekeys/rsa-primary-auth-only.sec.asc",
    true,
    true
);
openpgp_key!(
    key_openpgp_samplekeys_rsa_rsa_sample_1,
    "samplekeys/rsa-rsa-sample-1.asc",
    true,
    true,
    "ecc"
);
openpgp_key!(
    key_openpgp_samplekeys_silent_running,
    "samplekeys/silent-running.asc",
    true,
    true
);
openpgp_key!(
    key_openpgp_samplekeys_leading_marker,
    "samplekeys/alice-marker.sec.asc",
    true,
    false // marker packet gets dropped during parsing
);

// PKCS#1
// openpgp_key!(key_openpgp_samplekeys_ssh_dsa, "samplekeys/ssh-dsa.key", true);

// PKCS#1
// openpgp_key!(key_openpgp_samplekeys_ssh_ecdsa, "samplekeys/ssh-ecdsa.key", true);

// OpenSSH
// openpgp_key!(
//     key_openpgp_samplekeys_ssh_ed25519,
//     "samplekeys/ssh-ed25519.key",
//     true
// );

// PKCS#1
// openpgp_key!(key_openpgp_samplekeys_ssh_rsa, "samplekeys/ssh-rsa.key", true);

openpgp_key!(
    key_openpgp_samplekeys_whats_new_in_2_1,
    "samplekeys/whats-new-in-2.1.asc",
    false, // Key ID mismatch
    true
);

#[test]
fn private_ecc1_verify() {
    let f = read_file("./tests/openpgp/samplekeys/ecc-sample-1-sec.asc");
    let (sk, _headers) = SignedSecretKey::from_armor_single(f).expect("failed to parse key");
    sk.verify_bindings().expect("invalid key");
    assert_eq!(sk.secret_subkeys.len(), 1);
    assert_eq!(
        hex::encode(sk.legacy_key_id()).to_uppercase(),
        "0BA52DF0BAA59D9C",
    );
    sk.unlock(&"ecc".into(), |_pub_params, k| {
        match k {
            PlainSecretParams::ECDSA(inner_key) => {
                assert!(matches!(inner_key, ECDSASecretKey::P256(_)));
            }
            _ => panic!("invalid key"),
        }
        Ok(())
    })
    .unwrap()
    .unwrap();

    let pub_key = sk.public_key();
    assert_eq!(pub_key.legacy_key_id(), sk.legacy_key_id());
}

#[test]
fn private_ecc2_verify() {
    let f = read_file("./tests/openpgp/samplekeys/ecc-sample-2-sec.asc");
    let (sk, _headers) = SignedSecretKey::from_armor_single(f).expect("failed to parse key");
    sk.verify_bindings().expect_err("no self-signatures");
    assert_eq!(sk.secret_subkeys.len(), 0);
    assert_eq!(
        hex::encode(sk.legacy_key_id()).to_uppercase(),
        "098033880F54719F",
    );
    sk.unlock(&"ecc".into(), |_pub_params, k| {
        match k {
            PlainSecretParams::ECDSA(inner_key) => {
                assert!(matches!(inner_key, ECDSASecretKey::P384(_)));
            }
            _ => panic!("invalid key"),
        }
        Ok(())
    })
    .unwrap()
    .unwrap();

    /*
     * No user IDs, getting public key fails
    let pub_key = sk.public_key();
    assert_eq!(pub_key.key_id(), sk.key_id());
    */
}

#[test]
fn private_ecc3_verify() {
    let f = read_file("./tests/openpgp/samplekeys/ecc-sample-4-sec.asc");
    let (sk, _headers) = SignedSecretKey::from_armor_single(f).expect("failed to parse key");
    sk.verify_bindings().expect("invalid key");
    assert_eq!(sk.secret_subkeys.len(), 1);
    assert_eq!(
        hex::encode(sk.legacy_key_id()).to_uppercase(),
        "E15A9BB15A23A43F",
    );
    sk.unlock(&"ecc".into(), |_pub_params, k| {
        match k {
            PlainSecretParams::ECDSA(inner_key) => {
                assert!(matches!(inner_key, ECDSASecretKey::Secp256k1(_)));
            }
            _ => panic!("invalid key"),
        }
        Ok(())
    })
    .unwrap()
    .unwrap();

    let pub_key = sk.public_key();
    assert_eq!(pub_key.legacy_key_id(), sk.legacy_key_id());
}

#[test]
fn private_x25519_verify() {
    let f = read_file("./tests/openpgpjs/x25519.sec.asc");
    let (sk, _headers) = SignedSecretKey::from_armor_single(f).expect("failed to parse key");
    sk.verify_bindings().expect("invalid key");
    assert_eq!(sk.secret_subkeys.len(), 1);
    assert_eq!(
        hex::encode(sk.legacy_key_id()).to_uppercase(),
        "F25E5F24BB372CFA",
    );
    sk.unlock(&"moon".into(), |_pub_params, k| {
        match k {
            PlainSecretParams::EdDSALegacy(..) => {}
            _ => panic!("invalid key"),
        }
        Ok(())
    })
    .unwrap()
    .unwrap();

    let pub_key = sk.public_key();
    assert_eq!(pub_key.legacy_key_id(), sk.legacy_key_id());
}

#[test]
fn pub_x25519_little_verify() {
    let f = read_file("./tests/openpgpjs/x25519-little.pub.asc");
    let (pk, _headers) = SignedPublicKey::from_armor_single(f).expect("failed to parse key");
    pk.verify_bindings().expect("invalid key");
    assert_eq!(pk.public_subkeys.len(), 1);
    assert_eq!(
        hex::encode(pk.legacy_key_id()).to_uppercase(),
        "C062C165CA61C215",
    );

    assert_eq!(
        hex::encode(pk.public_subkeys[0].legacy_key_id()).to_uppercase(),
        "A586D1DD06BD97BC",
    );
    assert_eq!(pk.details.users.len(), 1);
    assert_eq!(pk.details.users[0].id.id(), b"Hi <hi@hel.lo>");
}

macro_rules! autocrypt_key {
    ($name:ident, $path:expr, $unlock:expr,) => {
        #[test]
        fn $name() {
            test_parse_autocrypt_key($path, $unlock);
        }
    };
}

fn test_parse_autocrypt_key(key: &str, unlock: bool) {
    let _ = pretty_env_logger::try_init();

    let f = read_file(Path::new("./tests/autocrypt/").join(key));
    let (pk, _headers) = PublicOrSecret::from_armor_many(f).unwrap();
    for key in pk {
        let parsed = key.expect("failed to parse key");
        parsed.verify_bindings().expect("invalid key");

        if unlock {
            let sk: SignedSecretKey = parsed.clone().try_into().unwrap();
            sk.unlock(&"".into(), |_, _| Ok(()))
                .expect("failed to unlock key")
                .unwrap();

            let pub_key = sk.public_key();
            assert_eq!(pub_key.legacy_key_id(), sk.legacy_key_id());
        }

        // serialize and check we get the same thing
        let serialized = parsed.to_armored_bytes(None.into()).unwrap();

        println!("{}", ::std::str::from_utf8(&serialized).unwrap());

        // and parse them again
        let parsed2 = PublicOrSecret::from_armor_many(&serialized[..])
            .expect("failed to parse round2")
            .0
            .collect::<Vec<_>>();

        assert_eq!(parsed2.len(), 1);
        assert_eq!(&parsed, parsed2[0].as_ref().unwrap());
    }
}

autocrypt_key!(
    key_autocrypt_alice_pub,
    "alice@autocrypt.example.pub.asc",
    false,
);
autocrypt_key!(
    key_autocrypt_alice_sec,
    "alice@autocrypt.example.sec.asc",
    true,
);

autocrypt_key!(
    key_autocrypt_bob_pub,
    "bob@autocrypt.example.pub.asc",
    false,
);
autocrypt_key!(key_autocrypt_bob_sec, "bob@autocrypt.example.sec.asc", true,);
autocrypt_key!(
    key_autocrypt_carol_pub,
    "carol@autocrypt.example.pub.asc",
    false,
);
autocrypt_key!(
    key_autocrypt_carol_sec,
    "carol@autocrypt.example.sec.asc",
    true,
);

#[test]
fn test_invalid() {
    let v = (0..64).collect::<Vec<u8>>();
    let k = SignedSecretKey::from_bytes(&v[..]);

    assert!(k.is_err());
}

#[test]
#[ignore]
fn test_locked_key() {
    let p = Path::new("./tests/key-with-password-123.asc");
    let mut file = read_file(p.to_path_buf());
    let mut rng = ChaCha20Rng::from_seed([0u8; 32]);

    let mut buf = vec![];
    file.read_to_end(&mut buf).unwrap();

    let input = ::std::str::from_utf8(buf.as_slice()).expect("failed to convert to string");
    let (key, _headers) = SignedSecretKey::from_string(input).expect("failed to parse key");
    key.verify_bindings().expect("invalid key");

    // Incorrect password results in InvalidInput error.
    let res = DetachedSignature::sign_binary_data(
        &mut rng,
        &*key,
        &"hunter99".into(), // wrong password
        HashAlgorithm::Sha256,
        b"payload".as_slice(),
    )
    .expect_err("can't sign with wrong password");

    assert!(matches!(res, Error::InvalidInput { .. }));

    // Correct password can sign.
    DetachedSignature::sign_binary_data(
        &mut rng,
        &*key,
        &"123".into(),
        HashAlgorithm::Sha256,
        b"payload".as_slice(),
    )
    .expect("can sign with correct password");
}

/// Handle a test certificate with key flags that span more than a single `u8`.
/// The test key was created with GnuPG, see https://www.gnupg.org/blog/20230321-adsk.html
#[test]
fn load_adsk_pub() {
    let _ = pretty_env_logger::try_init();

    let key_file = File::open("tests/adsk.pub.asc").unwrap();

    let (mut iter, _) = pgp::composed::PublicOrSecret::from_reader_many(key_file).expect("ok");

    let public: SignedPublicKey = match iter.next().expect("result") {
        Ok(pos) => {
            eprintln!("{pos:#?}");
            pos.try_into().expect("public")
        }
        Err(e) => panic!("error: {e:?}"),
    };

    let adsk_subkey = public
        .public_subkeys
        .iter()
        .find(|sk| {
            sk.fingerprint()
                == Fingerprint::V4(
                    hex::decode("7051E786F572CF85E023D8B9A59FE955A52FFD57")
                        .unwrap()
                        .try_into()
                        .unwrap(),
                )
        })
        .unwrap();

    let sig = &adsk_subkey.signatures[0];

    let key_flags = sig.key_flags();
    println!("key_flags {key_flags:?}");
    assert_eq!(key_flags.to_bytes().unwrap(), vec![0x0, 0x04]);
}

/// Handle a test certificate with key flags that span more than a single `u8`.
/// The test key was created with GnuPG, see https://www.gnupg.org/blog/20230321-adsk.html
#[test]
fn load_adsk_sec() {
    let _ = pretty_env_logger::try_init();

    let key_file = File::open("tests/adsk.sec.asc").unwrap();

    let (mut iter, _) = pgp::composed::PublicOrSecret::from_reader_many(key_file).expect("ok");

    let sec: SignedSecretKey = match iter.next().expect("result") {
        Ok(pos) => {
            eprintln!("{pos:#?}");
            pos.try_into().expect("secret")
        }
        Err(e) => panic!("error: {e:?}"),
    };

    assert_eq!(sec.secret_subkeys.len(), 2);
    let adsk_subkey = &sec.secret_subkeys[1];
    let sig = &adsk_subkey.signatures[0];

    let key_flags = sig.key_flags();
    println!("key_flags {key_flags:?}");
    assert_eq!(key_flags.to_bytes().unwrap(), vec![0x0, 0x04]);
}

/// This contains a key with an unknown algorithm.
#[test]
fn key_pub_regression1() {
    let _ = pretty_env_logger::try_init();

    let original = std::fs::read_to_string("tests/key_pub_regression1.asc").unwrap();

    let (key, _headers) =
        pgp::composed::SignedPublicKey::from_armor_single(original.as_bytes()).expect("parsing");

    dbg!(&key);
}

#[test]
fn key_imprint_sha256() {
    let (pkey, _) = SignedPublicKey::from_armor_single(
        File::open("./tests/autocrypt/alice@autocrypt.example.pub.asc").unwrap(),
    )
    .unwrap();

    let sha256 = pkey.imprint::<sha2::Sha256>().unwrap().to_vec();

    let expect =
        hex::decode("0b95ca2d0df951f9d02f1089fdf1623267ee2b80b7fb84f2a069bad9a7e0b447").unwrap();

    assert_eq!(sha256, expect);

    // Example from
    // <https://github.com/ProtonMail/gopenpgp/blob/2d743b4967eef9c1de7279ef771c7cfe2703608c/crypto/key_test.go#L334-L347>
    // to test compatibility with GopenPGP.
    let (pkey, _) =
        SignedPublicKey::from_armor_single(File::open("./tests/openpgpjs.pub.asc").unwrap())
            .unwrap();

    let sha256 = pkey.imprint::<sha2::Sha256>().unwrap().to_vec();

    let expect =
        hex::decode("d9ac0b857da6d2c8be985b251a9e3db31e7a1d2d832d1f07ebe838a9edce9c24").unwrap();

    assert_eq!(sha256, expect);
}

#[test]
fn test_locked_v6_go() {
    let _ = pretty_env_logger::try_init();

    let (pkey, _) =
        SignedSecretKey::from_armor_single(File::open("./tests/locked-tsk-go.asc").unwrap())
            .unwrap();

    pkey.unlock(&Password::from("password"), |public, secret| {
        assert_eq!(public.hash_alg(), HashAlgorithm::Sha3_512);
        assert!(
            matches!(secret, PlainSecretParams::Ed448(_)),
            "{:?}",
            secret
        );

        Ok(())
    })
    .unwrap()
    .unwrap();
}

#[test]
fn test_locked_v6_sq() {
    let _ = pretty_env_logger::try_init();

    let (pkey, _) =
        SignedSecretKey::from_armor_single(File::open("./tests/locked-tsk-sq.asc").unwrap())
            .unwrap();

    pkey.unlock(&Password::from("password"), |public, secret| {
        assert_eq!(public.hash_alg(), HashAlgorithm::Sha256);
        assert!(
            matches!(secret, PlainSecretParams::Ed25519(_)),
            "{:?}",
            secret
        );

        Ok(())
    })
    .unwrap()
    .unwrap();
}

#[test]
fn test_expiring_v3() {
    let _ = pretty_env_logger::try_init();

    let (pkey, _) =
        SignedPublicKey::from_armor_single(File::open("./tests/pgp6/expiring.pgp").unwrap())
            .unwrap();

    assert_eq!(pkey.primary_key.legacy_v3_expiration_days(), Some(365));
}

const DATA: &[u8] = b"test";

#[test]
fn test_short_ed25519() -> TestResult {
    // Weird key: short (31 byte) ed25519 legacy TSK

    let _ = pretty_env_logger::try_init();

    let (pkey, _) = SignedSecretKey::from_armor_single(File::open(
        "./tests/weird/ed25519-key-with-31-byte-private-key-scalar.asc",
    )?)?;

    let SecretParams::Plain(secret) = pkey.primary_key.secret_params() else {
        panic!("expected unencrypted TSK");
    };

    let PlainSecretParams::EdDSALegacy(pgp::crypto::eddsa_legacy::SecretKey::Ed25519(secret)) =
        secret
    else {
        panic!("expected ed25519 TSK");
    };

    // the as_bytes always returns 32 bytes even if the encoding was short (31 bytes)
    assert_eq!(secret.as_bytes().len(), 32);

    let sig = DetachedSignature::sign_binary_data(
        &mut rand::rng(),
        &pkey.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha256,
        DATA,
    )?;

    sig.verify(&pkey.public_key(), DATA)?;

    // signature from GnuPG
    let gpgsig = DetachedSignature::from_file(
        "./tests/weird/ed25519-key-with-31-byte-private-key-scalar.sig",
    )?;
    gpgsig.verify(&pkey.public_key(), DATA)?;

    Ok(())
}

#[test]
fn test_non_standard_rsa_modulus() -> TestResult {
    // Weird key: RSA with modulus 257

    let _ = pretty_env_logger::try_init();

    let (pkey, _) = SignedSecretKey::from_armor_single(File::open(
        "./tests/weird/rsa-key-with-modulus-e-257.asc",
    )?)?;

    let PublicParams::RSA(public) = pkey.primary_key.public_params() else {
        panic!("expected RSA params");
    };

    // 257 in big-endian bytes
    assert_eq!(
        public.key.e().to_be_bytes_trimmed_vartime(),
        vec![1, 1].into_boxed_slice()
    );

    let sig = DetachedSignature::sign_binary_data(
        &mut rand::rng(),
        &pkey.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha256,
        DATA,
    )?;

    sig.verify(&pkey.public_key(), DATA)?;

    // signature from GnuPG
    let gpgsig = DetachedSignature::from_file("./tests/weird/rsa-key-with-modulus-e-257.sig")?;
    gpgsig.verify(&pkey.public_key(), DATA)?;

    Ok(())
}

#[test]
fn test_ecdh_unknown_brainpool_pub() -> TestResult {
    let _ = pretty_env_logger::try_init();

    // a set of example TPK and TSK with one brainpool subkey, each

    // --- public key
    let (cert, _) =
        SignedPublicKey::from_armor_single(File::open("./tests/ecdh/brainpool/public.asc")?)?;

    assert_eq!(cert.public_subkeys.len(), 2);
    assert_eq!(
        cert.public_subkeys[0].fingerprint().to_string(),
        "2639606d9def1d3be391a9303d894dee1456a7be"
    );
    assert_eq!(
        cert.public_subkeys[1].fingerprint().to_string(),
        "ed6263e93e154a84903ea17786fab4f0dc170cdd"
    );

    // serialize-parse roundtrip
    let serialized = cert.to_bytes().expect("serialize");
    let parsed = SignedPublicKey::from_bytes(&*serialized).expect("parse");
    assert_eq!(cert, parsed);

    Ok(())
}

#[test]
fn test_ecdh_brainpool_p256_locked() -> TestResult {
    // --- private key, password-locked

    //  pw: "password"
    let (locked, _) =
        SignedSecretKey::from_armor_single(File::open("./tests/ecdh/brainpool/locked-sec.asc")?)?;

    assert_eq!(locked.secret_subkeys.len(), 2);
    assert_eq!(
        locked.secret_subkeys[0].fingerprint().to_string(),
        "2639606d9def1d3be391a9303d894dee1456a7be"
    );
    assert_eq!(
        locked.secret_subkeys[1].fingerprint().to_string(),
        "ed6263e93e154a84903ea17786fab4f0dc170cdd"
    );

    // serialize-parse roundtrip
    let serialized = locked.to_bytes().expect("serialize");
    let parsed = SignedSecretKey::from_bytes(&*serialized).expect("parse");
    assert_eq!(locked, parsed);

    // unlock subkey with unknown (brainpool) curve
    locked.secret_subkeys[1]
        .unlock(&Password::from("password"), |public, secret| {
            let PublicParams::ECDH(ecdh) = public else {
                panic!("expected ECDH");
            };

            assert!(matches!(
                ecdh.curve_params,
                EcdhPublicParamsCurve::Brainpool256 { .. }
            ));
            assert!(matches!(
                secret,
                PlainSecretParams::ECDH(ecdh::SecretKey::BrainpoolP256 { .. })
            ));
            Ok(())
        })
        .expect("unlock")
        .expect("unlock");

    // Transformation to transferable public key
    let tpk = locked.to_public_key();
    assert_eq!(
        tpk.public_subkeys[1].fingerprint().to_string(),
        "ed6263e93e154a84903ea17786fab4f0dc170cdd"
    );

    Ok(())
}

#[test]
fn test_ecdh_brainpool_p256_not_locked() -> TestResult {
    // --- private key, non-locked

    let (unlocked, _) =
        SignedSecretKey::from_armor_single(File::open("./tests/ecdh/brainpool/unlocked-sec.asc")?)?;

    assert_eq!(unlocked.secret_subkeys.len(), 2);
    assert_eq!(
        unlocked.secret_subkeys[0].fingerprint().to_string(),
        "3e9e605d7125508bd1cea025fd159eb10f9d6f62"
    );
    assert_eq!(
        unlocked.secret_subkeys[1].fingerprint().to_string(),
        "80344150eb9d0ea041cb8447fe48fdc1961740e3"
    );

    // serialize-parse roundtrip
    let serialized = unlocked.to_bytes().expect("serialize");
    let parsed = SignedSecretKey::from_bytes(&*serialized).expect("parse");
    assert_eq!(unlocked, parsed);

    // attempt decryption with brainpool subkey
    let pkesk_bytes = PkeskBytes::Ecdh {
        public_point: Mpi::from_slice(&[1]),
        encrypted_session_key: vec![0x01].into(),
    };

    // check that attempting to decrypt with the ECDH/brainpool subkey returns a reasonable error
    let res = unlocked.secret_subkeys[1]
        .decrypt(&Password::empty(), &pkesk_bytes, EskType::V3_4)
        .expect("unlock");
    assert!(matches!(res, Err(Error::Message { .. })));

    // Transformation to transferable public key
    let tpk = unlocked.to_public_key();
    assert_eq!(
        tpk.public_subkeys[1].fingerprint().to_string(),
        "80344150eb9d0ea041cb8447fe48fdc1961740e3"
    );

    Ok(())
}

#[test]
fn test_unknown_ecdh_curve_malformed_oid() -> TestResult {
    // This TSK has an ECDH subkey with a curve oid that is malformed
    let res = SignedSecretKey::from_armor_single(File::open(
        "./tests/ecdh/unknown_oid_malformed_sec.asc",
    )?);

    assert!(res.is_err());

    Ok(())
}

#[test]
fn test_unknown_ecdh_curve_oid() -> TestResult {
    let _ = pretty_env_logger::try_init();

    // This TSK has an ECDH subkey with a curve oid that is well-formed, but unsupported by rPGP
    let (secret, _) =
        SignedSecretKey::from_armor_single(File::open("./tests/ecdh/unknown_oid_sec.asc")?)
            .expect("parse");

    assert_eq!(secret.secret_subkeys.len(), 1);

    assert_eq!(
        secret.primary_key.fingerprint().to_string(),
        "3e28653fb694bad62981a9cd2f1c00e7dc03c3a7"
    );

    assert_eq!(
        secret.secret_subkeys[0].fingerprint().to_string(),
        "14af261d5955de8bade5d24c80d1de9f5c98c62a"
    );

    // serialize-parse roundtrip
    let serialized = secret.to_bytes().expect("serialize");
    let parsed = SignedSecretKey::from_bytes(&*serialized).expect("parse");
    assert_eq!(secret, parsed);

    Ok(())
}

#[test]
fn test_bp_ecdsa_ecdh_sec() -> TestResult {
    let _ = pretty_env_logger::try_init();

    for variant in ["bp256", "bp384"] {
        // This TSK has an ECDSA/bp primary and an ECDH/bp subkey
        let (secret, _) =
            SignedSecretKey::from_armor_single(File::open(format!("./tests/ecdsa/{variant}.sec"))?)
                .expect("parse");

        assert_eq!(secret.secret_subkeys.len(), 1);

        // serialize-parse roundtrip
        let serialized = secret.to_bytes().expect("serialize");
        let mut parsed = SignedSecretKey::from_bytes(&*serialized).expect("parse");
        assert_eq!(secret, parsed);

        // Add a user id
        let user_id = UserId::from_str(PacketHeaderVersion::New, "new user id").expect("user id");

        let mut sig_cfg = SignatureConfig::v4(
            SignatureType::CertPositive,
            parsed.primary_key.public_key().algorithm(),
            parsed.primary_key.public_key().public_params().hash_alg(),
        );
        sig_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                parsed.primary_key.public_key().fingerprint(),
            ))?,
        ];

        let binding_sig = sig_cfg.sign_certification(
            &parsed.primary_key,
            parsed.primary_key.public_key(),
            &Password::empty(),
            user_id.tag(),
            &user_id,
        )?;

        parsed
            .details
            .users
            .push(SignedUser::new(user_id, vec![binding_sig]));

        // Assert that `parsed` has two user ids now, and that all self-signatures are valid
        assert_eq!(parsed.details.users.len(), 2);
        assert!(parsed.verify_bindings().is_ok());

        // Encrypt/decrypt with the subkey
        let mut rng = rand::rngs::ChaCha20Rng::seed_from_u64(0);

        let subkey = secret.secret_subkeys.first().unwrap();

        match variant {
            "bp256" => assert!(matches!(
                subkey.key.secret_params(),
                SecretParams::Plain(PlainSecretParams::ECDH(
                    ecdh::SecretKey::BrainpoolP256 { .. }
                ))
            )),
            "bp384" => assert!(matches!(
                subkey.key.secret_params(),
                SecretParams::Plain(PlainSecretParams::ECDH(
                    ecdh::SecretKey::BrainpoolP384 { .. }
                ))
            )),
            _ => unreachable!(),
        }

        const DATA: &[u8] = b"hello world\n";

        // encrypt
        let mut builder = MessageBuilder::from_bytes(&[][..], DATA).seipd_v2(
            &mut rng,
            SymmetricKeyAlgorithm::AES256,
            AeadAlgorithm::Ocb,
            ChunkSize::default(),
        );
        builder.encrypt_to_key(&mut rng, subkey.public_key())?;

        let armored = builder.to_armored_string(&mut rng, Default::default())?;

        // decrypt
        let (msg, _headers) = Message::from_armor(BufReader::new(armored.as_bytes()))?;

        let mut msg = msg.decrypt(&Password::empty(), &secret)?;
        assert_eq!(msg.as_data_string()?.as_bytes(), DATA);
    }

    Ok(())
}

#[test]
fn test_bp_ecdsa_ecdh_256_pub() -> TestResult {
    let _ = pretty_env_logger::try_init();

    // This TPK has an ECDSA/bp primary and an ECDH/bp subkey
    let (public, _) =
        SignedPublicKey::from_armor_single(File::open("./tests/ecdsa/bp256.pub")?).expect("parse");

    assert_eq!(public.public_subkeys.len(), 1);

    assert_eq!(
        public.primary_key.fingerprint().to_string(),
        "d08c672a677dcc7733735cb027077276467cda5f"
    );

    assert_eq!(
        public.public_subkeys[0].fingerprint().to_string(),
        "8b8c2c4eecabf6c66806212cea9468b9f2fcb394"
    );

    // serialize-parse roundtrip
    let serialized = public.to_bytes().expect("serialize");
    let parsed = SignedPublicKey::from_bytes(&*serialized).expect("parse");
    assert_eq!(public, parsed);

    assert!(parsed.verify_bindings().is_ok());

    Ok(())
}
#[test]
fn test_bp_ecdsa_ecdh_384_pub() -> TestResult {
    let _ = pretty_env_logger::try_init();

    // This TPK has an ECDSA/bp primary and an ECDH/bp subkey
    let (public, _) =
        SignedPublicKey::from_armor_single(File::open("./tests/ecdsa/bp384.pub")?).expect("parse");

    assert_eq!(public.public_subkeys.len(), 1);

    assert_eq!(
        public.primary_key.fingerprint().to_string(),
        "ddf547e133041540dcd7c1bc26ad507513a0e902"
    );

    assert_eq!(
        public.public_subkeys[0].fingerprint().to_string(),
        "7a3e2b4989caa993284a4a8f32d3356f201ceee2"
    );

    // serialize-parse roundtrip
    let serialized = public.to_bytes().expect("serialize");
    let parsed = SignedPublicKey::from_bytes(&*serialized).expect("parse");
    assert_eq!(public, parsed);

    assert!(parsed.verify_bindings().is_ok());

    Ok(())
}

#[test]
fn test_bp_eddsa_sec() -> TestResult {
    let _ = pretty_env_logger::try_init();

    // This is a hex-edited variant of tests/ecdsa/bp256.sec,
    // with the public algorithm field changed to EdDSA Legacy.
    //
    // This is not a reasonable key, just an edge-testcase for the key packet parser.
    let (secret, _) =
        SignedSecretKey::from_armor_single(File::open("./tests/eddsa/bp256.sec")?).expect("parse");

    assert_eq!(secret.secret_subkeys.len(), 1);

    assert_eq!(
        secret.primary_key.fingerprint().to_string(),
        "ad8e4703c7632562faef9ba224708217d85dfeef"
    );

    assert_eq!(
        secret.secret_subkeys[0].fingerprint().to_string(),
        "8b8c2c4eecabf6c66806212cea9468b9f2fcb394"
    );

    // serialize-parse roundtrip
    let serialized = secret.to_bytes().expect("serialize");
    let parsed = SignedSecretKey::from_bytes(&*serialized).expect("parse");
    assert_eq!(secret, parsed);

    Ok(())
}

#[test]
fn test_bp_eddsa_pub() -> TestResult {
    let _ = pretty_env_logger::try_init();

    // This is extracted from the hacked tests/eddsa/bp256.sec
    //
    // This is not a reasonable key, just an edge-testcase for the key packet parser.
    let (public, _) =
        SignedPublicKey::from_armor_single(File::open("./tests/eddsa/bp256.pub")?).expect("parse");

    assert_eq!(public.public_subkeys.len(), 1);

    assert_eq!(
        public.primary_key.fingerprint().to_string(),
        "ad8e4703c7632562faef9ba224708217d85dfeef"
    );

    assert_eq!(
        public.public_subkeys[0].fingerprint().to_string(),
        "8b8c2c4eecabf6c66806212cea9468b9f2fcb394"
    );

    // serialize-parse roundtrip
    let serialized = public.to_bytes().expect("serialize");
    let parsed = SignedPublicKey::from_bytes(&*serialized).expect("parse");
    assert_eq!(public, parsed);

    Ok(())
}

#[test]
fn test_non_canonical_mpi_in_backsig() -> TestResult {
    let _ = pretty_env_logger::try_init();

    let path = "./tests/malformed/non-canonical-mpi-backsig.pub.asc";

    #[cfg(not(feature = "malformed-artifact-compat"))]
    {
        let res = SignedPublicKey::from_armor_file(path);
        assert!(res.is_err(), "expected parsing to fail: {res:?}");
    }

    #[cfg(feature = "malformed-artifact-compat")]
    {
        let (key, _) = SignedPublicKey::from_armor_file(path).expect("parse");

        assert_eq!(
            key.primary_key.fingerprint().to_string(),
            "8d873f65e2e16c7887e741dea1f5398b10b017ea"
        );

        // Both subkeys are imported, each with its binding signature.
        assert_eq!(key.public_subkeys.len(), 2);
        assert_eq!(
            key.public_subkeys[0].fingerprint().to_string(),
            "8e360e95d2714a64f5c99aecede79c602287b7ac"
        );
        assert_eq!(
            key.public_subkeys[1].fingerprint().to_string(),
            "aff674f05535b128107ca14ca69464702730d8c0"
        );

        // The self-signatures on the primary key and its User ID are unaffected.
        key.details
            .verify_bindings(&key.primary_key)
            .expect("primary key bindings");

        // The malformed backsig is not exposed as a structured signature, so it can never be
        // mistaken for a valid cross-certification of this signing capable subkey ...
        let binding = &key.public_subkeys[0].signatures[0];
        assert!(binding.key_flags().sign());
        assert!(binding.embedded_signature().is_none());

        // ... and the binding of the subkey carrying it does not verify.
        assert!(
            key.public_subkeys[0]
                .verify_bindings(&key.primary_key)
                .is_err(),
            "binding of subkey with malformed backsig must not verify"
        );
        assert!(key.verify_bindings().is_err());

        // The well-formed encryption subkey still verifies.
        key.public_subkeys[1]
            .verify_bindings(&key.primary_key)
            .expect("second subkey binding");

        // Importing does not corrupt the certificate: it re-serializes to the original packet
        // stream byte-for-byte, so it can be stored and imported again.
        let mut original = Vec::new();
        armor::Dearmor::new(std::io::BufReader::new(File::open(path)?))
            .read_to_end(&mut original)?;
        let serialized = key.to_bytes().expect("serialize");
        assert_eq!(serialized, original);
        assert_eq!(SignedPublicKey::from_bytes(&*serialized)?, key);
    }

    Ok(())
}

#[test]
fn test_unlock_legacycfb_aes256() -> TestResult {
    let (key, _) = SignedSecretKey::from_armor_file("tests/s2k/legacy_cfb_aes256.asc")?;

    let res = key
        .primary_key
        .unlock(&Password::from("wrong"), |_, _| Ok(()));

    assert!(res.is_err());

    let res = key
        .primary_key
        .unlock(&Password::from("password"), |_, _| Ok(()))?;

    assert!(res.is_ok());

    Ok(())
}

#[test]
fn test_unlock_malleablecfb() -> TestResult {
    let (key, _) = SignedSecretKey::from_armor_file("tests/s2k/malleable_cfb.asc")?;

    let res = key
        .primary_key
        .unlock(&Password::from("wrong"), |_, _| Ok(()));

    assert!(res.is_err());

    let res = key
        .primary_key
        .unlock(&Password::from("password"), |_, _| Ok(()))?;

    assert!(res.is_ok());

    Ok(())
}

/// This is a test case from the OpenPGP interop suite, in the "Mock PQ subkey" section
///
/// It verifies that implementations can gracefully ignore the presence of a subkey that they can't parse.
#[test]
fn test_tolerate_bad_subkey() -> TestResult {
    let _ = pretty_env_logger::try_init();

    const DATA: &str = "Hello World :)";

    let (public, _) =
        SignedPublicKey::from_armor_single(File::open("./tests/ecdh/interop/bad_subkey.pub")?)
            .expect("parse");

    // The ECDH subkey has an unknown curve, and its key material is not an MPI.
    // It can't be parsed, so it's skipped (together with its binding signature).
    assert!(public.public_subkeys.is_empty());

    let (sig, _) = DetachedSignature::from_armor_file("./tests/ecdh/interop/sig")?;

    sig.verify(&public.primary_key, DATA.as_bytes())
        .expect("verify ok");

    Ok(())
}
