use std::{
    fs::File,
    time::{Duration, Instant},
};

use chacha20::ChaCha8Rng;
use pgp::{
    composed::{
        ArmorOptions, CleartextSignedMessage, Deserializable, Message, MessageBuilder,
        SignedSecretKey,
    },
    types::Password,
};
use rand::SeedableRng;

/// Parsing these inputs takes milliseconds in linear time, and tens of seconds in quadratic time.
const LIMIT: Duration = Duration::from_secs(1);

#[test]
#[ignore]
fn many_armor_header_lines_parse_in_linear_time() {
    let mut rng = ChaCha8Rng::seed_from_u64(0);
    let armored = MessageBuilder::from_bytes("", "x")
        .to_armored_string(&mut rng, ArmorOptions::default())
        .unwrap();
    let (begin, rest) = armored.split_once('\n').unwrap();
    let input = format!("{begin}\n{}{rest}", "a: bb\n".repeat(70_000));

    let start = Instant::now();
    Message::from_string(&input).unwrap();
    assert!(start.elapsed() < LIMIT, "took {:?}", start.elapsed());
}

#[test]
#[ignore]
fn many_cleartext_lines_parse_in_linear_time() {
    let mut rng = ChaCha8Rng::seed_from_u64(0);
    let (sk, _) = SignedSecretKey::from_armor_single(
        File::open("tests/rfc9580/v4-ed25519-x25519/tsk.asc").unwrap(),
    )
    .unwrap();
    let armored = CleartextSignedMessage::sign(
        &mut rng,
        &"a\n".repeat(512 * 1024),
        &sk.primary_key,
        &Password::empty(),
    )
    .unwrap()
    .to_armored_string(ArmorOptions::default())
    .unwrap();

    let start = Instant::now();
    CleartextSignedMessage::from_string(&armored).unwrap();
    assert!(start.elapsed() < LIMIT, "took {:?}", start.elapsed());
}
