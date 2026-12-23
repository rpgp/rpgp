# Changelog

All notable changes to rpgp will be documented in this file.

## [0.23.1](https://github.com/rpgp/rpgp/compare/v0.23.0..0.23.1) - 2026-12-23

### ⛰️  Features

- Zeroize in more places ([#991](https://github.com/rpgp/rpgp/issues/991)) - ([7a3dd88](https://github.com/rpgp/rpgp/commit/7a3dd88ac18a700162dab460e02a92def0fca4f5))

### 🐛 Bug Fixes

- Skip RSA session keys that do not match the message ([#989](https://github.com/rpgp/rpgp/issues/989)) - ([4a133e6](https://github.com/rpgp/rpgp/commit/4a133e6cb16b6c08eaa5d47178eae292e6443a31))
- Strip leading zeros when converting an odd integer to an MPI ([#990](https://github.com/rpgp/rpgp/issues/990)) - ([1b8b037](https://github.com/rpgp/rpgp/commit/1b8b03709d41b4131483c066078c5068256b0df8))
- Skip ignored packets without allocating memory - ([6d04687](https://github.com/rpgp/rpgp/commit/6d0468780b4e4136d0ef960e300999783862a892))
- Generate RSA secret keys with p < q ([#984](https://github.com/rpgp/rpgp/issues/984)) - ([20e6c09](https://github.com/rpgp/rpgp/commit/20e6c0919e13fb4f8e6ddfc7495b7c23f8efc1c5))

### ⚙️ Miscellaneous Tasks

- Remove two empty source files ([#985](https://github.com/rpgp/rpgp/issues/985)) - ([6985e97](https://github.com/rpgp/rpgp/commit/6985e974caae842d43209da2a76cf92efd7e61de))

## [0.23.0](https://github.com/rpgp/rpgp/compare/v0.22.1..0.23.0) - 2026-12-19

### ⛰️  Features

- [**breaking**] Forwarding decryption support for more ecdh curves - ([ff42187](https://github.com/rpgp/rpgp/commit/ff42187c12c4b9bbb3c1150e4f48177e28b00958))
- [**breaking**] Ecdsa support for bp256 and bp384 - ([9853bd8](https://github.com/rpgp/rpgp/commit/9853bd8fd82b93247ddfc30626f738a9924343d4))
- [**breaking**] Ecdh support for bp256 and bp384 - ([afd71b7](https://github.com/rpgp/rpgp/commit/afd71b762da300e1263e42c05abc1125db148c43))

### 🐛 Bug Fixes

- *(rsa)* Decrypt a ciphertext shorter than the modulus - ([4113869](https://github.com/rpgp/rpgp/commit/4113869140cae807474ce8c1be5a0618c35aeaee))
- Skip public subkeys that fail to parse, instead of rejecting the key - ([8453afc](https://github.com/rpgp/rpgp/commit/8453afc38b4dd92069de19f9c9861bd5747ce0b5))
- Return InvalidPublicSubkey for all public subkey parse errors, skip in composed key parser - ([9faf83d](https://github.com/rpgp/rpgp/commit/9faf83d83cf49f7327c3fc4d09a14790b8a3bc38))
- Enforce that a v4 primary may only have v4 subkeys - ([83b7157](https://github.com/rpgp/rpgp/commit/83b715727c5f83d3f38bf244697340567183cdff))
- Digest size and field size are in bytes - ([82f37f1](https://github.com/rpgp/rpgp/commit/82f37f12df7bd044cfaa47018efa2ead0decafb7))
- Only parse uncompressed SEC1 points for ecdsa/ecdh public parameters - ([c85abce](https://github.com/rpgp/rpgp/commit/c85abce1c493c55fd7cd173cebf1ece86f9779b9))
- [**breaking**] Stop the message parser from reading overlapping - ([686196f](https://github.com/rpgp/rpgp/commit/686196f17c3654205ae8f0bf56c261b13f6422f8))

### 🚜 Refactor

- [**breaking**] Normalize EcdhPublicParams, allow all curves for decryption with draft-wussler-openpgp-forwarding ([#978](https://github.com/rpgp/rpgp/issues/978)) - ([2438a85](https://github.com/rpgp/rpgp/commit/2438a85e928ff75807f126ccf81ba43daa035eb3))
- DRY ecdsa - ([540d5eb](https://github.com/rpgp/rpgp/commit/540d5eb6a8557329c5546719c3b4325bc357f1f8))
- Rename secret_key_length to field_size, in EcdsaPublicParams and ecdsa::SecretKey - ([34a58fb](https://github.com/rpgp/rpgp/commit/34a58fb8b06407330ddb007a2a413c527bd8b506))
- More robust determination of min_hash_len for ecdsa - ([3a41029](https://github.com/rpgp/rpgp/commit/3a41029ec7ca3ca4d8d153e0c6e373f378d606c7))

### 🧪 Testing

- Decrypt forwarding with p384/p521 keys - ([e7eb717](https://github.com/rpgp/rpgp/commit/e7eb717f03d17e931068158347b151b4b69d9d6b))
- Ensure forwarding requires is_forwardee_key - ([6c0bd4a](https://github.com/rpgp/rpgp/commit/6c0bd4a82eca24c92437e06ce6b03688189f0893))

### ⚙️ Miscellaneous Tasks

- Bump MSRV to 1.89 - ([3d9e540](https://github.com/rpgp/rpgp/commit/3d9e54063aa7e48e0bbdb2d9d11cf793c9036bfb))
- Ignore result files - ([d18d606](https://github.com/rpgp/rpgp/commit/d18d606dcd41822120b54889f36674495941cef6))
- Update zizmor and run it on ubuntu-slim - ([c16df09](https://github.com/rpgp/rpgp/commit/c16df09dfa1648cbc985eaa76b6107c27ac1ad2a))
- Do not install sccache for rustfmt - ([eb05aad](https://github.com/rpgp/rpgp/commit/eb05aadd5744d8e633cdffa7c34293e7fb99a147))

### Dsa

- Use `from_components_unchecked` API to support older keys - ([68c8553](https://github.com/rpgp/rpgp/commit/68c85534e81420c3f5e29fa6667cf2c2239785f1))

## [0.22.1](https://github.com/rpgp/rpgp/compare/v0.22.0..0.22.1) - 2026-12-11

### 🐛 Bug Fixes

- Ensure Ed25519 verifies signatures strictly - ([665cb29](https://github.com/rpgp/rpgp/commit/665cb291fe4cd1455a4e8148ff75dfec66ca86d0))
- Strengthen DSA key requirements ([#960](https://github.com/rpgp/rpgp/issues/960)) - ([e193510](https://github.com/rpgp/rpgp/commit/e19351088c76e35f95940fbbf5a3770bd5095d57))
- Bound armor header and footer parsing - ([b6567de](https://github.com/rpgp/rpgp/commit/b6567de343786dcf1b32b5ffa305497322a38b77))
- Armor: handle header split across read boundaries - ([d76cf8e](https://github.com/rpgp/rpgp/commit/d76cf8eee2e63f3dd7cf5effe966728fe0a4e62e))
- Accept armor headers only at the start of a line - ([ff6a2b6](https://github.com/rpgp/rpgp/commit/ff6a2b6611c6de8367efb47c63c07beb0798d729))

### 🧪 Testing

- Run slow tests in release mode - ([937defa](https://github.com/rpgp/rpgp/commit/937defa5ea1de0516749e9f54943029ff5288981))

### ⚙️ Miscellaneous Tasks

- Bump serde-json - ([66854fc](https://github.com/rpgp/rpgp/commit/66854fc5447514a176680ece90e10398f1d60faf))
- Drop yanked serde deps - ([87b862c](https://github.com/rpgp/rpgp/commit/87b862cfec13fa9c0e00a252bdfd56edce6bc1f1))

## [0.22.0](https://github.com/rpgp/rpgp/compare/v0.21.1..0.22.0) - 2026-12-07

### ⛰️  Features

- Add convenience method to create an ExpirationDuration from days - ([496c060](https://github.com/rpgp/rpgp/commit/496c0605d3dac1edbd32aafe08216030b2110f9e))

### 🐛 Bug Fixes

- *(armor)* Include the decoded data in the CRC24 check ([#911](https://github.com/rpgp/rpgp/issues/911)) - ([cc183b7](https://github.com/rpgp/rpgp/commit/cc183b7d4f02f3c45efc3dc62b59b518450f286c))
- [**breaking**] Make aead nonce/iv size handling more robust ([#891](https://github.com/rpgp/rpgp/issues/891)) - ([a7227df](https://github.com/rpgp/rpgp/commit/a7227dfe7264b1b7b628f869e1432089b9181442))
- Calculate correct packet length when creating anonymous v6 PKESK - ([1a5788b](https://github.com/rpgp/rpgp/commit/1a5788b91726200e1c4ccd697430e59426c82be2))
- [**breaking**] Add error handling for reader error states ([#893](https://github.com/rpgp/rpgp/issues/893)) - ([114d457](https://github.com/rpgp/rpgp/commit/114d457ec6418c800e56eaad2919929fe67ab7ce))
- Ignore whitespace in base64 armor data - ([d60ddec](https://github.com/rpgp/rpgp/commit/d60ddecf136fe4c7dcd7e8bad8f8593e36142d65))
- Unlocking of MalleableCFB; and LegacyCFB for key sizes != 128 - ([5d431d5](https://github.com/rpgp/rpgp/commit/5d431d5dc865cb84b3b73490de08ad96f3d2f37b))
- [**breaking**] Prefer the last expiration time subpacket if there are more than one - ([461c60c](https://github.com/rpgp/rpgp/commit/461c60cbac5aa969ffe23d340915115f2a073472))
- Reject all-zero X25519 shared secrets when encrypting ([#936](https://github.com/rpgp/rpgp/issues/936)) - ([57595fd](https://github.com/rpgp/rpgp/commit/57595fde4a05ea214c45d5becadb8cd15e690607))
- Require a primary key self-signature in SignedKeyDetails::verify_bindings - ([d5c29df](https://github.com/rpgp/rpgp/commit/d5c29df06c03376e39e976d93c7085ef2c6574cb))
- Keep signatures paired with their hashes in SignatureManyReader ([#937](https://github.com/rpgp/rpgp/issues/937)) - ([c4814c9](https://github.com/rpgp/rpgp/commit/c4814c936093ecdbe47f54a8f396ff551c67c979))
- Parse armor headers and cleartext bodies in linear time - ([2cf9b36](https://github.com/rpgp/rpgp/commit/2cf9b36176369e2979085a3c03ca5b77094a0eb4))
- Fix "preferred key server" subpacket length calculation - ([5946f7b](https://github.com/rpgp/rpgp/commit/5946f7bcf51109d8ce2535049fb0389b248c49d1))
- Return an error for RSA secret keys whose primes are invalid - ([fe7ee51](https://github.com/rpgp/rpgp/commit/fe7ee51ccc128c9ea1a1947e5ec5dd44a3263297))
- Extend the length of Key Flags subpacket when flags are set - ([7937905](https://github.com/rpgp/rpgp/commit/79379050776ed6466d4e5f65673fcea04c598e65))

### 🚜 Refactor

- [**breaking**] Box decompressor in CompressedDataReader to limit enum size - ([000e16c](https://github.com/rpgp/rpgp/commit/000e16ccd93caeccb6afe70028e9985820c8a5a7))
- Simplify is_base64_token - ([e47cc71](https://github.com/rpgp/rpgp/commit/e47cc712a91e2f372517be4813fa3431297c8015))

### 📚 Documentation

- Add security contact email ([#922](https://github.com/rpgp/rpgp/issues/922)) - ([c8e86d6](https://github.com/rpgp/rpgp/commit/c8e86d678d3afc0353a4a728241570682f807121))
- Document verify_bindings(); adjustments to backsig checks - ([e333c03](https://github.com/rpgp/rpgp/commit/e333c03164389f68198277e2b55003e6379ea222))

### 🧪 Testing

- Split test_parse_dump between parse errors and verify errors - ([0a98f84](https://github.com/rpgp/rpgp/commit/0a98f845efdb9bb55ca5a57e29d3464e90dae13d))

### ⚙️ Miscellaneous Tasks

- *(clippy)* Fix ordering - ([950136c](https://github.com/rpgp/rpgp/commit/950136c53a6d88a5c0c8dd69ef1293df729e445e))
- *(dependabot)* Setup dependency cooldown - ([db274dd](https://github.com/rpgp/rpgp/commit/db274dd432c60b5580a525609678493ff3389c6b))
- Fewer iterations for mdc_test_checked_first/mdc_test_streaming - ([d9283e1](https://github.com/rpgp/rpgp/commit/d9283e19b54eea7aed52587aea560463d5379110))
- Update nightly Rust - ([565fb68](https://github.com/rpgp/rpgp/commit/565fb685c6c9ad4b3d56e932432396e686463f94))
- Fix cargo::redundant_homepage warning - ([4ffcd95](https://github.com/rpgp/rpgp/commit/4ffcd95863b32d0bcf17d92f66293019fdace3cd))
- Add Rust cache - ([d3e2402](https://github.com/rpgp/rpgp/commit/d3e2402a246e8e20e607dbe642570ba97accb2e4))
- Update flate2 dependency, adjust quine test expectation - ([5681a18](https://github.com/rpgp/rpgp/commit/5681a18886f882d7f5447d5692e6c3d3432ef30a))
- Ignore RUSTSEC-2026-0620 for now ([#923](https://github.com/rpgp/rpgp/issues/923)) - ([87d551c](https://github.com/rpgp/rpgp/commit/87d551c26d239007175325fe80edfd41478e7a1d))
- Update to 2024 edition ([#920](https://github.com/rpgp/rpgp/issues/920)) - ([446c2f6](https://github.com/rpgp/rpgp/commit/446c2f6d3f33a9c5dc938d6753f53dda458e3025))
- Check for non-ASCII and control characters in the source code - ([629f200](https://github.com/rpgp/rpgp/commit/629f2000f0cdfcea9c5578e10999ac57731103f9))
- Setup zizmor - ([1ef8b57](https://github.com/rpgp/rpgp/commit/1ef8b57e4db4288176661406d5d6625e688e5706))

### Api

- Mark {Timestamp,Duration}::{as_secs,from_secs} as const ([#894](https://github.com/rpgp/rpgp/issues/894)) - ([52750e6](https://github.com/rpgp/rpgp/commit/52750e6f5ca849485c368e0a4acf9a189e9a558f))
- [**breaking**] Separate type for expiration duration - ([45e2b68](https://github.com/rpgp/rpgp/commit/45e2b6850133d3f9a650784ea601d049c7dc901e))

## [0.21.1](https://github.com/rpgp/rpgp/compare/v0.21.0..0.21.1) - 2026-11-11

### 🐛 Bug Fixes

- The proptest prelude::* brought in Rng from rand 0.10, that shadowed the rand 0.8 stuff ([#882](https://github.com/rpgp/rpgp/issues/882)) - ([358373c](https://github.com/rpgp/rpgp/commit/358373cb51e86f8daab12bcf06abfccd6c45db8c))
- Check signature type for data signatures - ([cc11d76](https://github.com/rpgp/rpgp/commit/cc11d76f24e47af39ec1c45e44a52e5945f4930e))
- Text mode hashing normalization ([#873](https://github.com/rpgp/rpgp/issues/873)) - ([7f9b04a](https://github.com/rpgp/rpgp/commit/7f9b04ae7c223b0ddb83bafa65fb52473c924a82))

### 🚜 Refactor

- Avoid slice indexing in general ([#872](https://github.com/rpgp/rpgp/issues/872)) - ([33445c4](https://github.com/rpgp/rpgp/commit/33445c4f143b12a17c562ebbe21ebd65bb6269a7))

### 📚 Documentation

- Add comment about manual zeroization - ([136e5c8](https://github.com/rpgp/rpgp/commit/136e5c883096425e64a7ca604568ae7fef7d92f0))

### ⚙️ Miscellaneous Tasks

- Ignore RUSTSEC-2026-0387 - ([ab551db](https://github.com/rpgp/rpgp/commit/ab551db41f034bf34ad889bfa4b120e89881a38b))
- Additional "to_write" cleanup - ([363b985](https://github.com/rpgp/rpgp/commit/363b9854aa0a17a1d8ade6be4dd92e4d8e3d0bda))

## [0.21.0](https://github.com/rpgp/rpgp/compare/v0.20.0..0.21.0) - 2026-10-03

### ⛰️  Features

- [**breaking**] Update pqc references to the now published RFC 9980 ([#825](https://github.com/rpgp/rpgp/issues/825)) - ([fdea8f8](https://github.com/rpgp/rpgp/commit/fdea8f8b84a25d1f740cb6698f85a6f224cea7a5))
- Optionally parse certs with non-canonical MPIs in embedded signatures ([#854](https://github.com/rpgp/rpgp/issues/854)) - ([c90a46b](https://github.com/rpgp/rpgp/commit/c90a46b8d3c015c9222100a71b0baf1e355a51ac))

### 🐛 Bug Fixes

- [**breaking**] Don't panic on short x25519 session key - ([e007cb7](https://github.com/rpgp/rpgp/commit/e007cb77ad4195c1aa5acdfd78aa5ce6d44ec5cd))
- Reject nested embedded signature subpackets ([#852](https://github.com/rpgp/rpgp/issues/852)) - ([56420ba](https://github.com/rpgp/rpgp/commit/56420ba137bcc69eed2af6691405fc181b45e12a))
- Zeroize in secret key unlocking ([#856](https://github.com/rpgp/rpgp/issues/856)) - ([72a4ce9](https://github.com/rpgp/rpgp/commit/72a4ce9cc2d59780898d84e35e7e47381ad93db9))

### 📚 Documentation

- More documentation for Message ([#808](https://github.com/rpgp/rpgp/issues/808)) - ([3cda138](https://github.com/rpgp/rpgp/commit/3cda13893a2fb1471c21a8355111b27765f333db))

### ⚙️ Miscellaneous Tasks

- Drop the asm feature for sha1 ([#814](https://github.com/rpgp/rpgp/issues/814)) - ([e2721b0](https://github.com/rpgp/rpgp/commit/e2721b090796e8f9134771f806ed9a1de2ad9d18))
- Update nightly Rust and apply new clippy fixes - ([819c8dc](https://github.com/rpgp/rpgp/commit/819c8dce175925050e2ce1ee6676a49d335547a8))
- Upgrade crossbeam-epoch to 0.9.20 to fix RUSTSEC-2026-0204 ([#826](https://github.com/rpgp/rpgp/issues/826)) - ([4e6848d](https://github.com/rpgp/rpgp/commit/4e6848dc6d8bf79c401de5dc2a55d675b1e622ca))
- Upgrade spin to 0.9.9 (from yanked version) - ([82aae1f](https://github.com/rpgp/rpgp/commit/82aae1f2eb84b19f5f76edc024ef2ca62cb12283))
- [**breaking**] Drop the unused MAX_BUFFER_SIZE const - ([37d728c](https://github.com/rpgp/rpgp/commit/37d728c53267361d9da49f717d893154d2f97f3e))
- Bump rust toolchain for "cross" to 1.91 ([#853](https://github.com/rpgp/rpgp/issues/853)) - ([d19c915](https://github.com/rpgp/rpgp/commit/d19c915cf67c3eccbf4544a6dd47acfde5a5f031))

## [0.20.0](https://github.com/rpgp/rpgp/compare/v0.19.0..0.20.0) - 2026-06-23

### ⛰️  Features

- Derive Ord for Timestamp ([#738](https://github.com/rpgp/rpgp/issues/738)) - ([12e61b3](https://github.com/rpgp/rpgp/commit/12e61b359cf184bc657e9a464ba628cae6dc93f8))
- Implement more functionality from draft-wussler-openpgp-forwarding ([#723](https://github.com/rpgp/rpgp/issues/723)) - ([47a0ce2](https://github.com/rpgp/rpgp/commit/47a0ce2b548a429e43ad19fb263365bdd58c5c22))
- [**breaking**] By default, MDC-check first when decrypting SEIPDv1; allow optional streaming ([#662](https://github.com/rpgp/rpgp/issues/662)) - ([8e0ef98](https://github.com/rpgp/rpgp/commit/8e0ef9857b7cbc101c241701d70a8dbc99a6860f))
- Handling of ECDSA/EdDSA secret key packets with unknown curve ([#796](https://github.com/rpgp/rpgp/issues/796)) - ([1e3a886](https://github.com/rpgp/rpgp/commit/1e3a8869bcfc637e6254350547d17a143601ee45))

### 🐛 Bug Fixes

- Abort on all-zero x25519 shared secret - ([35e98dd](https://github.com/rpgp/rpgp/commit/35e98dde86d09421a5bb9eaa2077a6160f4639e8))
- Don't panic in legacy_key_id() for v2/3 keys with very short RSA modulus ([#760](https://github.com/rpgp/rpgp/issues/760)) - ([970b18f](https://github.com/rpgp/rpgp/commit/970b18f700d07294cbd47447a3d8ec1ba119b6fb))
- Improve draft-forwarding implementation - ([e0910fe](https://github.com/rpgp/rpgp/commit/e0910fe34b8731c5a98ec504adeee4f278f261e7))
- Catch underflow in a controlled manner - ([c33f55b](https://github.com/rpgp/rpgp/commit/c33f55b38178a8536adca1219eb76b4f33a689ac))
- Subpacket length handling ([#764](https://github.com/rpgp/rpgp/issues/764)) - ([c9b0955](https://github.com/rpgp/rpgp/commit/c9b0955fc85f3e05dfe1d36cf1ae50f9921f890f))
- Timestamp::now() panics in WASM ([#784](https://github.com/rpgp/rpgp/issues/784)) - ([a4dafc8](https://github.com/rpgp/rpgp/commit/a4dafc8f51988494a299ebbfbd941f72d285515e))
- Allow verifying signatures over empty payload - ([010a2df](https://github.com/rpgp/rpgp/commit/010a2df59862b177378c2c1bad2f1c420b2c96ef))

### 🚜 Refactor

- Replace `regex` with `memchr` for newline normalization ([#744](https://github.com/rpgp/rpgp/issues/744)) - ([0800991](https://github.com/rpgp/rpgp/commit/0800991619a0cb8649931ed072292d0a270fd4e8))
- Replace try_key! macro with plain functions - ([a162c07](https://github.com/rpgp/rpgp/commit/a162c07cf9e99687c9cab2c9d8dbba13d6d9f68c))

### 📚 Documentation

- Add GpgFrontend to notable users and libraries ([#769](https://github.com/rpgp/rpgp/issues/769)) - ([2a943ae](https://github.com/rpgp/rpgp/commit/2a943ae9c55e470df51924f56ce3ff3b9619360f))
- Document what ADSK in key flags means - ([2df698c](https://github.com/rpgp/rpgp/commit/2df698c8c1d3f0f9714000cd503998dadc3aa7ab))

### 🧪 Testing

- Don't run a test by default that requires "tests/tests" ([#748](https://github.com/rpgp/rpgp/issues/748)) - ([02d1536](https://github.com/rpgp/rpgp/commit/02d1536f096233829112065e6e7a2bded62c349a))
- Dearmorer gets confused (in debug builds) - ([747dd37](https://github.com/rpgp/rpgp/commit/747dd3755c1af447e72ddca0e5c2631297690f4c))
- Parse incomplete armored data ([#765](https://github.com/rpgp/rpgp/issues/765)) - ([5007673](https://github.com/rpgp/rpgp/commit/5007673bc58cdc939500d46785fa455a0bf1e0d8))
- Add unit test for #146 ([#766](https://github.com/rpgp/rpgp/issues/766)) - ([a8a0790](https://github.com/rpgp/rpgp/commit/a8a07900acd87fa85c6473a38ca4531acac0c2df))

### ⚙️ Miscellaneous Tasks

- Bump dependencies ([#726](https://github.com/rpgp/rpgp/issues/726)) - ([72ffa1c](https://github.com/rpgp/rpgp/commit/72ffa1c51419d663da76e90f59c01430fd61ab3c))
- Disable default `num_enum` features - ([6cb96e1](https://github.com/rpgp/rpgp/commit/6cb96e15fce8b05c7364eadcd9f24e6dc2bbd93e))

### Api

- [**breaking**] Mark legacy ECC curves as such - ([a888a7f](https://github.com/rpgp/rpgp/commit/a888a7fecf3f20f85cb01f37837c371c48370120))

## [0.19.0](https://github.com/rpgp/rpgp/compare/v0.18.0..0.19.0) - 2026-02-02

### ⛰️  Features

- Add helper to use multiple secret keys for decryption - ([4176c07](https://github.com/rpgp/rpgp/commit/4176c073484941ec971d94e7e87fc62909205d76))
- Add back capability to build a SignedPublicKey from a key held externally ([#678](https://github.com/rpgp/rpgp/issues/678)) - ([066d0c5](https://github.com/rpgp/rpgp/commit/066d0c54dc77a60a4527cb55802947d866c14766))
- Expand zeroizing of secret values - ([4db0b6d](https://github.com/rpgp/rpgp/commit/4db0b6d8a15171de9b5cd8df36aa66cb09f3c908))

### 🐛 Bug Fixes

- Support RSA keys up to 8k by default ([#664](https://github.com/rpgp/rpgp/issues/664)) - ([4c42ec1](https://github.com/rpgp/rpgp/commit/4c42ec1105aa1596fcc161f30a1081d943edab09))
- Loosen trait requirements to KeyDetails, where appropriate ([#680](https://github.com/rpgp/rpgp/issues/680)) - ([9221ea1](https://github.com/rpgp/rpgp/commit/9221ea1361c9ef8e899a7f613a294b9da0d8f3ec))
- Adds CertCasual ([#691](https://github.com/rpgp/rpgp/issues/691)) - ([a3e387c](https://github.com/rpgp/rpgp/commit/a3e387cd57474810ed33cd502a8ce98415788d6a))
- Ensure trailing packets are consumed - ([16c2457](https://github.com/rpgp/rpgp/commit/16c2457867476bcb9942c0a13d70d46ef9e350b8))
- Recursion issues in deeply nested messages - ([e82f2c7](https://github.com/rpgp/rpgp/commit/e82f2c7494ba277d62fd372d69b2c008473bbef8))
- Handling of multiple trailing zeros in ecdh for malformed-artifact-compat - ([7eb0682](https://github.com/rpgp/rpgp/commit/7eb0682f43b3079c2d556a69d33c9bf62e2cc602))

### 🚜 Refactor

- [**breaking**] Drop encrypt methods from secret key types ([#670](https://github.com/rpgp/rpgp/issues/670)) - ([cf8a770](https://github.com/rpgp/rpgp/commit/cf8a77005e64ccd853b8afeb4977bc368434202f))
- [**breaking**] Simplify key generation by always signing immediately - ([e111ba1](https://github.com/rpgp/rpgp/commit/e111ba1ac0ed0cda666f191bd2555d6056ba737b))
- [**breaking**] Introduce EncryptionKey trait ([#668](https://github.com/rpgp/rpgp/issues/668)) - ([4a85df9](https://github.com/rpgp/rpgp/commit/4a85df903e89f8041ead910690c40ffccadf111c))
- [**breaking**] New structure for key traits ([#672](https://github.com/rpgp/rpgp/issues/672)) - ([90999d9](https://github.com/rpgp/rpgp/commit/90999d9c0f1ffcb6771222a01c7d5cf9cea34983))
- [**breaking**] Adjust subpacket name "Issuer Key ID", to align with RFC 9580 ([#674](https://github.com/rpgp/rpgp/issues/674)) - ([23214a8](https://github.com/rpgp/rpgp/commit/23214a8af54dda061e719fa8a3587af641f2d504))
- [**breaking**] Replace chrono::DateTime with custom Timestamp ([#673](https://github.com/rpgp/rpgp/issues/673)) - ([2435971](https://github.com/rpgp/rpgp/commit/2435971151a7bdd51a4e72df77f6bbdade823168))
- [**breaking**] Verify -> verify_bindings ([#675](https://github.com/rpgp/rpgp/issues/675)) - ([7ac79b7](https://github.com/rpgp/rpgp/commit/7ac79b72a0bacc8644f1f206bcebdd272d05a5a7))
- [**breaking**] Introduce DecryptionKey ([#679](https://github.com/rpgp/rpgp/issues/679)) - ([86881b3](https://github.com/rpgp/rpgp/commit/86881b329268fe1359a835dd8026b519eb0066e3))
- [**breaking**] Don't export symbols in duplicate  - ([96d94e3](https://github.com/rpgp/rpgp/commit/96d94e310feffaaf2ce65e8c7689f5ba259f4d6e))
- Move support for large rsa keys into a separate feature ([#696](https://github.com/rpgp/rpgp/issues/696)) - ([135017f](https://github.com/rpgp/rpgp/commit/135017f030fbda2e01c8e550e27b7396db51cc68))
- Move some unused decryption code behind cfg(test) - ([73cb9d1](https://github.com/rpgp/rpgp/commit/73cb9d1c737629f49a5920136a50b1bb2a1ced83))
- [**breaking**] Distinguish can_encrypt_comms and can_encrypt_storage in key builder ([#685](https://github.com/rpgp/rpgp/issues/685)) - ([7e3b6c0](https://github.com/rpgp/rpgp/commit/7e3b6c0af21e4a45c2a2dcba67f0b649e0b6e456))
- [**breaking**] Clearly mark v3 key expiration fields as legacy ([#695](https://github.com/rpgp/rpgp/issues/695)) - ([f2aefc8](https://github.com/rpgp/rpgp/commit/f2aefc8914b3f00d00b3618c102fa6563107e185))

### 📚 Documentation

- Reorganize some module-level documentation ([#677](https://github.com/rpgp/rpgp/issues/677)) - ([e2242d6](https://github.com/rpgp/rpgp/commit/e2242d617f284db69c38e9f3f27dff9a92b672ec))
- Add some more API docs ([#640](https://github.com/rpgp/rpgp/issues/640)) - ([29a668e](https://github.com/rpgp/rpgp/commit/29a668e3e6ae10cd1759933e5c9c7466299d271c))

### 🧪 Testing

- *(fuzz)* Port to current API ([#701](https://github.com/rpgp/rpgp/issues/701)) - ([5fd74d0](https://github.com/rpgp/rpgp/commit/5fd74d059dd9fa567afa35679b2484c602f73056))
- Armor with very long line ([#704](https://github.com/rpgp/rpgp/issues/704)) - ([36125a5](https://github.com/rpgp/rpgp/commit/36125a57088a943e30ef7d9147d35f136921e690))
- Cleartext message with "NotDashEscaped" header - ([21b56ad](https://github.com/rpgp/rpgp/commit/21b56ad934330ae063be9d084c613ff252c6058c))

### ⚙️ Miscellaneous Tasks

- *(cargo-deny)* Ignore ml-dsa advisory for now ([#710](https://github.com/rpgp/rpgp/issues/710)) - ([19e469b](https://github.com/rpgp/rpgp/commit/19e469b31eb45a003013db284f3dc5ecd23e8a39))
- Update zeroize_derive to 1.4.3 - ([d155807](https://github.com/rpgp/rpgp/commit/d1558076aa9cc1b17344d677baacbe51b0422905))

## [0.18.0](https://github.com/rpgp/rpgp/compare/v0.17.0..0.18.0) - 2025-11-16

### ⛰️  Features

- Add  Signature::verify_key_third_party - ([91f8a02](https://github.com/rpgp/rpgp/commit/91f8a02012c45b931457b31dfe459a96a4e9410a))
- [**breaking**] Improve handling of large RSA keys - ([466ec9d](https://github.com/rpgp/rpgp/commit/466ec9d0c5fd53ea3e72c72f241346c74f1eb09f))
- [**breaking**] Decryption support for draft-wussler-openpgp-forwarding ([#637](https://github.com/rpgp/rpgp/issues/637)) - ([1e6ac17](https://github.com/rpgp/rpgp/commit/1e6ac17c00e33c3026b40791798a09a34817c74f))

### 🐛 Bug Fixes

- Handle edge case in NormalizedReader LF mode - ([caf31af](https://github.com/rpgp/rpgp/commit/caf31afc11c44ff3e84ae1a5e8ec0ce9bde85b3d))

### 🚜 Refactor

- In text signatures, don't normalize single `\r` characters ([#650](https://github.com/rpgp/rpgp/issues/650)) - ([410c844](https://github.com/rpgp/rpgp/commit/410c844c68ed0fcc0ed9c64ffc2c425c2052572f))

### 📚 Documentation

- Update status information in README ([#645](https://github.com/rpgp/rpgp/issues/645)) - ([f92caf5](https://github.com/rpgp/rpgp/commit/f92caf549c23f01328d3c91c21d8dc597111b203))
- Expand "users" section ([#646](https://github.com/rpgp/rpgp/issues/646)) - ([cfe71ab](https://github.com/rpgp/rpgp/commit/cfe71ab54540c1bdda3fbde4708b8f7ce78ef118))
- Simplify README example code; minor tweaks ([#647](https://github.com/rpgp/rpgp/issues/647)) - ([035d2f6](https://github.com/rpgp/rpgp/commit/035d2f67024b1bbcd06e25922b5cc9bcf0325802))
- Add example + references for encrypt_to_key on Builder - ([dfe1f01](https://github.com/rpgp/rpgp/commit/dfe1f01a347c8af1553250ed0214b99f42092fcd))

### ⚙️ Miscellaneous Tasks

- Bump MSRV to 1.88 - ([ad00ed9](https://github.com/rpgp/rpgp/commit/ad00ed902361d66160864c97ef003e3fe800f53d))
- Happier clippy - ([a02cf93](https://github.com/rpgp/rpgp/commit/a02cf932690d3d127c7155a93cbe208f18811827))
- [**breaking**] Drop unintended visibilities - ([204c51f](https://github.com/rpgp/rpgp/commit/204c51f93f9f141067a16d6d2380f21bcb7a239d))

### Cleanup

- [**breaking**] Drop some high-level semantics functions from the API - ([0f58ea1](https://github.com/rpgp/rpgp/commit/0f58ea1cec37ca271282917d8df81fcf599f365f))

## [0.17.0](https://github.com/rpgp/rpgp/compare/v0.16.0..0.17.0) - 2025-09-25

### ⛰️  Features

- *(deps)* Update bitfields to 1.0 ([#588](https://github.com/rpgp/rpgp/issues/588)) - ([617f6e0](https://github.com/rpgp/rpgp/commit/617f6e0d4c7c40812d5a170e75397279867d897b))
- Helpers for improved string handling - ([80977ca](https://github.com/rpgp/rpgp/commit/80977cafbb01bdb675883a96e06a4e678cf8fa73))
- Adds `signature::Signer` compatibility wrappers  - ([854387a](https://github.com/rpgp/rpgp/commit/854387ac8d91a3e879de14908186b1836679339d))
- [**breaking**] Improve Signature api  - ([500c52e](https://github.com/rpgp/rpgp/commit/500c52e2838d31ed0f4f67c616ae1540984c2fe4))
- Add EcdsaPublicParams::curve and is_supported ([#586](https://github.com/rpgp/rpgp/issues/586)) - ([7d20b3e](https://github.com/rpgp/rpgp/commit/7d20b3eb51d85443c12b13dbc41bce7e173be7f1))
- Improve and expand string APIs ([#587](https://github.com/rpgp/rpgp/issues/587)) - ([4687bcf](https://github.com/rpgp/rpgp/commit/4687bcf8b696919a958e4b067c213fe514edd948))
- Decryption of v5 SKESK (GnuPG proprietary) - ([a5a9f93](https://github.com/rpgp/rpgp/commit/a5a9f9319bea829ed0b0214b03cd4600c680bac8))
- Decryption of packet type 20 AEAD format (GnuPG proprietary) - ([ab0deb8](https://github.com/rpgp/rpgp/commit/ab0deb8a378b194db0197d6208dd5c4087721a8a))
- Implement several standard library extension traits for `Fingerprint` ([#600](https://github.com/rpgp/rpgp/issues/600)) - ([e0357f2](https://github.com/rpgp/rpgp/commit/e0357f2b94f16e9f37e769d82266aa3ea1b6b97a))
- [**breaking**] Configurable signature type for user id/attribute third party certifications - ([e9847b5](https://github.com/rpgp/rpgp/commit/e9847b58d2ca3ef822f3b7fdee37d90c0f395bd2))
- Allow custom signature subpacket configuration in message builder ([#610](https://github.com/rpgp/rpgp/issues/610)) - ([3542021](https://github.com/rpgp/rpgp/commit/3542021fa6cc6b66fc7f00246db07370ec065b40))
- Allow user-provided session key in message builder ([#611](https://github.com/rpgp/rpgp/issues/611)) - ([f168ff3](https://github.com/rpgp/rpgp/commit/f168ff350e2fa24ff147f3abfd1e3c8f42f7077a))
- Handle utf-8 literal data in message builder ([#612](https://github.com/rpgp/rpgp/issues/612)) - ([85439d2](https://github.com/rpgp/rpgp/commit/85439d2030d8bec85263a02e7bf4f0eb3fde887a))
- Implement signing in DetachedSignature - ([5298f1a](https://github.com/rpgp/rpgp/commit/5298f1a1da91d998e42336a2d3ec64e17860ebed))
- Support optional handling of some malformed artifacts ([#636](https://github.com/rpgp/rpgp/issues/636)) - ([e8798c1](https://github.com/rpgp/rpgp/commit/e8798c1b395f7c86f60c41ed40ea61ce75076adf))

### 🐛 Bug Fixes

- Handle parsing of unknown PKESK packets  ([#568](https://github.com/rpgp/rpgp/issues/568)) - ([09a6b1e](https://github.com/rpgp/rpgp/commit/09a6b1ee906f9315875bf153c544d933854f0953))
- Handle PQC algorithms in PublicKeyTrait::is_*_key ([#589](https://github.com/rpgp/rpgp/issues/589)) - ([9a558f8](https://github.com/rpgp/rpgp/commit/9a558f803ebbc06973b67c9159e56babe6452467))
- Make user id self certifications as CertPositive - ([45a318a](https://github.com/rpgp/rpgp/commit/45a318a3cd3742f8854a3db5343183829d84d6ac))
- Make user id self certifications as CertPositive - ([9cec3bb](https://github.com/rpgp/rpgp/commit/9cec3bbd96750559ead06d29d4e31525fb9bb243))
- Always produce IssuerFingerprint subpacket for signatures ([#609](https://github.com/rpgp/rpgp/issues/609)) - ([d2275c1](https://github.com/rpgp/rpgp/commit/d2275c1c24f661d0b92ee935256ac5221d0213b5))
- Disable crc24 check while dearmoring, by default ([#604](https://github.com/rpgp/rpgp/issues/604)) - ([e7825d4](https://github.com/rpgp/rpgp/commit/e7825d4986a3dc5e3aa3b97864ed28d4719c26b8))
- Message::Encrypted may contain zero ESKs ([#615](https://github.com/rpgp/rpgp/issues/615)) - ([f376798](https://github.com/rpgp/rpgp/commit/f3767984202c17901fe98033c7bfe6b22d4e05d9))
- Skip non-critical packets in message reader - ([c60d2b6](https://github.com/rpgp/rpgp/commit/c60d2b6a6ff86ad6f5c967b6772c3fcde86faada))
- If ops metadata doesn't match signature, don't validate ([#616](https://github.com/rpgp/rpgp/issues/616)) - ([a9038e3](https://github.com/rpgp/rpgp/commit/a9038e36ecef3460a0e722e8ff929c10c975265b))
- Csf handling for mixed CR+LF and LF endings ([#626](https://github.com/rpgp/rpgp/issues/626)) - ([7c64f67](https://github.com/rpgp/rpgp/commit/7c64f67c14517df249b6cf2ee62bd355a3d72251))
- Limit length of DSA public parameters ([#627](https://github.com/rpgp/rpgp/issues/627)) - ([26734bb](https://github.com/rpgp/rpgp/commit/26734bb8f9fe2cfb7fa3b8ddac568527312bfdbd))
- Use correct key size when using s2k derive_key ([#644](https://github.com/rpgp/rpgp/issues/644)) - ([3bd7801](https://github.com/rpgp/rpgp/commit/3bd7801b31448bb20b3fc2804401826ee484eff7))

### 🚜 Refactor

- Restructure Tag ranges to align with RFC 9580 - ([b08c08a](https://github.com/rpgp/rpgp/commit/b08c08aa587941aac6e0528a0e88b4ca49882518))
- Rename StandaloneSignature to DetachedSignature - ([47d0581](https://github.com/rpgp/rpgp/commit/47d0581a464fc985c9d249deee3d63fa536e5e14))
- Use bare signature packets in CleartextSignedMessage - ([3f7b661](https://github.com/rpgp/rpgp/commit/3f7b661e589784f5613f7765974e8a329cef58dc))
- Minor code cleanup ([#635](https://github.com/rpgp/rpgp/issues/635)) - ([cb2c08a](https://github.com/rpgp/rpgp/commit/cb2c08acc3989f49da875faa46cad3e920351d3a))

### 📚 Documentation

- Update FAQ entry about PQC ([#566](https://github.com/rpgp/rpgp/issues/566)) - ([aaea3c6](https://github.com/rpgp/rpgp/commit/aaea3c69cc4d1788c9f18942b03c96a4c6b71e1a))
- Fix top level example in README ([#598](https://github.com/rpgp/rpgp/issues/598)) - ([89ce8b7](https://github.com/rpgp/rpgp/commit/89ce8b726cc730b0b20e4a7b51927e6c55ce0b10))
- Typo fix ([#608](https://github.com/rpgp/rpgp/issues/608)) - ([d945332](https://github.com/rpgp/rpgp/commit/d9453324aa0a3f0f18b0caa929a70f0633f2a2be))
- Add examples of key generation and encryption/decryption ([#601](https://github.com/rpgp/rpgp/issues/601)) - ([cccb248](https://github.com/rpgp/rpgp/commit/cccb2486210f32210a84ff69a717bdea2497ea27))
- Examples README ([#631](https://github.com/rpgp/rpgp/issues/631)) - ([850cf82](https://github.com/rpgp/rpgp/commit/850cf820cb1e19cc44f911e8751d034d848294cb))
- Notes on weak hash algorithms in SECURITY_STATUS.md - ([c64708e](https://github.com/rpgp/rpgp/commit/c64708e4caa8777f89687b8ed591881926d1a90d))
- Some OpenPGP context, outline rPGP's scope - ([90ea61d](https://github.com/rpgp/rpgp/commit/90ea61d34048c0c1e5d0fcd7227c3d5d4fdeb078))
- Move information about features to README ([#642](https://github.com/rpgp/rpgp/issues/642)) - ([e38cafd](https://github.com/rpgp/rpgp/commit/e38cafd30550e34fab98b804c6af0bc9ffa00499))

### ⚡ Performance

- Avoid double buffering in aead decryptor ([#576](https://github.com/rpgp/rpgp/issues/576)) - ([c8e8035](https://github.com/rpgp/rpgp/commit/c8e80352d72320417aefe3385ce9ca38b8af3372))
- [**breaking**] Improve encrypt and decrypt performance - ([c359bea](https://github.com/rpgp/rpgp/commit/c359beae1bc3530753dc1c6814a7b1556590930e))

### 🧪 Testing

- *(fuzz)* Adjust to rPGP API ([#621](https://github.com/rpgp/rpgp/issues/621)) - ([cec6cc0](https://github.com/rpgp/rpgp/commit/cec6cc0fe0d0b6fc07b218c88fe95eefdfc3afd9))
- *(fuzz)* Some improvements to the fuzz tests ([#633](https://github.com/rpgp/rpgp/issues/633)) - ([2d571f8](https://github.com/rpgp/rpgp/commit/2d571f8fa909a051658b07371dac9bca35389abf))
- Impl proptest for encrypted data packets ([#606](https://github.com/rpgp/rpgp/issues/606)) - ([5af9c10](https://github.com/rpgp/rpgp/commit/5af9c10bbf50fd5f36eb79df4142c3ab8e74873b))

### ⚙️ Miscellaneous Tasks

- Run Windows tests with the specified target triple  - ([8dd4843](https://github.com/rpgp/rpgp/commit/8dd48436b78c0e63ea0b65603e4322e95faee186))
- Happy clippy - ([7bf62ef](https://github.com/rpgp/rpgp/commit/7bf62efb3c843ef0eac1dc8ec77fd71e5d4696c3))
- Cleanup crate-type ([#594](https://github.com/rpgp/rpgp/issues/594)) - ([8250edb](https://github.com/rpgp/rpgp/commit/8250edba110469c71d8944e29e7c2b50b98c8959))

### Adapter

- Expose the public key ([#603](https://github.com/rpgp/rpgp/issues/603)) - ([9b83ac8](https://github.com/rpgp/rpgp/commit/9b83ac8d46dbd274496bef4f36d112233b18fd04))

### Cleanup

- Rename Tag::GnupgAead to GnupgAeadData ([#624](https://github.com/rpgp/rpgp/issues/624)) - ([ffa34ad](https://github.com/rpgp/rpgp/commit/ffa34ad4a44c522d30534579eac818301d0d83ef))
- Rename GnupgAeadConfig to GnupgAeadDataConfig ([#641](https://github.com/rpgp/rpgp/issues/641)) - ([1b6fbc2](https://github.com/rpgp/rpgp/commit/1b6fbc2072bd3295aa1c122ce74816e92c2e0b94))

## [0.16.0](https://github.com/rpgp/rpgp/compare/v0.16.0-alpha.3..0.16.0) - 2025-05-29

### ⛰️  Features

- Update to draft-ietf-openpgp-pqc-10 ([#565](https://github.com/rpgp/rpgp/issues/565)) - ([01a9643](https://github.com/rpgp/rpgp/commit/01a96430774b9b83216d39dcfd7d4b20e6abc0bd))

### 🚜 Refactor

- Cleanup the interface of crypto::*::SecretKey - ([45e1ea8](https://github.com/rpgp/rpgp/commit/45e1ea867cb863412d60e08cf2bb5de90962a685))

## [0.16.0-alpha.3](https://github.com/rpgp/rpgp/compare/v0.16.0-alpha.2..0.16.0-alpha.3) - 2025-05-27

### ⛰️  Features

- Impl Deref for pgp::crypto::ed25519::SecretKey ([#562](https://github.com/rpgp/rpgp/issues/562)) - ([e5d44a2](https://github.com/rpgp/rpgp/commit/e5d44a2e510bf9edcfc38d0e515a645ac5676ab8))

### 🐛 Bug Fixes

- Skip padding packets analogously to marker packets ([#563](https://github.com/rpgp/rpgp/issues/563)) - ([d667b67](https://github.com/rpgp/rpgp/commit/d667b671bc834c606acb22cea4d4c10a2402eb4e))

### Errors

- Lower enum size from 120 bytes to 80 ([#561](https://github.com/rpgp/rpgp/issues/561)) - ([490fc22](https://github.com/rpgp/rpgp/commit/490fc229382bf60f16d75f04be15d53f4b081246))

## [0.16.0-alpha.2](https://github.com/rpgp/rpgp/compare/v0.16.0-alpha.1..0.16.0-alpha.2) - 2025-05-26

### ⛰️  Features

- Implement PQC draft 08  - ([a843ebf](https://github.com/rpgp/rpgp/commit/a843ebf8063479ffbb6deec56ac768f8f30ea284))
- Add support for V6 keygen ([#539](https://github.com/rpgp/rpgp/issues/539)) - ([33097df](https://github.com/rpgp/rpgp/commit/33097dfd1d1113c14359c5c680398a85e403c3ad))
- Implement PublicKeyAlgorithm::is_pqc ([#552](https://github.com/rpgp/rpgp/issues/552)) - ([6e6fa24](https://github.com/rpgp/rpgp/commit/6e6fa24c13ff1868d22fc9b13e0cb1e6f49e0f50))
- Imprint function  - ([c17d370](https://github.com/rpgp/rpgp/commit/c17d370b434ea5eb7ae5b602d6602f64051010b3))
- Implement primary key binding signing; cleanup fn names - ([976a03c](https://github.com/rpgp/rpgp/commit/976a03ce45fd8a25e26368b93f1c63100037583f))
- Update pqc tests and links to draft-ietf-openpgp-pqc-09  - ([7dfdf40](https://github.com/rpgp/rpgp/commit/7dfdf40ce2c75ede2f17da8c37f45cb74a285518))

### 🐛 Bug Fixes

- *(message)* Remove done state in sym_encrypted reader - ([9c78e99](https://github.com/rpgp/rpgp/commit/9c78e99b6223722e29e9ca39e8610072d81e8df9))
- Make KeyDetails::new public again ([#557](https://github.com/rpgp/rpgp/issues/557)) - ([cff8ea2](https://github.com/rpgp/rpgp/commit/cff8ea28b8901dfcaf9da1ccc9c42818440e6f7b))
- Check primary key binding signature for signing capable subkeys - ([cd4ca99](https://github.com/rpgp/rpgp/commit/cd4ca99dbef0b7ef177a357db42d04d01edc84ed))
- Produce and handle embedded primary key binding (backsig) - ([af4fb28](https://github.com/rpgp/rpgp/commit/af4fb28c01fd72d35a072e279583e5aa285f39d8))

### 🚜 Refactor

- Move subkey binding creation to packet - ([4834bde](https://github.com/rpgp/rpgp/commit/4834bde2018126e6f702e3e241f910e53dd3e53c))

### 📚 Documentation

- Add a bit of text ([#532](https://github.com/rpgp/rpgp/issues/532)) - ([e83f4e9](https://github.com/rpgp/rpgp/commit/e83f4e9817dafbf3d45816287e073631dd7e5c45))
- Add doctest example for listing User IDs in a key ([#553](https://github.com/rpgp/rpgp/issues/553)) - ([21c735b](https://github.com/rpgp/rpgp/commit/21c735b535a67e5f7958cc607d38364bdfc1a7e7))

### 🧪 Testing

- Generate key with signing capable subkey, check embedded signature - ([e4cc899](https://github.com/rpgp/rpgp/commit/e4cc899c609da63caecf2afe187444a3210ebd20))

### Cleanup

- Simplify SignatureConfig creation ([#559](https://github.com/rpgp/rpgp/issues/559)) - ([9c1c3c0](https://github.com/rpgp/rpgp/commit/9c1c3c084574f776e423438f1c3809cea152c53e))

## [0.16.0-alpha.1](https://github.com/rpgp/rpgp/compare/v0.16.0-alpha.0..0.16.0-alpha.1) - 2025-04-10

### ⛰️  Features

- Stable implementation for x448 and ed448 ([#527](https://github.com/rpgp/rpgp/issues/527)) - ([0824c3b](https://github.com/rpgp/rpgp/commit/0824c3bd6ed11ed4145a2e5e11eadbc6fb5fb046))

### 🐛 Bug Fixes

- Handle empty dash-escaped lines in CSF - ([29ee830](https://github.com/rpgp/rpgp/commit/29ee8306bd8f1e6fde3e94fb39d1c71e647bca3e))
- Handle unknown key material - ([ed5805b](https://github.com/rpgp/rpgp/commit/ed5805b541dad4b49c6fa69b0bc19b5c50657f8e))
- Fmt - ([d86fb72](https://github.com/rpgp/rpgp/commit/d86fb72a5b023b1db63deff87a5f328642bd3f60))
- Do not stringify errors wrapped in io::error - ([f54c52b](https://github.com/rpgp/rpgp/commit/f54c52b0091558c31f1e061728ba4ae8fec64768))
- Correctly handle more unknown data - ([d226255](https://github.com/rpgp/rpgp/commit/d226255c480d6129858008a1f67bcbd3da4e7639))
- Typo - ([e148e03](https://github.com/rpgp/rpgp/commit/e148e03e4aa4ed5352e3b6d5984d9731807e0c1a))
- Undo not needed changes - ([f5857da](https://github.com/rpgp/rpgp/commit/f5857daaf7b8ea0c60d63862c39901510f7a1fd6))
- Undo match statements - ([a34bf93](https://github.com/rpgp/rpgp/commit/a34bf939b85ae5879a6b7c03e30f4f3125011766))

### 🚜 Refactor

- Extract aead error types - ([94b5480](https://github.com/rpgp/rpgp/commit/94b54802bb9e9ec2d5c568af75ceee58d6cfe2de))
- Extract aes_kw error - ([68cbfbb](https://github.com/rpgp/rpgp/commit/68cbfbb4b119ae1abc8985f0a4d893d879a852de))
- Extract checksum errors - ([406b062](https://github.com/rpgp/rpgp/commit/406b062919e7a3bd5650b81400368e652232cc05))
- Handle unknown signature versions - ([f06b6d6](https://github.com/rpgp/rpgp/commit/f06b6d69440515c61f8fb34a34c500c0dc291d26))
- Hash specfic error - ([c3193f3](https://github.com/rpgp/rpgp/commit/c3193f3b8a4b8e60785f9c46bec94adea0595ccb))
- Explicit imports of macros - ([1be4727](https://github.com/rpgp/rpgp/commit/1be47278587280ee38a1ecfa841c24f6a987fe45))
- Allow better error handling on the MessageBuilder - ([63d4fd4](https://github.com/rpgp/rpgp/commit/63d4fd4c8682c475764ac31ab7d31ae551964002))
- Cleanup deps in Cargo.toml - ([300ac60](https://github.com/rpgp/rpgp/commit/300ac6097db7256db4b13ec06e02a7b58865a232))

### ⚡ Performance

- Small refactors to optimize parsing - ([c9f1fbb](https://github.com/rpgp/rpgp/commit/c9f1fbbe76c8e57bde756781f304b245f0baeead))

### 🧪 Testing

- Rename OpenPGP files from .gpg to .pgp  - ([ddbd52c](https://github.com/rpgp/rpgp/commit/ddbd52cf373469c0074a5bae11a58e2099cae161))
- Update error counts - ([e6e9b09](https://github.com/rpgp/rpgp/commit/e6e9b09272d1858cac262ceae27d5d50197bcafa))
- Single decompression of quine is ok - ([58998d1](https://github.com/rpgp/rpgp/commit/58998d1eae4b5e5f4faf47c06d3c87f125a31370))
- Avoid pulling in rpgp@0.10 - ([d3058d0](https://github.com/rpgp/rpgp/commit/d3058d00120528b7de16921fd7a552b8ad18f786))
- Normalize line endings for windows - ([49dd58d](https://github.com/rpgp/rpgp/commit/49dd58dab6dfeb225d3f1283aae21868ea41e433))

### ⚙️ Miscellaneous Tasks

- Fix typos - ([7fcc23d](https://github.com/rpgp/rpgp/commit/7fcc23daa8a9b23f0c7f03faa85d5b6aa7cd9884))
- Remove empty file - ([d2a92c4](https://github.com/rpgp/rpgp/commit/d2a92c40986ce0157c73f448431f71ffe70ae65e))
- Reorder - ([4b7955b](https://github.com/rpgp/rpgp/commit/4b7955b51962faade548a76b05a90f341bb328d1))
- Check curve on other OSes as well - ([96afabc](https://github.com/rpgp/rpgp/commit/96afabc6941d70fd16b2ae506c17074acd369b78))
- Disable x448 on windows - ([397d6e3](https://github.com/rpgp/rpgp/commit/397d6e39f3cc75a5257bc68f77a79d3a77748c3d))

### Deps

- Stop using derive-more beta - ([e333bdb](https://github.com/rpgp/rpgp/commit/e333bdb203a848ec4b33db6aa9fc24aa03a7a06e))

### Wip

- Unkown algorithme ops - ([6a399b3](https://github.com/rpgp/rpgp/commit/6a399b318385d950a7c9b0a017afa4a15e9b57e5))

## [0.16.0-alpha.0](https://github.com/rpgp/rpgp/compare/v0.15.0..0.16.0-alpha.0) - 2025-04-02

### ⛰️  Features

- *(message builder)* Allow password and public key encryption to be mixed - ([01b5c3e](https://github.com/rpgp/rpgp/commit/01b5c3e2a8150da579faf36618d6375687592d43))
- Introduce mmap based file parsing - ([a893ee2](https://github.com/rpgp/rpgp/commit/a893ee2dbd9cbd5868d734b1e7b2b2d6bd4e1c77))
- Start setting up a message builder - ([98a9350](https://github.com/rpgp/rpgp/commit/98a93508e80f3187841da6c5e9e3b1cb509881c1))
- Avoid allocations in signature calculations - ([f3303a1](https://github.com/rpgp/rpgp/commit/f3303a17437b9f9f1cfae642a73adf64610e4b57))
- Roundtrip elgamal secret keys properly - ([28012d8](https://github.com/rpgp/rpgp/commit/28012d8a5af23e836c10f30db8ae017603767b64))
- Implement new type `SubpacketLength` - ([3ffc914](https://github.com/rpgp/rpgp/commit/3ffc914d43c1b343a608b7433e5c63b393d25c62))
- Introduce dyn compatible SigningKey trait - ([8b2e1ce](https://github.com/rpgp/rpgp/commit/8b2e1ce0a040cc4df5cc62520284bb5459c819c1))
- Implement seipdv2 support for the message builder - ([21f259c](https://github.com/rpgp/rpgp/commit/21f259cacb746c15849913f82521dab8d5330360))
- Type safe chunk sizes for seipdv2 - ([58d3534](https://github.com/rpgp/rpgp/commit/58d35343a3372c261534da376c95b41c7a55f8ae))
- Implement ascii armor writing - ([003f1ee](https://github.com/rpgp/rpgp/commit/003f1ee01deccb900a44e5968c31f4e2737a3ae9))
- Start work on streaming based message reader - ([cc17c24](https://github.com/rpgp/rpgp/commit/cc17c246121caa774fdf4208ea06f03766996ec5))
- Handle invalid trailing data - ([934920d](https://github.com/rpgp/rpgp/commit/934920d0f2cd580eda79b663246d91e2805e64ee))
- Allow for legacy decryption - ([7f8bada](https://github.com/rpgp/rpgp/commit/7f8badaa77da3b6d1a43a12471ffc70aeaac0b34))
- Add encrypt_to_key_anonymous functions - ([0e3ff66](https://github.com/rpgp/rpgp/commit/0e3ff663f8d66599274ac2ad010ad21d2829af06))

### 🐛 Bug Fixes

- PublicKeyAlgorithm 16 is ElGamal encrypt only - ([5538d80](https://github.com/rpgp/rpgp/commit/5538d80c96055c48672a1baf836b62ce3418d7a7))
- Handle ElgamalEncrypt secret key material - ([f4c1297](https://github.com/rpgp/rpgp/commit/f4c12970ae4ba1590dde6d7b4d89350785bbef22))
- Handle invalid subpackets properly - ([a32a6af](https://github.com/rpgp/rpgp/commit/a32a6afbd0d7fa57890247768874af9b83bb7ece))
- Remove plural - ([164c970](https://github.com/rpgp/rpgp/commit/164c97077bb154d53346443c102d1008c9416495))
- Correctly handle multiple nested signed messages - ([e9674ce](https://github.com/rpgp/rpgp/commit/e9674ce3a039d65855d805ea34638061efb878be))
- Implement full handling of known keyflags - ([a988e23](https://github.com/rpgp/rpgp/commit/a988e23d08f20cca6e6da02ce84d3480070dbbd4))
- Handle nested marker for OPS - ([907c337](https://github.com/rpgp/rpgp/commit/907c3373409232b9cee0c94b7788fa52893dc776))
- Handle empty CSF message body - ([03439a0](https://github.com/rpgp/rpgp/commit/03439a001b2486edcbdd56d15ebbc590385464b3))
- Check that fixed part is as long as it claims to be ([#497](https://github.com/rpgp/rpgp/issues/497)) - ([86cc9fa](https://github.com/rpgp/rpgp/commit/86cc9fa51dc73cffc6369b81366c211e7d7c104a))
- Handle trailing data in symencryptedprotected reader - ([26e2521](https://github.com/rpgp/rpgp/commit/26e25216af60d4610442cc58d93410f6a9d3295b))
- Do not try to parse v5 signatures as v4 - ([2154f0d](https://github.com/rpgp/rpgp/commit/2154f0d1271b1f10cd644eb950ce29e8c4604239))
- Do not attempt to allocate overy large buffers when parsing - ([1370a3f](https://github.com/rpgp/rpgp/commit/1370a3f9224ee8d1ecd23a5d4a39c8d5c2abaf5f))
- Enforce Send for Message - ([b0f7b83](https://github.com/rpgp/rpgp/commit/b0f7b83c144b9104c12ed08e807baaad2ce44533))
- Do not loose signing information on the message builder - ([4837145](https://github.com/rpgp/rpgp/commit/48371456c251ac30324e7dd90db97ee0bf51fce9))
- Correctly propagate packetheader version - ([cbb44a1](https://github.com/rpgp/rpgp/commit/cbb44a1d1efe670435c735fb7b600f10073b5c86))

### 🚜 Refactor

- Use bytes internally - ([b0026ba](https://github.com/rpgp/rpgp/commit/b0026ba6c61546974b2e28ae3d1a37297cee468c))
- Pass bytes through - ([dbc4cb2](https://github.com/rpgp/rpgp/commit/dbc4cb2602b7637325a3dd3aa2e8205d49e1ec83))
- Remove macro usage in sym crypto - ([202c584](https://github.com/rpgp/rpgp/commit/202c584bde9e922a1b9b3d4b652cb46a693d1801))
- Avoid intermediary allocations in packet writing - ([556a7c1](https://github.com/rpgp/rpgp/commit/556a7c161f3e23693242c68070231972b9f904ce))
- Store public keys better - ([a00f3ad](https://github.com/rpgp/rpgp/commit/a00f3ade543acb79744c2d4b2bea3257bbb15027))
- Store dsa public params as key - ([c25f0dd](https://github.com/rpgp/rpgp/commit/c25f0dd1b6f13083fa959f5f00aa51ebb1dcfcef))
- Store ed25519 public params as keys - ([61e4998](https://github.com/rpgp/rpgp/commit/61e4998db98c25fc74c9174ea999fba5b28082d0))
- Store x25519 public params as key - ([e164d94](https://github.com/rpgp/rpgp/commit/e164d943772507d57863f30d69373d1644d71e3a))
- Split up public params into mods - ([cbef72b](https://github.com/rpgp/rpgp/commit/cbef72bd2dd8e9f8c63ed2acb5a7c629f75ba97a))
- Make signer trait more type safe - ([5111dad](https://github.com/rpgp/rpgp/commit/5111dad514829c0199c1e9b32a3532674f3a13a0))
- Merge secretkeyrepr and plainsecretparams - ([2e802fe](https://github.com/rpgp/rpgp/commit/2e802fe59396153d3476db814d7529c598cc157a))
- Cleanup keyid - ([dffc8f0](https://github.com/rpgp/rpgp/commit/dffc8f0ace9ac106ff78771a17fd02caa369405c))
- Remove unused PublicParams from Signer trait - ([e97fd46](https://github.com/rpgp/rpgp/commit/e97fd46af4a6d55d6f2e88959aa0650b56e572ff))
- Normalize secret key generation - ([ad5f029](https://github.com/rpgp/rpgp/commit/ad5f0297032519ad34de0ca5daa3f100c9c4cd90))
- Replace bstr with bytes - ([03c405c](https://github.com/rpgp/rpgp/commit/03c405c6b92d7fb1da771e93c0a988930c0a4aa6))
- Start replacing nom with custom bytes parsing - ([ab4f266](https://github.com/rpgp/rpgp/commit/ab4f2662e9696519372c1d08a1f0c1c6a8ec6150))
- Switch to extension methods - ([73fbd4a](https://github.com/rpgp/rpgp/commit/73fbd4a085439daddb66a55743f5f32e79ddb6ab))
- Extract pkeskbytes - ([6f0d2b0](https://github.com/rpgp/rpgp/commit/6f0d2b0216f75b749eb00efc888e7a88298bf703))
- Cleanup user attribute packet - ([ac64021](https://github.com/rpgp/rpgp/commit/ac6402199f83dd5f759ba20c03eaa4de455bc669))
- Sym_key_encrypted_session_key - ([ee869e3](https://github.com/rpgp/rpgp/commit/ee869e39f28cd8fbcb8ec753e3596f0388ce3fbf))
- One_pass_signature - ([09ad24e](https://github.com/rpgp/rpgp/commit/09ad24e994657fefac4d405360c4a1edd9e2a5fd))
- Update signature parsing - ([5355d27](https://github.com/rpgp/rpgp/commit/5355d273df317100fa3b43cb23b74511316f629c))
- Packet header parsing - ([9d3115c](https://github.com/rpgp/rpgp/commit/9d3115c2acc754908d7880cbfb17ae409d60e2b9))
- Introduce packetbody - ([8b0ec45](https://github.com/rpgp/rpgp/commit/8b0ec45579a205858789fa62e1422476b54eb4e8))
- Fully extract packetheaders and their versions - ([17c38b9](https://github.com/rpgp/rpgp/commit/17c38b953fca5862d77ceb35fb6016ced57ab67a))
- Convert public and secret key parsing - ([99f9634](https://github.com/rpgp/rpgp/commit/99f9634f3079de8d30ac9616ebe9d23296449f00))
- Back to a single mpi type - ([c384f36](https://github.com/rpgp/rpgp/commit/c384f361d3e950b6d960fecada1c225ba0473a77))
- Remove dead code from utils - ([25e9ee3](https://github.com/rpgp/rpgp/commit/25e9ee3fe8ae77408b166309cd06260f5dab9469))
- Remove bitfield dep - ([97c5d35](https://github.com/rpgp/rpgp/commit/97c5d35d25be39019f18a35afa60e2cd6aec78b2))
- Make passwords bytes based - ([d61f733](https://github.com/rpgp/rpgp/commit/d61f733ad1515337318a58fc1d32dec3422d1c4e))
- Cleanup hash implementation - ([e96fa25](https://github.com/rpgp/rpgp/commit/e96fa25842f9a7f772d96bf848926359ef23dfd3))
- Apply rust naming convention to hashalgorithm - ([9dd2e74](https://github.com/rpgp/rpgp/commit/9dd2e74941aaf1d93ef306d1e6f022510e4d0579))
- Builder encryption is now based on type states - ([a3c96e5](https://github.com/rpgp/rpgp/commit/a3c96e5760cd38ea9dacd6dcfc9eaa1c5f989958))
- Move decrypt_session_key - ([10182d0](https://github.com/rpgp/rpgp/commit/10182d0176d1ed7dd583384eca2941134fb8a05c))
- Split readers into their own files - ([85b14b9](https://github.com/rpgp/rpgp/commit/85b14b901f8b2f46594c961afe8a9e571c9e3799))
- Normalize mod.rs -> <name>.rs convention - ([65f884c](https://github.com/rpgp/rpgp/commit/65f884c4b430e41887810c35b394140ca3b1ae81))
- Move base64 related code into its own module - ([085c9ca](https://github.com/rpgp/rpgp/commit/085c9cabc200cb533a4298dce79a0840be56beec))
- Cleanup imports using cargo-make - ([fe8c5d0](https://github.com/rpgp/rpgp/commit/fe8c5d0f2d2b980bd8c0401d81c17064469d382f))
- Cleanup types module - ([dc96aeb](https://github.com/rpgp/rpgp/commit/dc96aeb03221db3ca6ee32bd13397953b291c491))
- MpiBytes -> Mpi - ([6b75d02](https://github.com/rpgp/rpgp/commit/6b75d023004052154a16e5e26355b8f8a914e4bb))
- Remove toplevel reexports - ([15c4ab1](https://github.com/rpgp/rpgp/commit/15c4ab1b628683d9f9d883610fb19902aba544c7))
- Deduplicate exports in composed - ([af09ae4](https://github.com/rpgp/rpgp/commit/af09ae4a9733f0cc757eff24f5a632932abba015))

### 📚 Documentation

- Add note on compatibility reasons to use seipdv1  - ([24cd29c](https://github.com/rpgp/rpgp/commit/24cd29cd1b3429812125477496a1cc0ab69ad0bc))
- Include crate README in docs for automatic example validation ([#468](https://github.com/rpgp/rpgp/issues/468)) - ([8dd2efc](https://github.com/rpgp/rpgp/commit/8dd2efc9d4e9989568024f98dac1cd85b6481a67))

### ⚡ Performance

- Reduce allocations - ([c620822](https://github.com/rpgp/rpgp/commit/c620822f05981f01ad0fbd6dd639d25bc5449566))
- Avoid allocations when reading fixed tags - ([32c418a](https://github.com/rpgp/rpgp/commit/32c418a00de8fac8f495f563668032b3842f34c3))

### 🧪 Testing

- Update dump tests for dsa - ([f2c9655](https://github.com/rpgp/rpgp/commit/f2c96557bf827dfb124eedf30d19f741a4f951c8))
- Load Carol test key from openpgp-samples - ([ee0cb7a](https://github.com/rpgp/rpgp/commit/ee0cb7a82e44e4299287889257fb1999b2f86b27))
- Add failing test for subpacket key length - ([2b08dce](https://github.com/rpgp/rpgp/commit/2b08dceb8dd833c592c28c65585ec0a05fb9446d))
- Parse CSF messages with pgp::Any::from_armor - ([31a384f](https://github.com/rpgp/rpgp/commit/31a384f4de944a180029a82b021c3af98d367b43))
- Drop leniency tests for now ([#498](https://github.com/rpgp/rpgp/issues/498)) - ([f4fea91](https://github.com/rpgp/rpgp/commit/f4fea91b6a817d8cafaef8b00335772cd5da79e4))
- Packet excess consumption ([#508](https://github.com/rpgp/rpgp/issues/508)) - ([ffcb250](https://github.com/rpgp/rpgp/commit/ffcb250d0cfc466c5e2c263a087e239b4459475c))
- Port fuzz tests - ([ce0e221](https://github.com/rpgp/rpgp/commit/ce0e221f22d94e1508d84117fcbddc3c9b7d0be2))

### ⚙️ Miscellaneous Tasks

- Fixup versions - ([dcf7ad2](https://github.com/rpgp/rpgp/commit/dcf7ad2c50b694e273055d0538926563c4ae215d))
- Fixup - ([20b38c2](https://github.com/rpgp/rpgp/commit/20b38c237e6bdd49210e9be03d34ccbee1e79599))
- Make `cargo` not pull the tests submodule when referencing rpgp via git - ([4f9ffd0](https://github.com/rpgp/rpgp/commit/4f9ffd03b5a641b42a55539b9b5934b168af2342))
- Don't handle text-mode literals; but allow explictly setting signature type ([#496](https://github.com/rpgp/rpgp/issues/496)) - ([dda1ed4](https://github.com/rpgp/rpgp/commit/dda1ed47fec99e3bb2c9e9af869cd6fd68170647))
- Run doctests ([#487](https://github.com/rpgp/rpgp/issues/487)) - ([be19029](https://github.com/rpgp/rpgp/commit/be1902930d08b1cd63d5e154844f6468c69b7aa6))
- Run cross tests in release mode - ([191c463](https://github.com/rpgp/rpgp/commit/191c4636e09e53b13e90d2f8771a06100cb81804))
- Bring back deny unsafe - ([0322ad1](https://github.com/rpgp/rpgp/commit/0322ad1abb9b06a7ad0f2741c3fb45962cd0a99c))
- Ignore Cargo.lock for fuzz - ([3cab978](https://github.com/rpgp/rpgp/commit/3cab97826c632be7b06894af8eaf60f2852d45b7))

### Builder

- Handle unencrypted - ([2d3513b](https://github.com/rpgp/rpgp/commit/2d3513b06008030302287a3923fc0a0aa385b805))
- Implement handling of different data modes - ([5641fc6](https://github.com/rpgp/rpgp/commit/5641fc610a9f6da91b3f47bd967005c3391dbed8))
- Cleanup seipd configuration - ([544cd96](https://github.com/rpgp/rpgp/commit/544cd962008922165a46c9c9423b4a12ffda8134))
- Fix first partial chunk size being sized wrong - ([89c0b40](https://github.com/rpgp/rpgp/commit/89c0b40265820d978528df99d6fb0c554014d238))

### Errors

- Capture optional backtraces - ([216200f](https://github.com/rpgp/rpgp/commit/216200f9294d8e42e4069b5b30936a32b5bab90e))

### Reader

- Support for partial packets - ([c691625](https://github.com/rpgp/rpgp/commit/c6916250880e2242aa86e33e90e432cc14ce77ea))

### Wip

- Start implementing proptest for individual packet types - ([eb87c2e](https://github.com/rpgp/rpgp/commit/eb87c2e96394ba1eba245c2c4ac3cf277f80a825))
- Error handling with snafu - ([2df12f5](https://github.com/rpgp/rpgp/commit/2df12f544c36615a866c500c635c13f3651e34fa))

## [0.15.0](https://github.com/rpgp/rpgp/compare/v0.14.2..0.15.0) - 2025-01-29

### ⛰️  Features

- Implement TryFrom<PublicOrSecret> for Signed{Public,Secret}Key - ([f9e7694](https://github.com/rpgp/rpgp/commit/f9e76946789ad0de742f30bcaffb3b804acd834f))
- [**breaking**] Implement feature gate for x448 - ([e16fa47](https://github.com/rpgp/rpgp/commit/e16fa47ecf78a56e25d8f043eab414d4b92767d1))
- Update deps - ([8222112](https://github.com/rpgp/rpgp/commit/82221128ead1b71f0b38b7fc7c8844db7c9059f5))

### 🐛 Bug Fixes

- Correctly deal with multi buffer reads in dearmoring - ([7637f18](https://github.com/rpgp/rpgp/commit/7637f18e7827ad12b07bc99e4fb1fbd1830b5e4e))

### 🚜 Refactor

- Remove unused feature flags - ([d800fb5](https://github.com/rpgp/rpgp/commit/d800fb55df6704b8ebe03e5da8c7c5a918222da0))

### 📚 Documentation

- Update changelog - ([2cdd934](https://github.com/rpgp/rpgp/commit/2cdd9345d880c8f01098306f129970e89f6a0832))
- Add information about ROS audit to security status - ([651bb28](https://github.com/rpgp/rpgp/commit/651bb28c8bfc86bd705fec2cab88504cc64f9b7f))

### 🧪 Testing

- Add cargo fuzz testing harnesses  - ([de9dcf1](https://github.com/rpgp/rpgp/commit/de9dcf1bf9da9db860be6346525d241d359c4faa))
- Move some slow tests to ignore, to speed up default tests - ([7d16c1c](https://github.com/rpgp/rpgp/commit/7d16c1c835c2d4486ace36f7f8e516f25b3edaa7))
- Split up key tests for better speed - ([3bc007f](https://github.com/rpgp/rpgp/commit/3bc007fb7a0f7c47a7b1f43e6473ea64df410cdc))
- Split up tests more - ([9abb7fa](https://github.com/rpgp/rpgp/commit/9abb7fa7eef1166d2be2ea3f5a3b54f21394f4a3))

### ⚙️ Miscellaneous Tasks

- Clippy fixes - ([116568b](https://github.com/rpgp/rpgp/commit/116568bcf47cf4052a7ec940594766c7c77830b3))
- Drop rust-toolchain ([#449](https://github.com/rpgp/rpgp/issues/449)) - ([3a8267a](https://github.com/rpgp/rpgp/commit/3a8267aa8853bdc10dda80136c7e45e151c28919))
- Remove beta workflows - ([51727ad](https://github.com/rpgp/rpgp/commit/51727ad8266dddf9b2684a29ba54726a53ec5bbc))
- Remove duplicated check tasks - ([f21bf0c](https://github.com/rpgp/rpgp/commit/f21bf0cfb92e1a152e74aba5977f097a56a3f9ba))
- Remove even more duplicated checks - ([1a3b8d6](https://github.com/rpgp/rpgp/commit/1a3b8d619f2a161ed325b75b1ae6c0516bc57f46))
- Remove duplicated wasm checks - ([fef441b](https://github.com/rpgp/rpgp/commit/fef441ba648291ab3bd4342d869680e09b735900))
- Use nextest to run tests - ([3b4e22b](https://github.com/rpgp/rpgp/commit/3b4e22bfda8f01e80f0aa7b45de1d70dca6d6b3f))
- Add Cargo.lock - ([e6a6864](https://github.com/rpgp/rpgp/commit/e6a68645ad820f19ec66fc1d4b254a641de98a42))

## [0.14.2](https://github.com/rpgp/rpgp/compare/v0.14.1..0.14.2) - 2024-12-05

### 🐛 Bug Fixes

- Fix CVE-2024-53857 "Potential Resource Exhaustion when handling Untrusted Messages"

### 📚 Documentation

- Update changelog - ([d9aef6a](https://github.com/rpgp/rpgp/commit/d9aef6a3f99bf796e7671ca276bf744d7ce4787e))

## [0.14.1](https://github.com/rpgp/rpgp/compare/v0.14.0..0.14.1) - 2024-12-05

### ⛰️  Features

- Derive Hash for KeyId ([#437](https://github.com/rpgp/rpgp/issues/437)) - ([779b76d](https://github.com/rpgp/rpgp/commit/779b76d947fff2385c2c4483751168a183467384))

### 🐛 Bug Fixes

- Fix CVE-2024-53856: "Panics on Malformed Untrusted Input"
- Make strip_leading_zeros_vec() work correctly - ([57e11c5](https://github.com/rpgp/rpgp/commit/57e11c5829c3cca5dd5eb424ef4f46eb61a32115))
- Csf normalization for signing - ([8439a6d](https://github.com/rpgp/rpgp/commit/8439a6d0342d0e928b2aaaf810d4211f240e7442))
- Extend is_signing_key() and is_encryption_key() for RFC 9580 algorithms ([#434](https://github.com/rpgp/rpgp/issues/434)) - ([a1d9d5c](https://github.com/rpgp/rpgp/commit/a1d9d5c554902c3af9e3086e262ef870de58716e))
- Enable the zeroize feature for argon2 and sha1-checked ([#440](https://github.com/rpgp/rpgp/issues/440)) - ([0c45660](https://github.com/rpgp/rpgp/commit/0c4566094380cff1627a2b0615e66b0a23919cf6))

### 🚜 Refactor

- Optimize `Display` implementation for `BlockType` - ([00b5027](https://github.com/rpgp/rpgp/commit/00b50273b16adbd0553b9a660259b1f220ba3d39))
- Merge write_packet_len into write_packet_length  - ([33dcc83](https://github.com/rpgp/rpgp/commit/33dcc83ee35a11150eb21e4a891cdcff95e62f8a))

### 🧪 Testing

- Avoid writing to the crate source unnecessarily during tests ([#431](https://github.com/rpgp/rpgp/issues/431)) - ([3a1bb5c](https://github.com/rpgp/rpgp/commit/3a1bb5cb5ba88370a6966c7f5d4a48e2dd839001))

### ⚙️ Miscellaneous Tasks

- Remove unused and erratic end_of_line() fn ([#421](https://github.com/rpgp/rpgp/issues/421)) - ([69ab41c](https://github.com/rpgp/rpgp/commit/69ab41c25bc376bfa9dc6f2d3d43e2a58998df3d))
- Relax dependencies - ([c6662a3](https://github.com/rpgp/rpgp/commit/c6662a3156a51256c5bf860b6b81baf1fef93020))
- Adjust allowed licenses to match what we're using ([#438](https://github.com/rpgp/rpgp/issues/438)) - ([910d9af](https://github.com/rpgp/rpgp/commit/910d9af85079fb0d0ad9ed9880f700882be16878))
- Use prepend for changelog gen - ([7a60d1a](https://github.com/rpgp/rpgp/commit/7a60d1a1466a7209c3eef2e69295fc5f74b9e75b))

## [0.14.0](https://github.com/rpgp/rpgp/compare/v0.13.1..0.14.0) - 2024-09-25

### ⛰️  Features

- Improve more debug impls - ([3d73320](https://github.com/rpgp/rpgp/commit/3d73320131adb7660ee59b0d1261c4e429a3430b))
- Password protection removal and setting for secret key packets - ([700cba2](https://github.com/rpgp/rpgp/commit/700cba275d22b04d3e3c52af44fa2a32a4f2d877))
- Improve API of LiteralData to provide more flexibility - ([34728e0](https://github.com/rpgp/rpgp/commit/34728e09c81f4398df5d2c8bf633c5af05490dd8))
- Rfc9580 keys - ([f09666c](https://github.com/rpgp/rpgp/commit/f09666ced322a895a3b7790be4575a94d52361f9))
- Make `SignatureConfig::hash_signature_data` more flexible - ([c6d6b2c](https://github.com/rpgp/rpgp/commit/c6d6b2c0fae3b7ece11fa39c6ea6108b14bd5c68))
- Rfc9580 encryption - ([5d3547a](https://github.com/rpgp/rpgp/commit/5d3547a4cdc791234b556541881fc1fe1db0aefe))

### 🐛 Bug Fixes

- Decrypted data must contain exactly one message - ([00ee8ee](https://github.com/rpgp/rpgp/commit/00ee8eed9bed2827c2c503ecd4b8e5e4d31d78be))
- V6 ESK may only be combined with v2 SEIPD - ([5ec3578](https://github.com/rpgp/rpgp/commit/5ec3578344383c225cdf02b34e77af0a42129c5a))
- Parameter ordering for set_password - ([39dd449](https://github.com/rpgp/rpgp/commit/39dd4494796970f37e04496d69679c31e4a14dd3))
- Add special error message for packet 20  - ([49c8403](https://github.com/rpgp/rpgp/commit/49c840325f066a7f02b44ef27f8fac6f64476b76))
- Revert to producing short padding for ecdh - ([7c94189](https://github.com/rpgp/rpgp/commit/7c941891ee01b2052b54b6d18f86eafc05a75d1c))
- Parameter name - ([c9cdfaf](https://github.com/rpgp/rpgp/commit/c9cdfaf5bfc90eeb66b7d0d1092503be22dfb1bd))
- Reject unknown critical subpackets while hashing for signature verification - ([b8b43a7](https://github.com/rpgp/rpgp/commit/b8b43a7635db785afb48f182c136e23de0168d71))
- Implement various constraints that rfc 9580 mandates - ([5682b08](https://github.com/rpgp/rpgp/commit/5682b08f15221b9943ea46f93dd88ef268be3cf7))
- Limit the use of S2K KDF with weak hash algorithms - ([cb26cfd](https://github.com/rpgp/rpgp/commit/cb26cfd0e8177c3071ea6959bee2f081dec67c6c))
- When verifying signatures, check alignment between key version and signature version - ([b771b78](https://github.com/rpgp/rpgp/commit/b771b78d5bc830b8b95de2f96f307e86897074f1))
- Message parser: drop esk packets with versions that are not aligned with the encrypted container - ([5b27240](https://github.com/rpgp/rpgp/commit/5b27240671b7644349710f293f10ef83d294b2c9))
- Fail composed key parsing on hard errors during packet parsing - ([a9de958](https://github.com/rpgp/rpgp/commit/a9de958a89f08ff9a65f851a46a311db41b1ce55))

### 🚜 Refactor

- Remove bigger macros in favor of direct types - ([0b1d778](https://github.com/rpgp/rpgp/commit/0b1d7785ebcb14d2db282aaa5692bd762ca3e410))
- Smaller refactors - ([8dcba01](https://github.com/rpgp/rpgp/commit/8dcba013244f414f5c9495ae6981d3c84af253f1))
- Derive debug impls - ([d714064](https://github.com/rpgp/rpgp/commit/d7140645981350b616f2fc83c01c578b7579f843))
- Remove unused Deserialize trait - ([b18f046](https://github.com/rpgp/rpgp/commit/b18f046eaf063181af9e012343f1e7d83b27cb27))
- Cleanup and improve Mpi API - ([1803407](https://github.com/rpgp/rpgp/commit/180340740510294cbb7fd3e139ddd327d6207b3a))

### 📚 Documentation

- Update RFC links ([#414](https://github.com/rpgp/rpgp/issues/414)) - ([9473cf5](https://github.com/rpgp/rpgp/commit/9473cf55919c92bb430ad835f6f80663a3ebcaab))
- Add/improve comments - ([73c89d0](https://github.com/rpgp/rpgp/commit/73c89d04459588aed68b03ac1e1d502edd4f6945))
- Update text about implementation status ([#417](https://github.com/rpgp/rpgp/issues/417)) - ([92123ee](https://github.com/rpgp/rpgp/commit/92123eeaf6cc1a503838670826474fa48b13e5b2))

### 🧪 Testing

- Roundtrip ecdh test against rPGP 0.10 - ([1dd91ea](https://github.com/rpgp/rpgp/commit/1dd91ea673ee72758d62c218d16074c7fe3c6321))
- Ignore another sks-dump test failure  - ([1c0cd84](https://github.com/rpgp/rpgp/commit/1c0cd8411d9b48d8dce814b3a9183da3d939ec98))
- Rename "opengpg-interop" to "openpgp-interop" - ([f3292f7](https://github.com/rpgp/rpgp/commit/f3292f73ed2bca4b81916b8cd6deca290711152d))
- Skip writing files by default ([#404](https://github.com/rpgp/rpgp/issues/404)) - ([6e51094](https://github.com/rpgp/rpgp/commit/6e51094fbee39d3a33020d8e3a5ee74b5de03d2a))
- Add signature verification tests (RFC 9580 Annex A.6 and A.7) ([#409](https://github.com/rpgp/rpgp/issues/409)) - ([0439dd5](https://github.com/rpgp/rpgp/commit/0439dd5d23e5340115388cb023ded8ec1b6562cc))
- Exercise SEIPDv2 encrypt/decrypt for a range of message sizes - ([f9c48dd](https://github.com/rpgp/rpgp/commit/f9c48dda2bd612ff14772316f61162fbfedb8446))

### ⚙️ Miscellaneous Tasks

- Rename PublicKeyAlgorithm::EdDSA to EdDSALegacy - ([d30ce26](https://github.com/rpgp/rpgp/commit/d30ce2632f6eceb38f192a1ee5a059d255703e21))
- Rename PublicKeyTrait::to_writer_old into serialize_for_hashing - ([017be15](https://github.com/rpgp/rpgp/commit/017be1507bbd03d928a01b8a60016a941096bf76))
- Bump MSRV to 1.75 - ([67551a8](https://github.com/rpgp/rpgp/commit/67551a8023de10c1a127b74ea97cbfaa5705f921))
- Update push from master to main ([#386](https://github.com/rpgp/rpgp/issues/386)) - ([7b5f5b7](https://github.com/rpgp/rpgp/commit/7b5f5b7ca424a4caa94d1ce478a59a0a05b20a97))
- Use write_u8 - ([882dcc3](https://github.com/rpgp/rpgp/commit/882dcc33d8b96e5727eb9358274dca2d5650eb19))
- Add cargo deny check  - ([d4a7905](https://github.com/rpgp/rpgp/commit/d4a7905e27cdad69cf4be28c10c77043a2a3fdd4))
- Add PkeskVersion, SkeskVersion types - ([bc79460](https://github.com/rpgp/rpgp/commit/bc794603224152370729a248aaf737008d7ab75e))
- Rework ecdh public params to be able to represent opaque data - ([276768e](https://github.com/rpgp/rpgp/commit/276768eedd65d754f5d5c29e9fe260dad091b61c))

## [0.13.1](https://github.com/rpgp/rpgp/compare/v0.13.0..v0.13.1) - 2024-06-30

### 🐛 Bug Fixes

- Remove stray eprintln - ([683c529](https://github.com/rpgp/rpgp/commit/683c5294d61a20669725501fe6f1c3b4b7f49f4b))

### 📚 Documentation

- *(readme)* Fix the example - ([cd7a253](https://github.com/rpgp/rpgp/commit/cd7a2530e4fb8607609d3813a894addc6c6fbc77))
- *(readme)* Some more example adjustments - ([99daf15](https://github.com/rpgp/rpgp/commit/99daf1551c7d732f1a1c9e83074af02c66cbd684))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.13.1 - ([36023a4](https://github.com/rpgp/rpgp/commit/36023a447b2a1eda163da862e39ce252aed5c279))

## [0.13.0](https://github.com/rpgp/rpgp/compare/v0.12.0-alpha.3..v0.13.0) - 2024-06-17

### 📚 Documentation

- Provide more FAQ items and improve comparisons - ([374026f](https://github.com/rpgp/rpgp/commit/374026f6bf63e94219099b0fe0e33ed01d6eb43c))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.13.0 - ([66fbbb3](https://github.com/rpgp/rpgp/commit/66fbbb31d0bd7597820496b85b914682674b81ea))

## [0.12.0-alpha.3](https://github.com/rpgp/rpgp/compare/v0.12.0-alpha.2..v0.12.0-alpha.3) - 2024-05-31

### ⛰️  Features

- *(ecdh)* [**breaking**] Implement support for nist p curves - ([1b6d5dd](https://github.com/rpgp/rpgp/commit/1b6d5dd3421196d941eca579f1a089315f78cf48))
- Update deps - ([f0477f4](https://github.com/rpgp/rpgp/commit/f0477f47cfd44a9c2f809057c5f3c98bacedb1ca))
- Enable SEIPDv2 decryption via the public API ([#345](https://github.com/rpgp/rpgp/issues/345)) - ([deb8a92](https://github.com/rpgp/rpgp/commit/deb8a92e30176e24a4ba655b25d80e4a0860f79a))
- Add APIs to create and verify third-party certifications ([#349](https://github.com/rpgp/rpgp/issues/349)) - ([ab39417](https://github.com/rpgp/rpgp/commit/ab394179a6c93da7bd5a1bdf34bcf1bc3b5ac754))
- Use sha1_checked for Sha1 hashing, except MDC  - ([7c5e6ae](https://github.com/rpgp/rpgp/commit/7c5e6ae9cc8c9e180abf9ad354b9d5e236ea5c7c))

### 🚜 Refactor

- Improve & simplify packet parsing logic  - ([3b71f41](https://github.com/rpgp/rpgp/commit/3b71f41ebbe180af42b830b65e0b511362e11e1e))

### 📚 Documentation

- *(readme)* Fixup copyright - ([9773052](https://github.com/rpgp/rpgp/commit/9773052ae550809bacee2cd96bccbab5bc777cc9))
- Nist p521 support for ECDH was merged in #304 ([#335](https://github.com/rpgp/rpgp/issues/335)) - ([8e67756](https://github.com/rpgp/rpgp/commit/8e67756ebce780c91b8c2ffc7db1f6230f8a9419))
- Fix typo "secret" -> "public"  - ([f68aa3d](https://github.com/rpgp/rpgp/commit/f68aa3dc5df4eda6516be7ad83ed5f8d16a09ac6))
- Update and expand status and readme  - ([9b27d81](https://github.com/rpgp/rpgp/commit/9b27d811e5693d21e2f3c8dfb43ac8ab1aafb922))
- Small refinements/typo-fixes ([#342](https://github.com/rpgp/rpgp/issues/342)) - ([34d1c79](https://github.com/rpgp/rpgp/commit/34d1c79c1d254245711793688cbd722b730ec789))
- Add link to interop test suite - ([cc46fa5](https://github.com/rpgp/rpgp/commit/cc46fa5e7906beadf89ebd9d54466fffcbfa6815))

### 🧪 Testing

- Camellia decryption ([#354](https://github.com/rpgp/rpgp/issues/354)) - ([066c1c5](https://github.com/rpgp/rpgp/commit/066c1c5f3f8547d3fe38c964685871635b8d876a))

### ⚙️ Miscellaneous Tasks

- *(echd)* [**breaking**] Prepare for handling more curves - ([35343e0](https://github.com/rpgp/rpgp/commit/35343e061c74e2fa7217e71edabb2dd9e7a3f1ec))
- *(pgp)* Release 0.12.0-alpha.3 - ([82d49b3](https://github.com/rpgp/rpgp/commit/82d49b3f386003a9ab65196c3409af6efd25d383))
- Remove unused ios-simulator code ([#339](https://github.com/rpgp/rpgp/issues/339)) - ([8bec797](https://github.com/rpgp/rpgp/commit/8bec797e48188251f0f4dec3729c8f738385f5ac))
- Add codespell CI job; apply fixes ([#341](https://github.com/rpgp/rpgp/issues/341)) - ([a6b6ad7](https://github.com/rpgp/rpgp/commit/a6b6ad70a2f54e76786214bca1e4ccea229afb56))
- Remove asm feature from windows  - ([56505aa](https://github.com/rpgp/rpgp/commit/56505aa9cdfe32c57703c79da52c04b82feb1981))
- Pacify codespell - ([06e840c](https://github.com/rpgp/rpgp/commit/06e840cc34fe1d675a6003da60cdd91d4c387f77))

## [0.12.0-alpha.2](https://github.com/rpgp/rpgp/compare/v0.12.0-alpha.1..v0.12.0-alpha.2) - 2024-04-07

### ⛰️  Features

- Basic support for AEAD ([#316](https://github.com/rpgp/rpgp/issues/316)) - ([93ca7d8](https://github.com/rpgp/rpgp/commit/93ca7d8f5d002677c51be0438564522e636b014d))
- Avoid Seek  - ([fa82b12](https://github.com/rpgp/rpgp/commit/fa82b12fcd69ea7dbfba83914a972c0cabbe1b5f))
- Cleartext framework support  - ([66b005c](https://github.com/rpgp/rpgp/commit/66b005c11467068bac9599c27c9d90bc405095d6))

### 🐛 Bug Fixes

- *(packet-parser)* Increase buffer size for unknown size - ([1013c13](https://github.com/rpgp/rpgp/commit/1013c134c90b7e38c02de9d74fc61780e06bfa05))

### 🚜 Refactor

- Improve internal crypto abstractions to allow for more flexibility - ([a3dd485](https://github.com/rpgp/rpgp/commit/a3dd485f9be48024b7756358e0e6d13d54101790))
- Break out ecdh unwrap - ([bde459c](https://github.com/rpgp/rpgp/commit/bde459ccb759903e63e90f201a1526353a33c6d5))
- Move benches to criterion and expand benchmarks - ([8e87774](https://github.com/rpgp/rpgp/commit/8e87774cc08b9549e5a374d75b41b585768c053d))

### 🧪 Testing

- Approximate decryption and signing operations with an OpenPGP card - ([42cfa11](https://github.com/rpgp/rpgp/commit/42cfa11b5c3661166f561b613439d0ac6d40a9b8))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.12.0-alpha.2 - ([817bf65](https://github.com/rpgp/rpgp/commit/817bf658bc719ad868829307d71923851e2d6cf6))
- Fix feature = "cargo-clippy" deprecation - ([a75db54](https://github.com/rpgp/rpgp/commit/a75db5470ea75f5c392f0b5688da76762a42ca0b))
- Set debug in Cargo.toml to the normalized value - ([29adca7](https://github.com/rpgp/rpgp/commit/29adca744539955ccc16895afb8e7f8504936aa3))

### Bench

- Add benchmarks for s2k ([#325](https://github.com/rpgp/rpgp/issues/325)) - ([ff2a3fc](https://github.com/rpgp/rpgp/commit/ff2a3fcd26ce951a6f45e90fbb87d42e8d13fab7))

## [0.12.0-alpha.1](https://github.com/rpgp/rpgp/compare/v0.11.0..v0.12.0-alpha.1) - 2024-03-17

### ⛰️  Features

- Export a crate VERSION string - ([1808c99](https://github.com/rpgp/rpgp/commit/1808c994746b3e54d76ed16d5512dee2ff031ba1))
- Obfuscate symmetric key length with ecdh padding - ([2fc374a](https://github.com/rpgp/rpgp/commit/2fc374aeb4eccee16238109159e62e8e58187b7b))
- Implement hash_alg() and public_params() for SecretKeyTrait - ([bb7782d](https://github.com/rpgp/rpgp/commit/bb7782dbcbf839ddefb05664c574ecc2ed653ba0))
- Implement support for ECDSA over NIST P-521 - ([14d0f6a](https://github.com/rpgp/rpgp/commit/14d0f6a185a597a317a39437397a0a929b0a600d))
- Eadd reader functions that autodetect armored vs. binary - ([efd27c0](https://github.com/rpgp/rpgp/commit/efd27c0bf0d22499f9739c46f9539859fde26874))

### 🐛 Bug Fixes

- *(ecdsa)* Never pad ecdsa secret MPIs - ([87cb242](https://github.com/rpgp/rpgp/commit/87cb2421fc2cc9d604ca74c691f0878e3fc3436d))
- *(parser)* There should be no edata except after ESKs - ([cadccd5](https://github.com/rpgp/rpgp/commit/cadccd5c66c46a2b86cb7ae39e34ef4da45dcc4f))
- *(test)* Adjust to changed message decryption interface - ([e57c49a](https://github.com/rpgp/rpgp/commit/e57c49af90a2657887dce980d69a48971865f808))
- Avoid stack overflow when verifying recursively compressed message - ([bfa34bb](https://github.com/rpgp/rpgp/commit/bfa34bbe3ced26b28c411ebbdd4e9a96800949d9))
- Configure hash_alg based on signing key type - ([6cda288](https://github.com/rpgp/rpgp/commit/6cda28834af077889fbfd60adfaab5feafbaf1d3))

### 🧪 Testing

- Increase key_gen_ecdsa_p256 rounds - ([f7fd18d](https://github.com/rpgp/rpgp/commit/f7fd18d2986f00e7536881bab1416ababdeda8bf))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.12.0-alpha.1 - ([2d255ed](https://github.com/rpgp/rpgp/commit/2d255ed462374e19ac6c8a9b60a274cd0b794c9c))
- Adjust to chrono deprecations - ([d0bf0fd](https://github.com/rpgp/rpgp/commit/d0bf0fdb6e61dfeb8a7c4adabc10696d522465b1))

### S2k

- Restructure, implement argon2 - ([6298c15](https://github.com/rpgp/rpgp/commit/6298c1580b7e631f5bdec1a96f56ba6e9cf85217))

## [0.11.0](https://github.com/rpgp/rpgp/compare/v0.10.2..v0.11.0) - 2024-02-21

### ⛰️  Features

- Add Signature::verify_key_binding_primary_back_sig  - ([2764b39](https://github.com/rpgp/rpgp/commit/2764b39f065c69ee7276af872ec1e529753f68f9))
- Implement support for Secp256k1 ([#275](https://github.com/rpgp/rpgp/issues/275)) - ([0d8e580](https://github.com/rpgp/rpgp/commit/0d8e58096cdc7770460942c653815463a925f954))
- Add dsa support - ([4ed459b](https://github.com/rpgp/rpgp/commit/4ed459be58d09d9949894a8fffe30e75bc1a8b7d))
- Generalize packet parsing to accept more unknown values; packet parser error type distinguishes "hard and soft" errors. - ([48af40c](https://github.com/rpgp/rpgp/commit/48af40c9afa787fd8815d8da038c2425ceee4477))
- Handle distinction between hard and soft packet parsing errors - ([6752d83](https://github.com/rpgp/rpgp/commit/6752d835384068bf710d87550550e49a1e384f1a))
- Implement From<SignedSecretKey> for SignedPublicKey and From<SignedSecretSubKey> for SignedPublicSubKey - ([43370c5](https://github.com/rpgp/rpgp/commit/43370c5a97d431d97f11aad8761877bd8dd0840d))

### 🐛 Bug Fixes

- *(terminology)* Use "certification" where we mean signatures that confirm identities - ([44bccd3](https://github.com/rpgp/rpgp/commit/44bccd3a026b6eda7099065f80e972ef88863f8a))
- Handle other RevocationCode values - ([6167e99](https://github.com/rpgp/rpgp/commit/6167e99473220d5e3c1bee3ce60fa62216a0247c))
- Return an error in Message::verify if we don't know what to verify - ([e29d089](https://github.com/rpgp/rpgp/commit/e29d089ec96b985c5263b7637713d0a9ecad60fa))
- Handle expiration times as Duration - ([1cb17a1](https://github.com/rpgp/rpgp/commit/1cb17a122ede618d8bd1af01b7de9ab464475ee5))
- Check SHA-1 checksum before parsing  - ([fd36c23](https://github.com/rpgp/rpgp/commit/fd36c23d47a08e58a7d44b94e6915edf1edb3961))
- Normalize line endings when hashing data for a Text signature - ([65c9e46](https://github.com/rpgp/rpgp/commit/65c9e46975c62ede7ac3427dc458109a371041cb))
- Move line ending normalization from Message::verify to Signature::verify - ([20dd658](https://github.com/rpgp/rpgp/commit/20dd6584c8587ecaea3483ffb5356647f914b385))
- Debug output cleanup - ([4e7ba07](https://github.com/rpgp/rpgp/commit/4e7ba07f5c10239f7fe7961c906c6c4ebef9ddf7))
- Do not allow decryption with "Plaintext" algorithm - ([9201b7e](https://github.com/rpgp/rpgp/commit/9201b7e59d96e6873c284ab428fd038b778d7dfc))
- Enforce Partial Body Length "MUST" from RFC 4880 - ([d37a7b5](https://github.com/rpgp/rpgp/commit/d37a7b538852c208ebe2e7adcf82464b239bcd57))
- Clarify use of subpackets from hashed and unhashed areas - ([7f1ae5c](https://github.com/rpgp/rpgp/commit/7f1ae5c650dc1f2b735274c5ad9fae9214318fd7))
- [**breaking**] Generalize issuer subpacket checks - ([7c43d22](https://github.com/rpgp/rpgp/commit/7c43d2298fe37a4c1188e9110c00e622640ee1b3))
- Make ECDH unpadding more robust - ([bf7a3f3](https://github.com/rpgp/rpgp/commit/bf7a3f3dba0822611c34941d5d820061f803ea60))

### 🚜 Refactor

- Switch from num_derive to num_enum - ([8014e49](https://github.com/rpgp/rpgp/commit/8014e4959579dc4ccf2791fef601fbd48bdce3df))

### 📚 Documentation

- *(readme)* Fix CI status image and rust version badge - ([59c9d73](https://github.com/rpgp/rpgp/commit/59c9d732694c34694b99ea3c1c511afef0cd258c))
- Remove unnecessary backticks ([#252](https://github.com/rpgp/rpgp/issues/252)) - ([2b17b30](https://github.com/rpgp/rpgp/commit/2b17b30b8acb2eff0d330c60bb46080ce59e837b))
- Roughly reflect formats/mechanisms from draft-ietf-openpgp-crypto-refresh - ([97edf8f](https://github.com/rpgp/rpgp/commit/97edf8fd3073eac2f11cd717896db288c61f6589))
- Clarify parameters in verify_key_binding_internal - ([b82cd3f](https://github.com/rpgp/rpgp/commit/b82cd3f71d1c4ffacb27ea287d5041e8ec0f8959))
- Switch to git-cliff for changelog - ([39444e5](https://github.com/rpgp/rpgp/commit/39444e5a316168412eab0c59c072fc5feaf4b275))

### ⚡ Performance

- Avoid `concat` in sha1 checksum impl - ([f56529f](https://github.com/rpgp/rpgp/commit/f56529faf44e37984328286220aa266d4ec0d26a))

### 🧪 Testing

- Read signature with "other" revocation code - ([dd3742b](https://github.com/rpgp/rpgp/commit/dd3742b77a8e9c05276d0c51eb4ff937f391df5e))
- Add test for normalization of line endings with text-mode signatures - ([19c3d1d](https://github.com/rpgp/rpgp/commit/19c3d1dc6ed1d3db6a9aa22df4c2f22d87956d81))
- Test that verifying unsigned messages fails - ([5a1e8c7](https://github.com/rpgp/rpgp/commit/5a1e8c784446e99295de310bd885c4078ed91374))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.11.0 - ([20335b3](https://github.com/rpgp/rpgp/commit/20335b387037bfedd1b3cdb4a48fb7466f721b56))
- Fix deprecation warning reported by clippy - ([a9a7a0b](https://github.com/rpgp/rpgp/commit/a9a7a0b02cab4a6892ae0158b23757f3ad41371e))
- Fix vec performance lint - ([7aa80c9](https://github.com/rpgp/rpgp/commit/7aa80c9dd94b5fda0d2d9c9f9798e9379a5ea6d0))
- Use 1.72 stabley toolchain instead of stable for mips - ([334c0b8](https://github.com/rpgp/rpgp/commit/334c0b83e6339c774b6ed05e7ff9d8b0aed54894))
- Set Rust version to 1.67 - ([0e673a2](https://github.com/rpgp/rpgp/commit/0e673a2f88aea89e33d6e921dfd51ac6a0dc7ee9))
- Fix clippy lint - ([8c4c27f](https://github.com/rpgp/rpgp/commit/8c4c27f8c078411a9d4df43d236fdef0f0af56d0))
- Fix clippy lints in tests - ([30b15e7](https://github.com/rpgp/rpgp/commit/30b15e71897ed16782992a08e1beb15381125e66))
- Update dalek deps and fix nightly on CI - ([414250a](https://github.com/rpgp/rpgp/commit/414250ad85f924ced11c45f3d44ed99089890278))
- Bump to Rust 1.70 - ([1dd37d2](https://github.com/rpgp/rpgp/commit/1dd37d2d9d106d3a1a4dbce99f734cd4fbed897b))

### Cleanup

- Rename Indeterminated to Indeterminate - ([5357815](https://github.com/rpgp/rpgp/commit/535781523618d99d90107deadb9927087dd516f3))

## [0.10.2](https://github.com/rpgp/rpgp/compare/v0.10.1..v0.10.2) - 2023-07-24

### ⛰️  Features

- Implement `LowerHex` and `UpperHex` for `KeyId` ([#244](https://github.com/rpgp/rpgp/issues/244)) - ([9bb9d97](https://github.com/rpgp/rpgp/commit/9bb9d97c91cbc5c9ed4b5aec1a9becf02f950681))
- Update dalek crypto deps ([#247](https://github.com/rpgp/rpgp/issues/247)) - ([93866d2](https://github.com/rpgp/rpgp/commit/93866d24673e4407f3c83873f83bf917c20feaba))

### 🐛 Bug Fixes

- Update to released rsa@0.9.0 - ([9226269](https://github.com/rpgp/rpgp/commit/922626913d495458eeff8a3255d6935b981e6d0a))

### 🚜 Refactor

- *(packet)* Make members of OnePassSignature public - ([6036902](https://github.com/rpgp/rpgp/commit/60369027980552a765d6f4fcf0f1776ea91c0c86))
- Fix warnings - ([1e300ac](https://github.com/rpgp/rpgp/commit/1e300acefc6b14641869cb2a8be77fd0f2e1d19c))

### 📚 Documentation

- *(readme)* Update a couple of minor points in README - ([caf57aa](https://github.com/rpgp/rpgp/commit/caf57aa75dbe20b73f051daa6d3bdf5d989de20b))
- Update changelog - ([659989b](https://github.com/rpgp/rpgp/commit/659989b94c626edf1f1d5b819f9d6c96370a750d))
- Changelog for 0.10.2 - ([8e762fa](https://github.com/rpgp/rpgp/commit/8e762fa0b230c6ab5413fed6abcf102dcfb245e8))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.10.2 - ([6a3430c](https://github.com/rpgp/rpgp/commit/6a3430c500b77b5b3285912b174a8177789a1a48))
- Fix clippy - ([e557ec7](https://github.com/rpgp/rpgp/commit/e557ec7aafa09476981f240c68d35e5a9d295b8e))

## [0.10.1](https://github.com/rpgp/rpgp/compare/v0.10.0..v0.10.1) - 2023-03-30

### 🐛 Bug Fixes

- *(ecdsa)* Store original MPI to preserve padding - ([848af8f](https://github.com/rpgp/rpgp/commit/848af8f9a6772c187e7f184cd75488b78d13f9eb))
- *(signature)* Return error on KeyId missmatch - ([02bef50](https://github.com/rpgp/rpgp/commit/02bef50de14f2e4300a9e709de87e4838c28a019))

### 📚 Documentation

- *(changelog)* Prepare v0.10.1 - ([fe3c69f](https://github.com/rpgp/rpgp/commit/fe3c69fbb083f3b0572c020debc2c2a0f9e2b1b9))

### 🧪 Testing

- Check critical bit encoding roundtrips - ([cc78011](https://github.com/rpgp/rpgp/commit/cc780117d7d6dd64c999acfb80ba4cefa55f356c))
- Skip non validating keys again - ([a0556f5](https://github.com/rpgp/rpgp/commit/a0556f53602a091c66a84fb7d6a91ae3b7ad4471))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.10.1 - ([951b8f9](https://github.com/rpgp/rpgp/commit/951b8f9d9b2818fdce964581a08f0e636fd3ecf1))

## [0.10.0](https://github.com/rpgp/rpgp/compare/v0.9.0..v0.10.0) - 2023-03-27

### ⛰️  Features

- *(crypto)* Add missing symmetric cipher support  - ([1648fbb](https://github.com/rpgp/rpgp/commit/1648fbb341987612e84590a3321db34469252a9a))
- *(deps)* Update base64 and derive_builder - ([59dcda7](https://github.com/rpgp/rpgp/commit/59dcda7761f027707b4f295c231b961f74b4e3e7))
- Implement support for ECDSA keys - ([65e2f86](https://github.com/rpgp/rpgp/commit/65e2f86a3e45867f95414bbd57061309f2ff0b26))
- Update nom to v7 - ([be4eaaa](https://github.com/rpgp/rpgp/commit/be4eaaaade6d57c3c2a9eebba0ce0b1ab0065823))
- Update to latest dependencies ([#218](https://github.com/rpgp/rpgp/issues/218)) - ([013923b](https://github.com/rpgp/rpgp/commit/013923b62af995fc1a26e9c918d1dbe8b1299c5d))
- Move from String to BString - ([b388e4e](https://github.com/rpgp/rpgp/commit/b388e4e1f17d22492b81c66483e3255d76b7235a))

### 🐛 Bug Fixes

- Update to new chrono apis - ([8651965](https://github.com/rpgp/rpgp/commit/8651965a689fd35bbd5f53cb64eb40eb348312be))
- Resolve merge issue - ([ed98330](https://github.com/rpgp/rpgp/commit/ed983308bb4f75800214962f86f52500e999473a))
- Edcsa support - ([a463cca](https://github.com/rpgp/rpgp/commit/a463cca1cb2bbefe4bb3148babee3685a06a14a6))
- Fixup doc comments - ([f55c7a5](https://github.com/rpgp/rpgp/commit/f55c7a56a987e5c92fb740029ff112b0a410564f))
- Nightly warnings - ([0917b01](https://github.com/rpgp/rpgp/commit/0917b015b1e82f0fcc87be94d83556b1b0eadfe8))

### 🚜 Refactor

- Remove unused param from `decrypt` - ([810379f](https://github.com/rpgp/rpgp/commit/810379f781f66c51cde309f46741232d4fbdca15))
- Followup to #214 - ([3730457](https://github.com/rpgp/rpgp/commit/3730457315bd6da72defe358ff86259a32d6843e))
- Switch from buf_redux to buffer-redux - ([8e42501](https://github.com/rpgp/rpgp/commit/8e42501119cea413ec52b3df0383dd4454e5a271))

### 📚 Documentation

- Create changelog  - ([3f72a28](https://github.com/rpgp/rpgp/commit/3f72a28dca657cf5e1af502703d01ecb69d18f2a))
- Changelog for v0.10.0 - ([d5ea053](https://github.com/rpgp/rpgp/commit/d5ea0537153788474013a3a533e2ad0a866fd763))

### ⚙️ Miscellaneous Tasks

- *(crypto/sym)* Drop unused block size arguments - ([5beeb40](https://github.com/rpgp/rpgp/commit/5beeb40cef9bf4ced1db33485a11efe30115fe58))
- *(pgp)* Release 0.10.0 - ([69db862](https://github.com/rpgp/rpgp/commit/69db862cca24ced16810f123890a07b8b69609bc))
- Happy clippy - ([30d83a8](https://github.com/rpgp/rpgp/commit/30d83a81fd8d41074908199c081bd0459211bc9d))
- Remove old release config - ([a8ced15](https://github.com/rpgp/rpgp/commit/a8ced157095dee9478a3511e9a660f6cf01f577b))

## [0.9.0](https://github.com/rpgp/rpgp/compare/v0.8.0..v0.9.0) - 2022-11-07

### ⛰️  Features

- Remove unused clear_on_drop dependency  - ([446c91b](https://github.com/rpgp/rpgp/commit/446c91bec7c2e022180f94764d9d5c9034260493))
- Allow subkeys to be created with the authentication flag enabled - ([e37e921](https://github.com/rpgp/rpgp/commit/e37e921cdfb724931bfcf52aaf2d321a2cf55372))
- Update to RSA 0.7.0 interfaces - ([c57232e](https://github.com/rpgp/rpgp/commit/c57232ea73ef35e3a5d3ffa08d880c2dd37cbd8c))
- Edition 2021 and update crypto deps  - ([a0a71cc](https://github.com/rpgp/rpgp/commit/a0a71cc3f836cea69e721877baf2f9895657f85d))

### 🚜 Refactor

- Replace find_map with a find  - ([721b287](https://github.com/rpgp/rpgp/commit/721b287983702316cdbf23cad0f416ab69c5e42a))
- Remove unused circular dependency and also rewrite IV handling to not require lazy_static - ([30aea2e](https://github.com/rpgp/rpgp/commit/30aea2eca4f45accf28867c294c9fe8a6b619172))

### 📚 Documentation

- *(readme)* Update msrv - ([ac20fa0](https://github.com/rpgp/rpgp/commit/ac20fa03fcaa07897c698160e219f6b1a4111279))
- Add comma in `README` for clearer message ([#185](https://github.com/rpgp/rpgp/issues/185)) - ([28c80c8](https://github.com/rpgp/rpgp/commit/28c80c85d1b3694e3f2622e9a9ee22e5c1d82702))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.9.0 - ([e07f443](https://github.com/rpgp/rpgp/commit/e07f443d2d3464e2d3b07ad9564a582ef59681d5))
- Upgrade pretty_assertions to 1 - ([0277001](https://github.com/rpgp/rpgp/commit/027700108a6b5f4c4dbd8a493c39f9dffed3e6d3))

## [0.8.0](https://github.com/rpgp/rpgp/compare/v0.7.2..v0.8.0) - 2022-07-01

### ⛰️  Features

- Update deps & introduce MSRV  - ([5d86ab3](https://github.com/rpgp/rpgp/commit/5d86ab33242fb5489b17017a742259a8c781b4cd))
- Add a method to construct a PublicKey from parameters - ([f0d3fa8](https://github.com/rpgp/rpgp/commit/f0d3fa859c72d82245c511b446ce10da92a8449b))
- Derive Clone on hasher types  - ([d878faa](https://github.com/rpgp/rpgp/commit/d878faac629ef0ebd30746e70092bf158afcdbc4))
- Apply clippy and update some deps  - ([66c4f76](https://github.com/rpgp/rpgp/commit/66c4f76ee7420c51d4f04e1f44400d4ec2d34ffb))

### 🐛 Bug Fixes

- *(deps)* Fix zeroize version - ([e8ca41c](https://github.com/rpgp/rpgp/commit/e8ca41c6a1ea79f22ac2f57bc1d3a6d1f0254ac6))
- Disable `oldtime` feature of `chrono` - ([9d24203](https://github.com/rpgp/rpgp/commit/9d2420396eed95c43d16c925c9883518898e99e8))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.8.0 - ([b3671d5](https://github.com/rpgp/rpgp/commit/b3671d572a9e2b161f80932324895f98faef0bc4))
- Switch to github actions - ([202e7c1](https://github.com/rpgp/rpgp/commit/202e7c1059393ae6540d3376348924e12e8c8c17))
- Update release.toml - ([fd6e45d](https://github.com/rpgp/rpgp/commit/fd6e45d5b1006ee7d6464010f2a0da5ac7d674d7))

## [0.7.2](https://github.com/rpgp/rpgp/compare/v0.7.1..v0.7.2) - 2021-08-27

### 🐛 Bug Fixes

- Do not panic on IDEA cipher - ([1b7e2d5](https://github.com/rpgp/rpgp/commit/1b7e2d53732ff3e2a5f339599464639c68fc6593))
- Update & freeze deps to ensure build ([#135](https://github.com/rpgp/rpgp/issues/135)) - ([054e00b](https://github.com/rpgp/rpgp/commit/054e00b081caa828335e52d39eb39b89a7eea2eb))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.7.2 - ([f0dd2d8](https://github.com/rpgp/rpgp/commit/f0dd2d8ff5d0da988530309edf81151b683110e3))
- Update dependencies - ([90c9e6e](https://github.com/rpgp/rpgp/commit/90c9e6e50ad9e342ad9f8756ae9de4859097cc14))

## [0.7.1](https://github.com/rpgp/rpgp/compare/v0.7.0..v0.7.1) - 2020-09-17

### ⛰️  Features

- Update crypto deps - ([cacb24d](https://github.com/rpgp/rpgp/commit/cacb24d926d671b3d5ab523ddfd949f8a2b213ab))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.7.1 - ([eb4c151](https://github.com/rpgp/rpgp/commit/eb4c151979cceee503bd6c79d16ec4c558693199))

## [0.7.0](https://github.com/rpgp/rpgp/compare/v0.6.1..v0.7.0) - 2020-08-24

### ⛰️  Features

- Make sign/verify utilize trait std::io::Read - ([b77e20e](https://github.com/rpgp/rpgp/commit/b77e20e706719c1a85fb9ba1246b9813550a3da7))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.7.0 - ([94af2bc](https://github.com/rpgp/rpgp/commit/94af2bc21408f55e13be1e45168342c25a85a2c3))
- Fmt + clippy - ([ca81f7b](https://github.com/rpgp/rpgp/commit/ca81f7b65e5ad7a421aaa4bd9a78dbb41a346acf))

## [0.6.1](https://github.com/rpgp/rpgp/compare/v0.6.0..v0.6.1) - 2020-07-20

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.6.1 - ([5c5b2d0](https://github.com/rpgp/rpgp/commit/5c5b2d04dd5a803f762462feb04128f18e752cdc))
- Update some dependencies - ([cbb8b14](https://github.com/rpgp/rpgp/commit/cbb8b1405d171f44b60cf2800786bce0c46ed9b4))

## [0.6.0](https://github.com/rpgp/rpgp/compare/v0.5.2..v0.6.0) - 2020-06-11

### ⛰️  Features

- Update to the latest rustrcrypto deps - ([218ddbd](https://github.com/rpgp/rpgp/commit/218ddbdb831b39f396a9cc9ad2f7ed52c22a42b4))

### 🚜 Refactor

- Happy clippy - ([709132b](https://github.com/rpgp/rpgp/commit/709132b972f329f1b7ba553a49f6be23b81bead5))

### 📚 Documentation

- Add a few doctests to showcase API usage  - ([c7b7442](https://github.com/rpgp/rpgp/commit/c7b7442c82e1ad315482f2082a5dcff169a0b3e4))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.6.0 - ([931f4a1](https://github.com/rpgp/rpgp/commit/931f4a14dd2476ec567636742c47646d6fec8f06))
- Update rust-toolchain - ([2370f72](https://github.com/rpgp/rpgp/commit/2370f729f5cabfc2f87c278028742a0b24c4bcf9))

## [0.5.2](https://github.com/rpgp/rpgp/compare/v0.5.1..v0.5.2) - 2020-04-02

### 🐛 Bug Fixes

- Handle short x25519 keys properly - ([c07ecab](https://github.com/rpgp/rpgp/commit/c07ecabfd058e79d1cb6aa841fc9488f466c550a))

### 🧪 Testing

- Introduce failing test for ecdh keygen - ([b7d5ee4](https://github.com/rpgp/rpgp/commit/b7d5ee4bb44f3dfa0dccc6f0712e7d7ad49bde11))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.5.2 - ([ff0b43c](https://github.com/rpgp/rpgp/commit/ff0b43cf6820fd952d93f304d72e18bd92f3965b))

## [0.5.1](https://github.com/rpgp/rpgp/compare/v0.5.0..v0.5.1) - 2020-03-04

### 🐛 Bug Fixes

- Undo regression in base64_decoder - ([e23fa4e](https://github.com/rpgp/rpgp/commit/e23fa4ef0ff3e4fb6e415764cb0c4adeae435a91))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.5.1 - ([921a370](https://github.com/rpgp/rpgp/commit/921a3701f10cf042feaf1732702786c3edb0d03e))

## [0.5.0](https://github.com/rpgp/rpgp/compare/v0.4.1..v0.5.0) - 2020-03-04

### 🐛 Bug Fixes

- Remove usage of slice_dequeu - ([d176e2e](https://github.com/rpgp/rpgp/commit/d176e2ea168d16696e3cf6ef2ab2d5fa9ed1f5b2))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.5.0 - ([ef4a1ca](https://github.com/rpgp/rpgp/commit/ef4a1cae8545264ad72ccd7c8bdf64747516c429))

## [0.4.1](https://github.com/rpgp/rpgp/compare/0.4.0..v0.4.1) - 2020-03-01

### 🐛 Bug Fixes

- Encode leading zeros in ECDH session key - ([c53ade9](https://github.com/rpgp/rpgp/commit/c53ade9dd789bb3395ddb0572f76b985e51900b9))
- Correct typo in feature name for ringbuf - ([52e2339](https://github.com/rpgp/rpgp/commit/52e233955a5f6490c57822899b6344498901c858))

### 🚜 Refactor

- Happy clippy - ([9ac9213](https://github.com/rpgp/rpgp/commit/9ac9213f54ad93c914711ae8d9329f9f533aadb3))

### 🧪 Testing

- Encrypt 1000 times in test_x25519_encryption - ([1cc0e22](https://github.com/rpgp/rpgp/commit/1cc0e223e6b4f4b63494e3828506bcaedf2b5b9b))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.4.1 - ([cfe081d](https://github.com/rpgp/rpgp/commit/cfe081d1cd08e74b32fca15a9886eb5d1c8df50c))
- Cargo fmt - ([d05f50b](https://github.com/rpgp/rpgp/commit/d05f50b7c1ec4efb0dcfa34b819fda1872e8e47d))
- Update rust-toolchain - ([cd59306](https://github.com/rpgp/rpgp/commit/cd59306f04a46fe87e0f95e23600f0df408f3cef))

## [0.4.0](https://github.com/rpgp/rpgp/compare/0.3.2..0.4.0) - 2019-12-11

### ⛰️  Features

- *(key)* Add Signed(Public|Secret)Key::expires_at() method - ([8928a24](https://github.com/rpgp/rpgp/commit/8928a249f848d46889f618fde914417f698ea76f))
- Update dependencies - ([bcbd6b6](https://github.com/rpgp/rpgp/commit/bcbd6b6682a1753619fc37b19c0762afc18614ab))
- Update dependencies ([#82](https://github.com/rpgp/rpgp/issues/82)) - ([4d8af17](https://github.com/rpgp/rpgp/commit/4d8af17841b3e09739aa48d35617169f13b3d534))

### 🐛 Bug Fixes

- Remove unused enum_primitive dependency - ([4cc60a1](https://github.com/rpgp/rpgp/commit/4cc60a1e45a781ea6e7f394ae2583844ac75d214))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.4.0 - ([a6cba1d](https://github.com/rpgp/rpgp/commit/a6cba1d2afcf3f387ecb9378ecb55c66aee2f702))

## [0.3.2](https://github.com/rpgp/rpgp/compare/0.3.1..0.3.2) - 2019-11-20

### ⛰️  Features

- *(ci)* Add cargo audit job - ([aca6121](https://github.com/rpgp/rpgp/commit/aca6121cb0b53a4a3f5c5f8f67c9f15a43265fb5))
- Return the same error from decrypt_protected on invalid MDC - ([83f7c03](https://github.com/rpgp/rpgp/commit/83f7c03283567fb8582d09a814e6b17cbe32a6c2))
- Add  is_encryption_key for KeyTrait - ([4a82994](https://github.com/rpgp/rpgp/commit/4a829941104596544fccb866bdd4617790db2d55))
- Turn info!() that are used for debugging/tracing into debug!() - ([5da47f4](https://github.com/rpgp/rpgp/commit/5da47f48e5a864c845d440ea1b06c068b8379ca8))

### 🐛 Bug Fixes

- *(line-reader)* Improve correctness of LineReader::seek - ([2a8e22a](https://github.com/rpgp/rpgp/commit/2a8e22a370f0a5deee9d0235080b756bd9dfe93c))
- Do not log sensitive information - ([b47b07f](https://github.com/rpgp/rpgp/commit/b47b07fc45838050fe0d63d48c7a18b1f2cc3103))
- Clarify error message for EdDSA encryption - ([347c804](https://github.com/rpgp/rpgp/commit/347c804ccea314fd6732c8c57ee6dffa47ea47e1))
- Return true from is_signing_key for ECDSA keys - ([6977b14](https://github.com/rpgp/rpgp/commit/6977b14479ffa079d5857861ca89e69e93c8bd55))

### 🚜 Refactor

- Remove email module - ([3dd50a7](https://github.com/rpgp/rpgp/commit/3dd50a7d68fa8f4efac7e117553104914938318a))

### 📚 Documentation

- Improve documentation and comments - ([610f23f](https://github.com/rpgp/rpgp/commit/610f23fcc3b8ffabe5459cf4e153fadceddbbd52))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.3.2 - ([33ff206](https://github.com/rpgp/rpgp/commit/33ff206379d826a922c9fad822f178a0987e657c))

## [0.3.1](https://github.com/rpgp/rpgp/compare/0.3.0..0.3.1) - 2019-10-22

### 🐛 Bug Fixes

- Improve feature handling  - ([6008e8c](https://github.com/rpgp/rpgp/commit/6008e8cf95e907bda0211a2cc00838b1e9df510c))

### 📚 Documentation

- *(readme)* Merge security review info into Status - ([ae230ea](https://github.com/rpgp/rpgp/commit/ae230eaa88bacbd56f50a8c723e53cef5e7ca4e5))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.3.1 - ([4b04dd0](https://github.com/rpgp/rpgp/commit/4b04dd06313f54de1634e08660f89c331e613ae8))

## [0.3.0](https://github.com/rpgp/rpgp/compare/0.2.5..0.3.0) - 2019-10-19

### ⛰️  Features

- Add nice api for standalone signatures - ([bb18f39](https://github.com/rpgp/rpgp/commit/bb18f39e5249e7555bf6525a15ba25e2318b152f))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.3.0 - ([fe1702f](https://github.com/rpgp/rpgp/commit/fe1702fdb2caafbdcf07dcd2a53f216215a1d940))

## [0.2.5](https://github.com/rpgp/rpgp/compare/0.2.4..0.2.5) - 2019-10-18

### ⛰️  Features

- Expose api to parse signatures easily - ([42ac01a](https://github.com/rpgp/rpgp/commit/42ac01a5c6fd121bb64cacdbed3de1ae96e11fed))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.2.5 - ([5bb4952](https://github.com/rpgp/rpgp/commit/5bb4952eaa01cac611fc4932b461f36fdef85d54))

## [0.2.4](https://github.com/rpgp/rpgp/compare/0.2.3..0.2.4) - 2019-10-13

### ⛰️  Features

- Add experimental wasm support - ([6e46489](https://github.com/rpgp/rpgp/commit/6e464896dba7b8a87c5aa1ec55c5591d612a4faa))
- Zero out memory for secret key structures - ([0837833](https://github.com/rpgp/rpgp/commit/0837833a6f35fdd8eebb4b5bc8e8483d52bf6f56))
- Zero out memory for secret key structures ([#57](https://github.com/rpgp/rpgp/issues/57)) - ([1b8b3a8](https://github.com/rpgp/rpgp/commit/1b8b3a837ad401c94f256cc383805d8953122e7a))

### 🐛 Bug Fixes

- *(crypto)* Do not panic on inputs being too short - ([5a01b79](https://github.com/rpgp/rpgp/commit/5a01b796c84860c1696f541c4de7f4529254c2af))
- Typ in debug impl for public params - ([86601ce](https://github.com/rpgp/rpgp/commit/86601ce470b825228eca80448ff1295bbf6b5bbe))

### 🚜 Refactor

- Improve some debug impls - ([2bc8e43](https://github.com/rpgp/rpgp/commit/2bc8e43ff39848c45e580aa9428adafc47e61503))

### 📚 Documentation

- *(readme)* Updates to reflect current status better - ([e633dda](https://github.com/rpgp/rpgp/commit/e633dda536c6caf2da38782dac8a9db846808550))
- *(readme)* Improve layout a bit - ([a073622](https://github.com/rpgp/rpgp/commit/a0736224c092d89d7b83c05b2b74c627dfda4227))
- *(readme)* Move wasm note - ([5a73721](https://github.com/rpgp/rpgp/commit/5a737214e2b68ce312be685aff9f234ce69acdde))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.2.4 - ([eec5aed](https://github.com/rpgp/rpgp/commit/eec5aed3e65616488586dfb3333216badab1987e))

## [0.2.3](https://github.com/rpgp/rpgp/compare/0.2.2..0.2.3) - 2019-10-09

### 🐛 Bug Fixes

- *(packet)* Correct string creation for LiteralData::to_string - ([dec514c](https://github.com/rpgp/rpgp/commit/dec514cd5f93c92609dd7e9e208ea01d24a6112a))
- *(packet)* Correct string creation for LiteralData::to_string ([#52](https://github.com/rpgp/rpgp/issues/52)) - ([4498a32](https://github.com/rpgp/rpgp/commit/4498a32dbb6de8bd742a61b739f84eeff566a653))
- Make armor parsing more resilient - ([425e76e](https://github.com/rpgp/rpgp/commit/425e76eb9b1ea361ef70676cf602dfc3995a1357))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.2.3 - ([004255c](https://github.com/rpgp/rpgp/commit/004255c6b3d1c6399431668d1e6d9eec324b2d22))

## [0.2.2](https://github.com/rpgp/rpgp/compare/0.2.1..0.2.2) - 2019-09-26

### 🐛 Bug Fixes

- *(ffi)* Ensure dpeendency is found again - ([15d274b](https://github.com/rpgp/rpgp/commit/15d274b6d1a89985d3f99cd9b8f59cb95924a1c8))
- Handle incomplete packets in a safer way  - ([f0a831a](https://github.com/rpgp/rpgp/commit/f0a831a640a10f9d2ac48636c3b6cd1a17707327))

### 🚜 Refactor

- Migrate to 2018 edition - ([27c7d4f](https://github.com/rpgp/rpgp/commit/27c7d4fb0846e9b4651f947d29e6578ecc61d064))

### ⚙️ Miscellaneous Tasks

- *(pgp)* Release 0.2.2 - ([b9b505e](https://github.com/rpgp/rpgp/commit/b9b505eba1bd60bfc3174474b7cdd3c0be7ebf31))
- Update toolchain - ([2f89841](https://github.com/rpgp/rpgp/commit/2f898418649a41c78322d5c79d9b06d09b56552f))
- Update clippy rules and rust-toolchain - ([b40641b](https://github.com/rpgp/rpgp/commit/b40641be665a4bdd189219468beec24bc4060ff1))
- Configure release - ([840582b](https://github.com/rpgp/rpgp/commit/840582bc7cf860ef7813831799fcb74c2b13af92))

## [0.2.1](https://github.com/rpgp/rpgp/compare/v0.2.0-alpha..0.2.1) - 2019-05-28

### 🐛 Bug Fixes

- *(armor)* Normalize line writing to ensure no empty new lines are written - ([0c17c48](https://github.com/rpgp/rpgp/commit/0c17c48336d00b2be95a8e404f1a437181c345be))
- *(ffi)* Compress messages by default - ([83c1e10](https://github.com/rpgp/rpgp/commit/83c1e101a32f48eba5abc4e343be90c58b30942f))
- *(packets)* Handle incomplete packets properly - ([b9ecee8](https://github.com/rpgp/rpgp/commit/b9ecee8aff4f835fc0ce50e2f3fd43e28cdefce9))
- *(signature)* Generate non nested one pass signature packets by default - ([44d6a44](https://github.com/rpgp/rpgp/commit/44d6a44a2b2ea4c69974604caa97345ef53448d7))

## [0.2.0-alpha](https://github.com/rpgp/rpgp/compare/0.2.0..v0.2.0-alpha) - 2019-03-26

### ⚙️ Miscellaneous Tasks

- *(cargo)* Fix ffi nesting - ([39cd03d](https://github.com/rpgp/rpgp/commit/39cd03d48d30c74d9c43da9f68e8bd9a1b8d80bd))

## [0.2.0](https://github.com/rpgp/rpgp/compare/v0.1.0..0.2.0) - 2019-03-26

### ⛰️  Features

- *(build)* Better feature selections - ([20ad4b8](https://github.com/rpgp/rpgp/commit/20ad4b830c6e52a3e3ab451d1e4386e65cccca36))
- *(crypto)* Bring back blowfish and twofish - ([eb18f39](https://github.com/rpgp/rpgp/commit/eb18f39759a620ac9041eb7be75608ca78c45b52))
- *(errors)* Implement From for nom::Err - ([b175ede](https://github.com/rpgp/rpgp/commit/b175ede83df2dc420f909d6ca6523f5d3f768aa2))
- *(ffi)* Add from_bytes and fingerprint methods - ([a1fd36d](https://github.com/rpgp/rpgp/commit/a1fd36df0ff13d1f9398b5237908716afc2d53fa))
- *(ffi)* Implement skey_from_bytes - ([460efdd](https://github.com/rpgp/rpgp/commit/460efdde1a9e2ec97394df0cef6244589357eb36))
- *(ffi)* Add error handling and is_public, is_secret - ([ea196bd](https://github.com/rpgp/rpgp/commit/ea196bd1bdadc4b36bb46d70f82fbb10dbc9243a))
- *(ffi)* Implement decryption - ([4a8d3a3](https://github.com/rpgp/rpgp/commit/4a8d3a377b64ac0fbddd9e8f492667058da8602d))
- *(ffi)* Add instructions to build for ios - ([3632230](https://github.com/rpgp/rpgp/commit/36322307f056e185b89addb8afa9ddd13d4a773f))
- *(ffi)* Enable some optimizations for building - ([81ae4ec](https://github.com/rpgp/rpgp/commit/81ae4ec0ddbc023f106d17a4d1654fe1b36529fb))
- *(ffi)* Better flags setting - ([370888f](https://github.com/rpgp/rpgp/commit/370888f93d0fad2fa7c4bba3e70a0e5c2719b4fc))
- *(hash)* Add support for SHA3 - ([1dfb7f7](https://github.com/rpgp/rpgp/commit/1dfb7f7298df0facb554cc4a731558307e859641))
- *(key)* Initial implementation of private key parsing - ([856b29f](https://github.com/rpgp/rpgp/commit/856b29f951eeeabb18d754c4f471f43a4ec8b562))
- *(key)* Setup infrastructure for decrypting private keys, decode rsa private keys - ([de45a64](https://github.com/rpgp/rpgp/commit/de45a643a6d3bf9646978ea1f310a4415d2a6a82))
- *(key)* Handle expiration and creation time - ([c314d09](https://github.com/rpgp/rpgp/commit/c314d09db404fb4623c76460aa7d1e150a3a3b3f))
- *(key)* Add fingerprint placeholder methods - ([62b4aef](https://github.com/rpgp/rpgp/commit/62b4aef4b268cafa9808c3010467b5dc7491fdb9))
- *(key)* Import private rsa keys into openssl - ([11ce8e4](https://github.com/rpgp/rpgp/commit/11ce8e434039acd655dc5bc5a94efcefeff42984))
- *(message)* Implement basic public key encryption - ([a2f6aeb](https://github.com/rpgp/rpgp/commit/a2f6aeb6ea35a22b8090ecf2acb657db8962ee91))
- *(message)* Implement password based encryption and decryption - ([a28167c](https://github.com/rpgp/rpgp/commit/a28167c4825198de30f68a6317e42c1e999a4096))
- *(message)* Implement signing - ([8c4f8f3](https://github.com/rpgp/rpgp/commit/8c4f8f3dea4e8d4323d461dcd6bb28a6b3a5ae38))
- *(messages)* Handle more test cases - ([e7bffdc](https://github.com/rpgp/rpgp/commit/e7bffdc82b0ed12c026d5fde80fbf8eabe0029f4))
- *(packet)* Add nids to ecccurve - ([23c89e3](https://github.com/rpgp/rpgp/commit/23c89e3e4fc02bb881f5d89920a05662e5b920e6))
- *(pgp-ffi)* Implement public key encryption & signing - ([7f89d3a](https://github.com/rpgp/rpgp/commit/7f89d3a119c38054afb18c17f4caebc887d9c1d1))
- *(pgp-ffi)* Add hashing and password en/decryption - ([6a667ed](https://github.com/rpgp/rpgp/commit/6a667ed49874c54f85a6050b520b70b2236baaab))
- *(sig)* Serialize all subpackets - ([85ec336](https://github.com/rpgp/rpgp/commit/85ec336ed3b144dee8f0c409d722652d1c495a0a))
- *(sym)* Add support for blowfish - ([2376d47](https://github.com/rpgp/rpgp/commit/2376d47db2bbf73a769771884c394a30c8ec35c6))
- *(util)* Add mpi_big - ([4a0ac3b](https://github.com/rpgp/rpgp/commit/4a0ac3b68933633d7e898bfbf7146802a4f3907c))
- Upgrade deps - ([a77d542](https://github.com/rpgp/rpgp/commit/a77d542debbb275fdb4b8189e2e010168f456b40))
- Add cast5 support - ([519974b](https://github.com/rpgp/rpgp/commit/519974b4b257e9119874f9ffa3c7664eba5fc937))
- Add zlib support - ([4c4abb9](https://github.com/rpgp/rpgp/commit/4c4abb9e320822cf2c736c1ee630b73d7b0a3c5c))
- Armor parsing is now fully streaming - ([a258ab7](https://github.com/rpgp/rpgp/commit/a258ab7fc0a91572758be2c2a2c0a62269f5800c))
- Less panics, no more unwraps, better error handling - ([f0bc505](https://github.com/rpgp/rpgp/commit/f0bc505a34581cb97b620d590c89d2807b7b918f))
- Packet parsing is now an iterator - ([9335fbe](https://github.com/rpgp/rpgp/commit/9335fbef7ba575cd73f271c6bea132e66fd6d16d))
- Print warning when skipping packets - ([c8d8680](https://github.com/rpgp/rpgp/commit/c8d86808690303bf748d3704280a8d5caef74d0d))
- Run tests and cross compile for more envs - ([ab9e87a](https://github.com/rpgp/rpgp/commit/ab9e87a10730c2b69d7a0ddd0fcffff4d61b9016))
- Signature parsing for v3 sigs - ([2c7795f](https://github.com/rpgp/rpgp/commit/2c7795f50c2eb1d036a45992d33a39a3628362ac))
- Start setting up infra structure for signature validation - ([2b03025](https://github.com/rpgp/rpgp/commit/2b03025bafad9bb50835dc40cdb290011536a7f0))
- Start implementation of packet serialization - ([91ebdf2](https://github.com/rpgp/rpgp/commit/91ebdf22028c76c4e3356d8e526e465e96c8a9e1))
- Validat subkey bindings - ([91a4235](https://github.com/rpgp/rpgp/commit/91a42359b73f0f8763281bd21e47fec759bbcc0c))
- Validate v2/v3 signatures - ([c3b0978](https://github.com/rpgp/rpgp/commit/c3b0978df9c3e27ee85ad1d316f544fc3195cd83))
- Signature verification - round 1 - ([d335fd5](https://github.com/rpgp/rpgp/commit/d335fd5180c2c5f88fdaaa8dba4fd6485e210096))
- Better serialization for signatures and key packets - ([f53e068](https://github.com/rpgp/rpgp/commit/f53e068128534f3eeb6d3e562daf38cfad625dae))
- Handle partial body lengths packets - ([605374f](https://github.com/rpgp/rpgp/commit/605374f9e008338c01beae689fdb06d9e99ba97f))
- Basic ascii armor message serialization - ([c2012b0](https://github.com/rpgp/rpgp/commit/c2012b0a3a4bb1fcd309de769da770e4b2150c6f))
- Handle more serialization cases - ([1fd92b0](https://github.com/rpgp/rpgp/commit/1fd92b0a46bb3c654baca9bb0aebb6995e9b7dbe))
- Much better key serialization - ([574ae42](https://github.com/rpgp/rpgp/commit/574ae42c702404847100ab6f3d4bdae3b27c4493))
- More custom debug impls - ([d8ed5a3](https://github.com/rpgp/rpgp/commit/d8ed5a3ede96862575b3c0ceade45230459382a6))
- Initial setup for key gen and signature generation - ([7e1ab66](https://github.com/rpgp/rpgp/commit/7e1ab6642095f880be68a8a394ada3e5a602bb4e))
- Implement secret key encryption - ([eedad02](https://github.com/rpgp/rpgp/commit/eedad029a73d04f30fb789911ac24520370e839e))
- Public key export - ([14b9615](https://github.com/rpgp/rpgp/commit/14b9615ee9f5776956db9c722ac6de99e2188e43))
- Basic C FFI - ([9710f20](https://github.com/rpgp/rpgp/commit/9710f20843a43b1078c4539cf29a52e59837968c))
- Upgrade rand and use thread_rng by default - ([833971f](https://github.com/rpgp/rpgp/commit/833971f90f5bffc6de37f9fd9ae296500a98d9a8))
- Improved decrypt and KeyId handling - ([0f0046d](https://github.com/rpgp/rpgp/commit/0f0046d8f88eac686b9498f2b820fdc3eb83957a))
- Expose armor headers - ([c3ee4b3](https://github.com/rpgp/rpgp/commit/c3ee4b3c09d992c5bd0e1dc1b33f2b24a24bebb1))
- Switch to upstream dependencies - ([9b8ee1a](https://github.com/rpgp/rpgp/commit/9b8ee1afcac6a8bce99cd2a940d5071f8f691f41))

### 🐛 Bug Fixes

- *(ci)* Correct testing for pgp-ffi - ([6674760](https://github.com/rpgp/rpgp/commit/6674760be061c7a96652a448cb764d95434322a7))
- *(ffi)* Improve Makefile voodoo - ([280372e](https://github.com/rpgp/rpgp/commit/280372ecda9d3ded609e7eb9d55d48b3556d70a0))
- *(ffi)* Do not depend on generated files, clean the stamp file - ([61c81c0](https://github.com/rpgp/rpgp/commit/61c81c064b825c5ce5c0a32af70eff0bed6d585c))
- *(ffi)* Msg_decrypt_no_pw: use fingerprints instead of ids - ([8d712fb](https://github.com/rpgp/rpgp/commit/8d712fb02ac6c75e5fffb2af6b0f601e9a47c311))
- *(ffi)* Update crate name in the makefile - ([3a5e12f](https://github.com/rpgp/rpgp/commit/3a5e12fe07c01f0636951f6ed1e1f0fd3ce5ed9b))
- *(ffi)* Typo in Makefile - ([005cde0](https://github.com/rpgp/rpgp/commit/005cde017c931480e55e9af7f565b928d55c1d18))
- *(sym)* Disable broken blowfish - ([b63fa44](https://github.com/rpgp/rpgp/commit/b63fa44e3015f3176904201c26e189ece7aaef35))
- Partial boy reading with partial content - ([1b5d770](https://github.com/rpgp/rpgp/commit/1b5d7705d1934d01a8b0f634a01ae43ab32d253c))
- Proper random prefix in symmetric encryption - ([eb1ea53](https://github.com/rpgp/rpgp/commit/eb1ea5334332b22e05ee7236f5dae35ce5e76221))
- Correct handling of indeterminated length packets - ([86e8b77](https://github.com/rpgp/rpgp/commit/86e8b7723f8c9acd65b45b76013621510c7be753))
- Update x25519 libs - ([cdf7bc8](https://github.com/rpgp/rpgp/commit/cdf7bc8bc1a2b3c7023671c6fea2940a8afeed60))
- Include secret subkeys when converting to a public key - ([7508827](https://github.com/rpgp/rpgp/commit/75088276ffec8a2d1dd9e5cf76788e85c5958ac6))
- Gperftools dep - ([df364c8](https://github.com/rpgp/rpgp/commit/df364c8c8db6aea565bbc64dea5f4c6551c83d0f))
- Split asm and nightly flags - ([fa5932e](https://github.com/rpgp/rpgp/commit/fa5932e8fa12e8457eecb6f17ccf451657453753))
- Strip leading zeros when creating signatures - ([60366fc](https://github.com/rpgp/rpgp/commit/60366fc37f330dac54f6da3656c8dca3efc252a5))
- Stray newline - ([758327c](https://github.com/rpgp/rpgp/commit/758327c75d8328ff7088c227e95e0ec6ab0443df))

### 🚜 Refactor

- *(composed)* Remove code duplication in keyid and fingerprint generation - ([ceaad5a](https://github.com/rpgp/rpgp/commit/ceaad5a2a6c0f2578c82eb6b765854c8c7480230))
- *(pgp-ffi)* Split into multiple files - ([de978e4](https://github.com/rpgp/rpgp/commit/de978e4b65591b5b9c670f0d17c6132e69425487))
- Cleanup packet module - ([01b0ac9](https://github.com/rpgp/rpgp/commit/01b0ac97a0cc3c52473635c63da9934c624a9c1a))
- Improve type structure for public/private keys - ([127018b](https://github.com/rpgp/rpgp/commit/127018bbc90f09d6e08a7c093301a99a5d29e94d))
- Use derive(FromPrimitive) - ([d84faa7](https://github.com/rpgp/rpgp/commit/d84faa7bfe1876c7e2c65ee2489237b870df8433))
- Message parser as an iterator - ([2d9fe6f](https://github.com/rpgp/rpgp/commit/2d9fe6ff71d6eaec60c55dfd2109aff4a1d9a38b))
- Key parser is now an iterator - ([41d4c46](https://github.com/rpgp/rpgp/commit/41d4c4661c4c84df6568d3720717702a790342c3))
- Message decryption as iterator - ([3b8abbd](https://github.com/rpgp/rpgp/commit/3b8abbdc96e7c6a9342841f4c2091014db76ea0e))
- Split up composed key into multiple files - ([b0f620d](https://github.com/rpgp/rpgp/commit/b0f620d5d940d9a9fec88d6d65f9f1aede3a9f4c))
- Move logic for secret params into its own place - ([d81c13a](https://github.com/rpgp/rpgp/commit/d81c13a73eee7b1d08cb47d2286be1e900118445))
- More cleanup - ([da49313](https://github.com/rpgp/rpgp/commit/da4931338f671f1d1d883b1e0e68ae87987c19b5))
- Cleanup message code - ([9dfb076](https://github.com/rpgp/rpgp/commit/9dfb076054abb41e9f264dcbcb462df38491a173))
- Pull params into their own module - ([5f69b2c](https://github.com/rpgp/rpgp/commit/5f69b2c6f550eeec06d1399d2b2c2d5a54f96bce))
- Cleanup crypto code - ([a75d381](https://github.com/rpgp/rpgp/commit/a75d381e8b5df94a3b1524d547a5e21fb422724e))
- Extract proper type for mpis - ([9378195](https://github.com/rpgp/rpgp/commit/9378195770094f954397664bf43305e577b47a32))
- Split sks-dump tests into their own git submodule - ([1b69d70](https://github.com/rpgp/rpgp/commit/1b69d7028a1ce231716b533168589c1120bf6468))

### 📚 Documentation

- *(cargo)* Add some more metadata - ([a7b27a8](https://github.com/rpgp/rpgp/commit/a7b27a862cbdc1ceae2f0f25cebda701f8685820))
- *(readme)* Update appveyor badge - ([cdd824d](https://github.com/rpgp/rpgp/commit/cdd824d59566ac09f8c47ac53b9a683bef5706c6))
- *(readme)* Update for current ci status - ([250bc57](https://github.com/rpgp/rpgp/commit/250bc57241821a73b1f9d6ade28d7d70eb0844c6))
- *(status)* Fix typo  - ([170a98c](https://github.com/rpgp/rpgp/commit/170a98ceb2e6fbc3d090fd2eb6f96e9f4124724b))
- *(status)* Update - ([7fba149](https://github.com/rpgp/rpgp/commit/7fba149aa4a8199096b294a2be9727f612a065e0))
- *(status)* Update - ([5dd57de](https://github.com/rpgp/rpgp/commit/5dd57de37cea535499342552aeeb5e66256932d5))
- *(status)* Update - ([1834c95](https://github.com/rpgp/rpgp/commit/1834c95f236c95977cebc70bd086b8f7f9eefea3))
- Fix typo - ([c01ebb0](https://github.com/rpgp/rpgp/commit/c01ebb0ae9f877077d65982d29fc2d21447698b4))
- Update references and clarify some things - ([50ce46d](https://github.com/rpgp/rpgp/commit/50ce46de909f0534caa89695cd23a3e2751f3c18))
- Document current status - ([c016c32](https://github.com/rpgp/rpgp/commit/c016c32776ec70991d335f336c0cc82583d01ec3))
- Move platform suppport to its own document - ([a5bbdb3](https://github.com/rpgp/rpgp/commit/a5bbdb32525c2aa0a23401e0574b8d4e30aace0d))

### ⚡ Performance

- Reduce allocations in key handling and armor writing - ([1c10de5](https://github.com/rpgp/rpgp/commit/1c10de5db9b65b08b0db020597b33f72903de77e))
- Use smallvec for signature subpackets - ([61069c6](https://github.com/rpgp/rpgp/commit/61069c6c0f52639ffa0194b6d0d01e18498bfb41))
- Use more efficient ringbuffer when available - ([ddbac31](https://github.com/rpgp/rpgp/commit/ddbac31e8357cefada71d4da7c038db0ae823929))

### 🧪 Testing

- Import openpgp test suite - ([20c1429](https://github.com/rpgp/rpgp/commit/20c1429131722c8972a1ff9b8866715e886b09c4))
- Update key dump test numbers - ([2bb794a](https://github.com/rpgp/rpgp/commit/2bb794aa729228edf1c01df2f2c716e3ccd7b1c0))

### ⚙️ Miscellaneous Tasks

- *(cargo)* Exclude submodule from publishing - ([6d98faf](https://github.com/rpgp/rpgp/commit/6d98fafe6ba6e8366449c0a7128da8b814ae0348))
- *(cargo)* Fix keywords - ([a37e24f](https://github.com/rpgp/rpgp/commit/a37e24fce77ce9b7a057f41b9d3a380d6224ca9e))
- *(ci)* Try and fix appveyor - ([1370640](https://github.com/rpgp/rpgp/commit/13706409904de045ffa828b27c1a7bef4c4a358e))
- *(ci)* Appveyor fixes - ([69e2e48](https://github.com/rpgp/rpgp/commit/69e2e48eb4e98c7b99242a0d58b875fcb739439b))
- *(ci)* Stop installing openssl - ([080f518](https://github.com/rpgp/rpgp/commit/080f5189121a37cbf8ebd1581eef26f669296aab))
- *(ci)* Switch to circle ci  - ([dfbaab5](https://github.com/rpgp/rpgp/commit/dfbaab5a97833db3d47513369b6eda0c14a2e1ad))
- Cleanup unused test files - ([7f65c54](https://github.com/rpgp/rpgp/commit/7f65c542a528529555d835ff6a84a5262eafae9b))
- Drop gitmodules - ([694cfd7](https://github.com/rpgp/rpgp/commit/694cfd748ca2431642659406a7f8e396ee8b1e94))
- Include testcases manually - ([0096947](https://github.com/rpgp/rpgp/commit/0096947fbc893d8cf92e92e8144b6778418df717))
- Remove test file - ([1a6f9ad](https://github.com/rpgp/rpgp/commit/1a6f9ad71f3f12c99bb1ca46d14d5b6ac6eceefc))
- Remove profile files - ([affd2e4](https://github.com/rpgp/rpgp/commit/affd2e42a0b9a5400a193a94eec8b23773ed74dd))
- Update dependencies - ([0d76a71](https://github.com/rpgp/rpgp/commit/0d76a71f3ce5f46d44f709fd838783f3d965fec4))
- Move to org - ([5426d46](https://github.com/rpgp/rpgp/commit/5426d4670e5a8c5ba77ebc7318eebe8f203ad7e8))
- Update to latest nightly - ([c09c47f](https://github.com/rpgp/rpgp/commit/c09c47f22b4c5a1f057c8f4e10003573b1e09bd0))

### Bench

- *(key)* Add key gen benchmarks - ([4f325cd](https://github.com/rpgp/rpgp/commit/4f325cdd89d13ef6940e023c7cca269e8eacc4bf))
- *(message)* Fix compile errors - ([86525a1](https://github.com/rpgp/rpgp/commit/86525a1ae7149f806c79b7167e0bf2280e9090a9))

### Crypto

- Impl aes - ([bfdef22](https://github.com/rpgp/rpgp/commit/bfdef225e1bbf24cb3667e7a33ba3859acd139be))

### Key

- Add revocation key option - ([cd75dca](https://github.com/rpgp/rpgp/commit/cd75dcabbb2fcffe414f9c095efbd2b38bc08e89))
- Add issuer fingerprint subpacket - ([944e6b6](https://github.com/rpgp/rpgp/commit/944e6b6c4461029c41b411556ebd1ba703fd6c56))

### Travis

- Build on osx and linux - ([f8d235a](https://github.com/rpgp/rpgp/commit/f8d235a485b3e811b57240e24dab5c7bd8cc57f7))
