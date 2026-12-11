use log::{debug, warn};

use crate::{
    composed::{SignedKeyDetails, SignedPublicSubKey, SignedSecretSubKey},
    errors::{Error, Result, err_opt, format_err},
    packet::{self, Packet, PacketTrait, Signature, SignatureType, UserAttribute, UserId},
    types::{KeyDetails, KeyVersion, SignedUser, SignedUserAttribute, Tag},
};

#[allow(clippy::complexity)]
pub fn next<I, IKT>(
    packets: &mut std::iter::Peekable<I>,
    key_tag: Tag,
    parse_secrect_subkeys: bool,
) -> Option<
    Result<(
        IKT,
        SignedKeyDetails,
        Vec<SignedPublicSubKey>,
        Vec<SignedSecretSubKey>,
    )>,
>
where
    I: Sized + Iterator<Item = Result<Packet>>,
    IKT: TryFrom<packet::Packet, Error = crate::errors::Error> + KeyDetails,
{
    let packets = packets.by_ref();

    // Check if we are done
    packets.peek()?;

    // -- One Public-Key packet

    // ignore random other packets until we find something useful
    while let Some(packet) = packets.next_if(|p| p.as_ref().is_ok_and(|p| p.tag() != key_tag)) {
        match packet {
            Ok(p) => {
                warn!(
                    "ignoring unexpected packet: expected {:?}, got {:?}",
                    key_tag,
                    p.tag()
                );
                // FIXME: return error?
            }
            Err(e) => return Some(Err(e)),
        }
    }

    let next = match packets.next() {
        Some(Ok(n)) => n,
        Some(Err(e)) => return Some(Err(e)),
        None => return None,
    };

    let primary_key: IKT = match next.try_into() {
        Ok(key) => key,
        Err(err) => {
            return Some(Err(err));
        }
    };

    // -- Zero or more revocation signatures
    // -- followed by zero or more direct signatures in V4 keys
    debug!("  signatures");
    let mut revocation_signatures = Vec::new();
    let mut direct_signatures = Vec::new();

    while let Some(packet) =
        packets.next_if(|p| p.as_ref().is_ok_and(|p| p.tag() == Tag::Signature))
    {
        match packet {
            Ok(packet) => {
                debug!("parsing signature {:?}", packet.tag());
                let sig: Signature = err_opt!(packet.try_into());
                let typ = sig.typ();

                if typ == Some(SignatureType::KeyRevocation) {
                    revocation_signatures.push(sig);
                } else if primary_key.version() < KeyVersion::V4 {
                    // no direct signatures on V2|V3 keys
                    warn!("unexpected signature: {typ:?}");
                } else {
                    direct_signatures.push(sig);
                }
            }
            Err(e) => return Some(Err(e)),
        }
    }

    // -- Zero or more User ID packets
    // -- Zero or more User Attribute packets
    debug!("  user");
    let mut users = Vec::new();
    let mut user_attributes = Vec::new();

    while let Some(packet) = packets.next_if(|p| {
        p.as_ref().is_ok_and(|p| {
            debug!("peek {:?}", p.tag());
            p.tag() == Tag::UserId || p.tag() == Tag::UserAttribute
        })
    }) {
        let packet = match packet {
            Ok(packet) => packet,
            Err(err) => return Some(Err(err)),
        };

        let tag = packet.tag();
        debug!("  user data: {tag:?}");
        match tag {
            Tag::UserId => {
                let id: UserId = err_opt!(packet.try_into());

                // --- zero or more signature packets

                let mut sigs = Vec::new();

                while let Some(res) =
                    packets.next_if(|p| p.as_ref().is_ok_and(|p| p.tag() == Tag::Signature))
                {
                    let packet = match res {
                        Ok(packet) => packet,
                        Err(e) => return Some(Err(e)),
                    };
                    let sig: Signature = err_opt!(packet.try_into());

                    sigs.push(sig);
                }

                users.push(SignedUser::new(id, sigs));
            }
            Tag::UserAttribute => {
                let attr: UserAttribute = err_opt!(packet.try_into());

                // --- zero or more signature packets

                let mut sigs = Vec::new();
                while let Some(res) =
                    packets.next_if(|p| p.as_ref().is_ok_and(|p| p.tag() == Tag::Signature))
                {
                    let packet = match res {
                        Ok(packet) => packet,
                        Err(e) => return Some(Err(e)),
                    };
                    let sig: Signature = err_opt!(packet.try_into());

                    sigs.push(sig);
                }

                user_attributes.push(SignedUserAttribute::new(attr, sigs));
            }
            _ => break,
        }
    }

    if users.is_empty() {
        debug!("missing user ids");
    }

    // -- Zero or more Subkey packets

    let mut public_subkey_container = Vec::new();
    let mut secret_subkey_container = Vec::new();
    debug!("  subkeys");

    while let Some(res) = packets.next_if(|p| {
        p.as_ref().is_err_and(is_invalid_public_subkey)
            || p.as_ref().is_ok_and(|p| {
                debug!("  peek {:?}", p.tag());
                p.tag() == Tag::PublicSubkey
                    || (parse_secrect_subkeys && p.tag() == Tag::SecretSubkey)
            })
    }) {
        // -- V2/3 keys can not have sub keys
        if primary_key.version() < KeyVersion::V4 {
            return Some(Err(format_err!("V2/3 keys can not have subkeys")));
        }

        let packet = match res {
            Ok(packet) => packet,
            Err(e) if is_invalid_public_subkey(&e) => {
                // A public subkey packet that we can't parse: skip it, and its signatures
                warn!("skipping public subkey that failed to parse: {e:?}");
                while packets
                    .next_if(|p| p.as_ref().is_ok_and(|p| p.tag() == Tag::Signature))
                    .is_some()
                {
                    debug!("skipping signature of the skipped subkey");
                }
                continue;
            }
            Err(e) => return Some(Err(e)),
        };

        let tag = packet.tag();
        match tag {
            Tag::PublicSubkey => {
                let subkey: packet::PublicSubkey = err_opt!(packet.try_into());
                let mut sigs = Vec::new();
                while let Some(res) = packets.next_if(|packet| {
                    packet.is_ok() && packet.as_ref().expect("just checked").tag() == Tag::Signature
                }) {
                    match res {
                        Ok(packet) => {
                            let sig: Signature = err_opt!(packet.try_into());
                            sigs.push(sig);
                        }
                        Err(e) => return Some(Err(e)),
                    }
                }
                public_subkey_container.push(SignedPublicSubKey::new(subkey, sigs));
            }
            Tag::SecretSubkey => {
                if parse_secrect_subkeys {
                    let subkey: packet::SecretSubkey = err_opt!(packet.try_into());
                    let mut sigs = Vec::new();
                    while let Some(res) = packets.next_if(|packet| {
                        packet.is_ok()
                            && packet.as_ref().expect("just checked").tag() == Tag::Signature
                    }) {
                        match res {
                            Ok(packet) => {
                                let sig: Signature = err_opt!(packet.try_into());
                                sigs.push(sig);
                            }
                            Err(e) => return Some(Err(e)),
                        }
                    }
                    secret_subkey_container.push(SignedSecretSubKey::new(subkey, sigs));
                }
            }
            _ => unreachable!(),
        }
    }

    // Does peeking forward yield an error? If so, we consider this key to be broken.
    // (This can happen e.g. when an unknown critical packet it encountered within a TPK/TSK)
    if let Some(Err(e)) = packets.next_if(|peek| peek.is_err()) {
        match e {
            // "Unsupported" errors are by definition "soft", these packets are safe to skip silently
            Error::Unsupported { .. } => {}

            _ => {
                return Some(Err(format_err!(
                    "error while parsing composed key: {:?}",
                    e
                )));
            }
        }
    }

    // TODO: consume any additional packets that aren't a primary key packet?

    // Every subkey for a version 6 primary key MUST be a version 6 subkey.
    // (See https://www.rfc-editor.org/rfc/rfc9580.html#section-10.1.1-5)
    if primary_key.version() == KeyVersion::V6 {
        for sub in &public_subkey_container {
            if sub.version() != KeyVersion::V6 {
                return Some(Err(format_err!(
                    "Illegal public subkey {:?} in v6 key",
                    sub.version()
                )));
            }
        }
        for sub in &secret_subkey_container {
            if sub.version() != KeyVersion::V6 {
                return Some(Err(format_err!(
                    "Illegal secret subkey {:?} in v6 key",
                    sub.version()
                )));
            }
        }
    }

    // Every subkey for a version 4 primary key MUST be a version 4 subkey.
    // (See https://www.rfc-editor.org/rfc/rfc9580.html#section-10.1.3)
    if primary_key.version() == KeyVersion::V4 {
        for sub in &public_subkey_container {
            if sub.version() != KeyVersion::V4 {
                return Some(Err(format_err!(
                    "Illegal public subkey {:?} in v4 key",
                    sub.version()
                )));
            }
        }
        for sub in &secret_subkey_container {
            if sub.version() != KeyVersion::V4 {
                return Some(Err(format_err!(
                    "Illegal secret subkey {:?} in v4 key",
                    sub.version()
                )));
            }
        }
    }

    Some(Ok((
        primary_key,
        SignedKeyDetails::new(
            revocation_signatures,
            direct_signatures,
            users,
            user_attributes,
        ),
        public_subkey_container,
        secret_subkey_container,
    )))
}

/// Is this the error for a public subkey packet that failed to parse?
fn is_invalid_public_subkey(e: &Error) -> bool {
    matches!(e, Error::InvalidPublicSubkey { .. })
}
