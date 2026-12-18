use std::{fs::File, io::BufReader};

use pgp::{
    armor::Dearmor,
    composed::{Deserializable, Message, SignedPublicKey},
    errors::Error,
    packet::{Packet, PacketParser},
};
use testresult::TestResult;

#[test]
pub fn malformed_mpi_signatures() -> TestResult {
    for ok in [
        "v4-alice.long.sig",
        "v4-alice.short.sig",
        "v4-alice.verylong.sig",
    ] {
        let mut pp = PacketParser::new(BufReader::new(Dearmor::new(BufReader::new(File::open(
            format!("tests/mpi/{}", ok),
        )?))));

        let Some(Ok(sig)) = pp.next() else {
            unimplemented!()
        };

        let Packet::Signature(_sig) = sig else {
            unimplemented!()
        };
    }

    for bad in [
        "v6-p384.long.sig",
        "v6-rsa.long.sig",
        "v6-p384.short.sig",
        "v6-rsa.short.sig",
        "v6-p384.verylong.sig",
        "v6-rsa.verylong.sig",
    ] {
        let mut pp = PacketParser::new(BufReader::new(Dearmor::new(BufReader::new(File::open(
            format!("tests/mpi/{}", bad),
        )?))));

        let Some(res) = pp.next() else {
            unimplemented!()
        };

        // malformed mpi must be rejected in v6 packets
        let Err(Error::InvalidPacketContent { source }) = res else {
            panic!("expected InvalidPacketContent, got {res:?}");
        };
        assert!(matches!(*source, Error::MalformedMPI));
    }

    Ok(())
}

#[test]
pub fn malformed_mpi_certs() -> TestResult {
    for ok in [
        "v4-alice.long.cert",
        "v4-alice.short.cert",
        "v4-alice.verylong.cert",
    ] {
        let res = SignedPublicKey::from_armor_single(File::open(format!("tests/mpi/{}", ok))?);

        assert!(res.is_ok());
    }

    for bad in [
        "v6-p384.long.cert",
        "v6-p384.short.cert",
        "v6-p384.verylong.cert",
        "v6-rsa.long.cert",
        "v6-rsa.short.cert",
        "v6-rsa.verylong.cert",
    ] {
        let res = SignedPublicKey::from_armor_single(File::open(format!("tests/mpi/{}", bad))?);

        assert!(res.is_err());
    }

    Ok(())
}

#[test]
pub fn malformed_mpi_msg() -> TestResult {
    let _ = pretty_env_logger::try_init();

    for ok in [
        "v3-alice.long.msg",
        "v3-alice.short.msg",
        "v3-alice.verylong.msg",
        "v3-p384.long.msg",
        "v3-p384.short.msg",
        "v3-p384.verylong.msg",
        "v3-rsa.long.msg",
        "v3-rsa.short.msg",
        "v3-rsa.verylong.msg",
    ] {
        let (parsed, _) =
            Message::from_armor(BufReader::new(File::open(format!("tests/mpi/{}", ok))?))?;

        if let Message::Encrypted { esk, .. } = parsed {
            assert_eq!(esk.len(), 1);
        } else {
            unimplemented!()
        }
    }

    for bad in [
        "v6-p384.long.msg",
        "v6-p384.short.msg",
        "v6-p384.verylong.msg",
        "v6-rsa.long.msg",
        "v6-rsa.short.msg",
        "v6-rsa.verylong.msg",
    ] {
        let (parsed, _) =
            Message::from_armor(BufReader::new(File::open(format!("tests/mpi/{}", bad))?))?;

        if let Message::Encrypted { esk, .. } = parsed {
            assert_eq!(esk.len(), 0);
        } else {
            unimplemented!()
        }
    }

    Ok(())
}
