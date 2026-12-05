use std::{io::BufRead, num::NonZero};

use byteorder::BigEndian;

use crate::{parsing_reader::BufReadParsing as _, ser::Serialize};

const SECONDS_PER_DAY: NonZero<u32> = NonZero::new(24 * 60 * 60).unwrap();

/// Expiration duration in seconds.
///
/// This is a payload for Key Expiration Time and Signature Expiration Time subpackets.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Default, derive_more::Debug)]
#[cfg_attr(test, derive(proptest_derive::Arbitrary))]
pub enum ExpirationDuration {
    /// No expiration.
    ///
    /// Represented as zero in Key Expiration Time or Signature Expiration Time subpackets.
    #[default]
    NoExpiration,

    /// Non-zero expiration duration
    Expiring {
        /// Duration in seconds.
        #[debug("{:?}", std::time::Duration::from_secs(duration.get().into()))]
        duration: NonZero<u32>,
    },
}

impl TryFrom<std::time::Duration> for ExpirationDuration {
    type Error = ExpirationDurationError;

    fn try_from(duration: std::time::Duration) -> Result<Self, Self::Error> {
        let val: u32 = duration
            .as_secs()
            .try_into()
            .map_err(|_| TooFarIntoTheFutureSnafu.build())?;

        match NonZero::<u32>::new(val) {
            None => {
                // OpenPGP has no way to encode "this key/signature expires immediately".
                // An alternative to returning an error could be to make expiration after 1 second,
                // but it is unlikely what the library user actually wants.
                // More likely is that this is an error, e.g. an attempt to create a key
                // with expiration date in the past compared to the key creation timestamp
                // and using SystemTime::saturating_duration_since().
                Err(ExpirationDurationError::Zero)
            }
            Some(duration) => Ok(Self::Expiring { duration }),
        }
    }
}

/// Error when trying to convert a [`std::time::Duration`] into a [`ExpirationDuration`].
#[derive(Debug, snafu::Snafu)]
pub enum ExpirationDurationError {
    #[snafu(display("duration is more than u32::MAX seconds into the future"))]
    TooFarIntoTheFuture,
    #[snafu(display("Expiration duration cannot be zero"))]
    Zero,
}

impl ExpirationDuration {
    /// Returns the number of seconds.
    pub const fn as_secs(self) -> Option<u32> {
        match self {
            Self::NoExpiration => None,
            Self::Expiring { duration } => Some(duration.get()),
        }
    }

    /// Creates a new [`ExpirationDuration`] from seconds.
    pub const fn from_secs(duration: NonZero<u32>) -> Self {
        Self::Expiring { duration }
    }

    /// Parses Key Expiration Time or Signature Expiration Time payload.
    pub fn try_from_reader<B: BufRead>(mut reader: B) -> std::io::Result<Self> {
        match NonZero::<u32>::new(reader.read_be_u32()?) {
            None => Ok(Self::NoExpiration),
            Some(duration) => Ok(Self::Expiring { duration }),
        }
    }

    /// Creates a new [`Duration`] that represents a given number of days.
    pub fn from_days(days: NonZero<u32>) -> Self {
        Self::Expiring {
            duration: days.saturating_mul(SECONDS_PER_DAY),
        }
    }
}

impl Serialize for ExpirationDuration {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> crate::errors::Result<()> {
        use byteorder::WriteBytesExt;
        match self {
            Self::NoExpiration => writer.write_u32::<BigEndian>(0)?,
            Self::Expiring { duration } => writer.write_u32::<BigEndian>(duration.get())?,
        };
        Ok(())
    }

    fn write_len(&self) -> usize {
        4
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #[test]
        fn expiration_duration_write_len(duration: ExpirationDuration) {
            let mut buf = Vec::new();
            duration.to_writer(&mut buf).unwrap();
            prop_assert_eq!(buf.len(), duration.write_len());
        }

        #[test]
        fn expiration_duration_roundtrip(duration: ExpirationDuration) {
            let mut buf = Vec::new();
            duration.to_writer(&mut buf).unwrap();
            let new_duration = ExpirationDuration::try_from_reader(&mut &buf[..]).unwrap();
            prop_assert_eq!(duration, new_duration);
        }
    }
}
