use std::ops::Deref;

use crate::types::Fingerprint;

/// Intended fingerprint subpacket.
///
/// <https://www.rfc-editor.org/rfc/rfc9580.html#name-intended-recipient-fingerpr>
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct IntendedRecipientFingerprint {
    /// Fingerprint of intended recipient primary key.
    pub fingerprint: Fingerprint,
}

impl Deref for IntendedRecipientFingerprint {
    type Target = Fingerprint;

    fn deref(&self) -> &Fingerprint {
        &self.fingerprint
    }
}

impl From<Fingerprint> for IntendedRecipientFingerprint {
    fn from(fingerprint: Fingerprint) -> Self {
        Self { fingerprint }
    }
}

impl PartialEq<Fingerprint> for IntendedRecipientFingerprint {
    fn eq(&self, other: &Fingerprint) -> bool {
        &**self == other
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    impl Arbitrary for IntendedRecipientFingerprint {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            // V2 and V3 fingerprints are not accepted by the parser,
            // so we don't generate them, even though it is technically
            // possible to write a V3 "Intended Recipient Fingerprint" subpacket.
            prop_oneof![
                any::<[u8; 20]>().prop_map(Fingerprint::V4),
                any::<[u8; 32]>().prop_map(Fingerprint::V5),
                any::<[u8; 32]>().prop_map(Fingerprint::V6),
            ]
            .prop_map(|fingerprint| Self { fingerprint })
            .boxed()
        }
    }
}
