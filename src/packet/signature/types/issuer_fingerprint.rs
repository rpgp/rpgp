use std::ops::Deref;

use crate::types::Fingerprint;

/// Issuer fingerprint subpacket.
///
/// <https://www.rfc-editor.org/rfc/rfc9580.html#name-issuer-fingerprint>
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct IssuerFingerprint {
    /// Fingerprint of the key issuing the signature.
    pub fingerprint: Fingerprint,
}

impl Deref for IssuerFingerprint {
    type Target = Fingerprint;

    fn deref(&self) -> &Fingerprint {
        &self.fingerprint
    }
}

impl From<Fingerprint> for IssuerFingerprint {
    fn from(fingerprint: Fingerprint) -> Self {
        Self { fingerprint }
    }
}

impl PartialEq<Fingerprint> for IssuerFingerprint {
    fn eq(&self, other: &Fingerprint) -> bool {
        &**self == other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use proptest::prelude::*;

    impl Arbitrary for IssuerFingerprint {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            // V2 and V3 fingerprints are not accepted by the parser,
            // so we don't generate them, even though it is technically
            // possible to write a V3 "Issuer Fingerprint" subpacket.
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
