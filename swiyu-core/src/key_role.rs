use crate::diddoc::VerificationRelationship;

/// The role a key pair plays for a DID-based issuer.
///
/// Every issuer holds three private keys, one per role.
///
/// - `Authorized` — signs DID log entries (e.g. the
///   `DataIntegrityStatement` for `did:webvh`).
/// - `Authentication` — its public key is embedded in DID log entries
///   for the DID's `authentication` verification relationship.
/// - `Assertion` — signs verifiable credentials issued by the DID
///   (corresponds to the `assertionMethod` verification relationship).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyRole {
    Authorized,
    Authentication,
    Assertion,
}

impl KeyRole {
    /// The verification relationship the role's key is listed in, or `None`
    /// for `Authorized`, which signs log entries and is not in the DID
    /// document.
    pub fn relationship(self) -> Option<VerificationRelationship> {
        match self {
            Self::Authorized => None,
            Self::Authentication => Some(VerificationRelationship::Authentication),
            Self::Assertion => Some(VerificationRelationship::AssertionMethod),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_document_keys_have_a_relationship() {
        assert_eq!(KeyRole::Authorized.relationship(), None);
        assert_eq!(
            KeyRole::Authentication.relationship(),
            Some(VerificationRelationship::Authentication)
        );
        assert_eq!(
            KeyRole::Assertion.relationship(),
            Some(VerificationRelationship::AssertionMethod)
        );
    }
}
