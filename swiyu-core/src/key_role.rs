use std::fmt;

use crate::diddoc::VerificationRelationship;

/// Stem of the key ids of authentication keys: `auth-key-01`, `auth-key-02`, …
pub const AUTHENTICATION_KEY_ID_STEM: &str = "auth-key";
/// Stem of the key ids of assertion keys: `assert-key-01`, `assert-key-02`, …
pub const ASSERTION_KEY_ID_STEM: &str = "assert-key";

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
    pub const ALL: [KeyRole; 3] = [Self::Authorized, Self::Authentication, Self::Assertion];

    /// The role whose key a DID document key id like `assert-key-02` names:
    /// one of the key id stems followed by `-` and a number.
    pub fn from_key_id(key_id: &str) -> Option<KeyRole> {
        let (stem, number) = key_id.rsplit_once('-')?;
        if number.is_empty() || !number.chars().all(|character| character.is_ascii_digit()) {
            return None;
        }
        match stem {
            AUTHENTICATION_KEY_ID_STEM => Some(Self::Authentication),
            ASSERTION_KEY_ID_STEM => Some(Self::Assertion),
            _ => None,
        }
    }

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

impl fmt::Display for KeyRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Authorized => "authorized",
            Self::Authentication => "authentication",
            Self::Assertion => "assertion",
        };
        f.write_str(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_ids_name_their_role() {
        assert_eq!(
            KeyRole::from_key_id("assert-key-02"),
            Some(KeyRole::Assertion)
        );
        assert_eq!(
            KeyRole::from_key_id("auth-key-10"),
            Some(KeyRole::Authentication)
        );
        assert_eq!(KeyRole::from_key_id("my-assert-key"), None);
        assert_eq!(KeyRole::from_key_id("assert-key-"), None);
        assert_eq!(KeyRole::from_key_id("assertion-key-01"), None);
    }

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
