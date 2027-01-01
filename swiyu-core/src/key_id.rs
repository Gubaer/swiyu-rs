//! Key ids: how a signature refers to the key that made it.
//!
//! ```
//! # use std::error::Error;
//! #
//! # fn main() -> Result<(), Box<dyn Error>> {
//! use swiyu_core::key_id::KeyId;
//!
//! let text = "did:webvh:QmeRNdoyWo1JGLpEMBBog8w6ge9DwhifotUfyP9vGG2mV9:example.com#assert-key-01";
//! let key_id: KeyId = text.parse()?;
//! let KeyId::Method(method) = key_id else {
//!     return Err("the key is not in a DID document".into());
//! };
//! assert_eq!(method.did.domain(), "example.com");
//! assert_eq!(method.fragment, "assert-key-01");
//! #
//! #     Ok(())
//! # }
//! ```

use std::fmt;
use std::str::FromStr;

use crate::did::{DID, DIDError};

const DID_KEY_PREFIX: &str = "did:key:";

/// A key id (JWS `kid`, Data Integrity `verificationMethod`) in one of the two forms that SWIYU
/// uses.
///
/// See the [module][self] for an example.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyId {
    /// `did:key:<multikey>#<multikey>`: an Ed25519 key that names itself.
    /// Used for the authorized (update) key, which is not part of the DID
    /// document.
    DidKey(String),
    /// A verification method of a `did:webvh` DID document.
    Method(VerificationMethodId),
}

/// `<DID>#<fragment>`: the id of a verification method of a `did:webvh` DID
/// document.
///
/// Its string form is the `id` of the method in the document, see
/// [`DIDDoc::method_for`][crate::DIDDoc::method_for].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationMethodId {
    /// The DID whose document declares the verification method.
    pub did: DID,
    /// The name of the key within the document, e.g. `assert-key-01`.
    pub fragment: String,
}

/// The reason why a text is not a valid [`KeyId`] or [`VerificationMethodId`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyIdError {
    /// There is no `#`.
    #[error("key id has no '#' fragment")]
    MissingFragment,
    /// The multikey before and after the `#` of a `did:key` id differ.
    #[error("did:key key id must have the form did:key:<mk>#<mk>")]
    DidKeyFragmentMismatch,
    /// The part before the `#` is not a `did:webvh` DID.
    #[error("key id does not start with a valid DID: {0}")]
    Did(#[source] DIDError),
}

/// # Errors
///
/// Returns a [`KeyIdError`] if the text has neither of the two forms. The multikey of a `did:key`
/// id is not decoded.
impl FromStr for KeyId {
    type Err = KeyIdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if let Some(rest) = text.strip_prefix(DID_KEY_PREFIX) {
            let (multikey, fragment) = rest.split_once('#').ok_or(KeyIdError::MissingFragment)?;
            if multikey != fragment {
                return Err(KeyIdError::DidKeyFragmentMismatch);
            }
            return Ok(Self::DidKey(multikey.to_string()));
        }
        Ok(Self::Method(VerificationMethodId::from_str(text)?))
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DidKey(multikey) => write!(f, "{DID_KEY_PREFIX}{multikey}#{multikey}"),
            Self::Method(method_id) => write!(f, "{method_id}"),
        }
    }
}

impl FromStr for VerificationMethodId {
    type Err = KeyIdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (did, fragment) = text.split_once('#').ok_or(KeyIdError::MissingFragment)?;
        Ok(Self {
            did: DID::from_str(did).map_err(KeyIdError::Did)?,
            fragment: fragment.to_string(),
        })
    }
}

impl fmt::Display for VerificationMethodId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}", self.did, self.fragment)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_key_round_trips() {
        let text = "did:key:z6MkTest#z6MkTest";
        let key_id = KeyId::from_str(text).unwrap();
        assert_eq!(key_id, KeyId::DidKey("z6MkTest".into()));
        assert_eq!(key_id.to_string(), text);
    }

    #[test]
    fn method_key_id_round_trips() {
        let text = "did:webvh:QmScidxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com:path#assert-key-01";
        let key_id = KeyId::from_str(text).unwrap();
        let KeyId::Method(method_id) = &key_id else {
            panic!("expected a method key id");
        };
        assert_eq!(
            method_id.did.to_string(),
            "did:webvh:QmScidxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com:path"
        );
        assert_eq!(method_id.fragment, "assert-key-01");
        assert_eq!(key_id.to_string(), text);
    }

    #[test]
    fn malformed_key_ids_are_rejected() {
        assert_eq!(
            KeyId::from_str("did:webvh:QmScidxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com"),
            Err(KeyIdError::MissingFragment)
        );
        assert_eq!(
            KeyId::from_str("did:key:z6MkA#z6MkB"),
            Err(KeyIdError::DidKeyFragmentMismatch)
        );
        assert_eq!(
            KeyId::from_str("did:example:123#key-1"),
            Err(KeyIdError::Did(DIDError::MissingPrefix))
        );
    }
}
