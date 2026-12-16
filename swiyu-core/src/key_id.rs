use std::error::Error;
use std::fmt;
use std::str::FromStr;

use crate::did::{DID, DIDError};

const DID_KEY_PREFIX: &str = "did:key:";

/// A key id (JWS `kid`, Data Integrity `verificationMethod`) in one of the
/// two forms this codebase uses.
#[derive(Debug, Clone, PartialEq)]
pub enum KeyId {
    /// `did:key:<multikey>#<multikey>`: an Ed25519 key that names itself.
    /// Used for the authorized (update) key, which is not part of the DID
    /// document.
    DidKey(String),
    /// `<DID>#<fragment>`: a verification method of a `did:webvh` DID
    /// document.
    Method { did: DID, fragment: String },
}

#[derive(Debug, PartialEq)]
pub enum KeyIdError {
    MissingFragment,
    DidKeyFragmentMismatch,
    Did(DIDError),
}

impl fmt::Display for KeyIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingFragment => write!(f, "key id has no '#' fragment"),
            Self::DidKeyFragmentMismatch => {
                write!(f, "did:key key id must have the form did:key:<mk>#<mk>")
            }
            Self::Did(source) => write!(f, "key id does not start with a valid DID: {source}"),
        }
    }
}

impl Error for KeyIdError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Did(source) => Some(source),
            _ => None,
        }
    }
}

impl FromStr for KeyId {
    type Err = KeyIdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (did, fragment) = text.split_once('#').ok_or(KeyIdError::MissingFragment)?;
        if let Some(multikey) = did.strip_prefix(DID_KEY_PREFIX) {
            if multikey != fragment {
                return Err(KeyIdError::DidKeyFragmentMismatch);
            }
            return Ok(Self::DidKey(multikey.to_string()));
        }
        let did = DID::from_str(did).map_err(KeyIdError::Did)?;
        Ok(Self::Method {
            did,
            fragment: fragment.to_string(),
        })
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DidKey(multikey) => write!(f, "{DID_KEY_PREFIX}{multikey}#{multikey}"),
            Self::Method { did, fragment } => write!(f, "{did}#{fragment}"),
        }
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
        let text = "did:webvh:QmScid:example.com:path#assert-key-01";
        let key_id = KeyId::from_str(text).unwrap();
        let KeyId::Method { did, fragment } = &key_id else {
            panic!("expected a method key id");
        };
        assert_eq!(did.to_string(), "did:webvh:QmScid:example.com:path");
        assert_eq!(fragment, "assert-key-01");
        assert_eq!(key_id.to_string(), text);
    }

    #[test]
    fn malformed_key_ids_are_rejected() {
        assert_eq!(
            KeyId::from_str("did:webvh:QmScid:example.com"),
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
