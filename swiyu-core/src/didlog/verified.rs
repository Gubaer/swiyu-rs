use std::fmt;

use super::{DIDLog, DIDLogEntry};
use crate::did::DID;
use crate::diddoc::{DIDDoc, DIDDocError, VerificationRelationship};
use crate::jws::{ALG_ES256, JwsVerifyError, VerifyingKey};
use crate::key_id::VerificationMethodId;

/// A DID log that was verified for a DID. It has at least one entry.
///
/// The only ways to get one are [`DIDLog::verify`] and [`create`][Self::create]. To change the DID,
/// call [`rotate_keys`][Self::rotate_keys] or [`deactivate`][Self::deactivate]. To get the text of
/// the `did.jsonl` file, convert the log to a string.
///
/// See the [module][super] for examples.
#[derive(Debug, Clone)]
#[expect(clippy::upper_case_acronyms, reason = "DID is written in capitals")]
pub struct VerifiedDIDLog {
    did: DID,
    log: DIDLog,
}

/// The reason why a verified log has no DID document to use, see [`VerifiedDIDLog::did_doc`].
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DocumentError {
    /// The DID given as value is deactivated.
    #[error("DID '{0}' is deactivated; its keys are no longer valid")]
    Deactivated(String),
    /// The newest entry does not contain a valid DID document.
    #[error("{0}")]
    Malformed(#[source] DIDDocError),
}

/// The reason why a signature is not one of the expected issuer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IssuerSignatureError {
    /// The key that signed belongs to another DID than the one of the issuer.
    #[error("kid's DID '{actual}' does not match expected issuer '{expected}'")]
    IssuerMismatch {
        /// The DID of the issuer.
        expected: String,
        /// The DID in the `kid`.
        actual: String,
    },
    /// The issuer has no DID document to take the key from.
    #[error("{0}")]
    Document(#[from] DocumentError),
    /// The issuer does not declare the key with the id given as value for signing statements.
    #[error("no verification method with id '{0}' in assertionMethod")]
    KeyNotFound(String),
    /// The issuer declares the key, but it is not valid.
    #[error("cannot read the key of verification method '{kid}': {source}")]
    InvalidKey {
        /// The id of the key.
        kid: String,
        /// The underlying error.
        #[source]
        source: JwsVerifyError,
    },
    /// The key is not a P-256 key but one for the algorithm given as value.
    #[error("expected ES256 key, got {0}")]
    UnsupportedKey(&'static str),
    /// The signature is not 64 bytes long.
    #[error("signature bytes are not a valid ES256 signature")]
    MalformedSignature,
    /// The signature was not made with the key, or the signed content was changed.
    #[error("signature does not verify")]
    SignatureMismatch,
}

impl VerifiedDIDLog {
    // Only for a log that was verified for `did`.
    pub(super) fn new(did: DID, log: DIDLog) -> Self {
        Self { did, log }
    }

    /// The DID the log was verified for.
    pub fn did(&self) -> &DID {
        &self.did
    }

    /// The entries, from the first to the newest.
    pub fn entries(&self) -> &[DIDLogEntry] {
        self.log.entries()
    }

    /// The newest entry.
    pub fn latest_entry(&self) -> &DIDLogEntry {
        self.entries()
            .last()
            .expect("an empty log does not pass the verification")
    }

    /// Whether the DID is deactivated. Its keys must no longer be trusted then.
    pub fn is_deactivated(&self) -> bool {
        self.latest_entry().is_deactivation()
    }

    /// The current DID document, whose keys may be used.
    ///
    /// The document of a deactivated DID may still list keys, so it is an error. If you need it
    /// anyway, e.g. to show it, use [`DIDLogEntry::state`] of the [latest
    /// entry][Self::latest_entry].
    ///
    /// # Errors
    ///
    /// Returns [`DocumentError::Deactivated`] if the DID is deactivated, and
    /// [`DocumentError::Malformed`] if the newest entry does not contain a valid DID document.
    pub fn did_doc(&self) -> Result<DIDDoc, DocumentError> {
        if self.is_deactivated() {
            return Err(DocumentError::Deactivated(self.did.to_string()));
        }
        DIDDoc::try_from(self.latest_entry().state()).map_err(DocumentError::Malformed)
    }

    /// The multikeys of the keys that may sign the next entry, unless [key
    /// pre-rotation][Self::next_key_hashes] is active. Empty for a deactivated DID.
    pub fn update_keys(&self) -> &[String] {
        // An entry without `updateKeys` keeps the keys of the previous one.
        for entry in self.entries().iter().rev() {
            if let Some(keys) = entry.parameters().update_keys() {
                return keys;
            }
        }
        &[]
    }

    /// The hashes of the keys of which one has to sign the next entry, see
    /// [`derive_key_hash`][super::scid::derive_key_hash]. Not empty means that key pre-rotation is
    /// active.
    pub fn next_key_hashes(&self) -> &[String] {
        for entry in self.entries().iter().rev() {
            if let Some(hashes) = entry.parameters().next_key_hashes() {
                return hashes;
            }
        }
        &[]
    }

    // Verifies an ES256 signature that this DID made as issuer of a statement or a status list.
    pub(crate) fn verify_signature(
        &self,
        kid: &VerificationMethodId,
        signing_input: &str,
        signature: &[u8],
    ) -> Result<(), IssuerSignatureError> {
        if kid.did != self.did {
            return Err(IssuerSignatureError::IssuerMismatch {
                expected: self.did.to_string(),
                actual: kid.did.to_string(),
            });
        }
        let document = self.did_doc()?;
        let kid = kid.to_string();
        let method = document
            .method_for(VerificationRelationship::AssertionMethod, &kid)
            .ok_or_else(|| IssuerSignatureError::KeyNotFound(kid.clone()))?;
        let key = VerifyingKey::try_from(method)
            .map_err(|source| IssuerSignatureError::InvalidKey { kid, source })?;
        if key.alg() != ALG_ES256 {
            return Err(IssuerSignatureError::UnsupportedKey(key.alg()));
        }
        key.verify(signing_input.as_bytes(), signature)
            .map_err(|error| match error {
                JwsVerifyError::InvalidSignatureLength { .. } => {
                    IssuerSignatureError::MalformedSignature
                }
                _ => IssuerSignatureError::SignatureMismatch,
            })
    }
}

/// Writes the log as JSON Lines, the content of a `did.jsonl` file.
///
/// The entries of a received log are written with the same content, but not always with the same
/// whitespace and order of fields. This doesn't affect whether the log is valid.
impl fmt::Display for VerifiedDIDLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for entry in self.entries() {
            writeln!(f, "{entry}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use serde_json::{Value, json};

    use super::*;
    use crate::didlog::KeyRotation;
    use crate::test_support::{ed25519_key, issuer, p256_key, p256_public_key};
    use p256::ecdsa::Signature;
    use p256::ecdsa::signature::Signer;

    // Not really verified, so that the tests can use entries no tool would write.
    fn log_of(parameters: &[Value], state: &Value) -> VerifiedDIDLog {
        let mut entries = Vec::new();
        for (index, parameters) in parameters.iter().enumerate() {
            let entry = json!({
                "versionId": format!("{}-QmHash", index + 1),
                "versionTime": "2026-01-01T00:00:00Z",
                "parameters": parameters,
                "state": state,
                "proof": []
            });
            entries.push(DIDLogEntry::try_from(&entry).unwrap());
        }
        VerifiedDIDLog::new(issuer().did().clone(), DIDLog::new(entries))
    }

    #[test]
    fn update_keys_carry_forward_from_the_last_entry_that_sets_them() {
        let parameters = [
            json!({"updateKeys": ["z1"]}),
            json!({"updateKeys": ["z2"]}),
            json!({}),
        ];
        assert_eq!(log_of(&parameters, &json!({})).update_keys(), ["z2"]);
    }

    #[test]
    fn next_key_hashes_carry_forward_until_an_entry_replaces_them() {
        let mut parameters = vec![json!({"nextKeyHashes": ["QmHash"]}), json!({})];
        let log = log_of(&parameters, &json!({}));
        assert_eq!(log.next_key_hashes(), ["QmHash"]);

        parameters.push(json!({"nextKeyHashes": []}));
        let log = log_of(&parameters, &json!({}));
        assert!(log.next_key_hashes().is_empty());
    }

    #[test]
    fn did_doc_is_the_newest_document() {
        let mut log = issuer();
        let rotation = KeyRotation {
            assertion_key: Some(p256_public_key(3)),
            ..Default::default()
        };
        log.rotate_keys(rotation, &ed25519_key(7)).unwrap();

        let document = log.did_doc().unwrap();
        assert_eq!(document.id(), log.did().to_string());
        let key_id = format!("{}#assert-key-02", log.did());
        assert!(document.verification_method_by_id(&key_id).is_some());
    }

    #[test]
    fn deactivated_did_has_no_usable_document_even_if_it_lists_keys() {
        let issuer = issuer();
        let state = issuer.latest_entry().state();
        assert!(log_of(&[json!({})], state).did_doc().is_ok());

        let log = log_of(&[json!({ "deactivated": true })], state);
        assert_eq!(
            log.did_doc(),
            Err(DocumentError::Deactivated(issuer.did().to_string()))
        );
        let kid = format!("{}#assert-key-01", issuer.did()).parse().unwrap();
        assert!(matches!(
            log.verify_signature(&kid, "text", &[0; 64]),
            Err(IssuerSignatureError::Document(DocumentError::Deactivated(
                _
            )))
        ));
    }

    #[test]
    fn only_the_assertion_key_signs_for_the_issuer() {
        let issuer = issuer();
        let sign = |seed| -> Vec<u8> {
            let signature: Signature = p256_key(seed).sign(b"text");
            signature.to_bytes().to_vec()
        };
        let kid = |fragment: &str| format!("{}#{fragment}", issuer.did()).parse().unwrap();

        issuer
            .verify_signature(&kid("assert-key-01"), "text", &sign(2))
            .unwrap();
        assert!(matches!(
            issuer.verify_signature(&kid("auth-key-01"), "text", &sign(1)),
            Err(IssuerSignatureError::KeyNotFound(_))
        ));
        assert!(matches!(
            issuer.verify_signature(&kid("assert-key-02"), "text", &sign(2)),
            Err(IssuerSignatureError::KeyNotFound(_))
        ));
        assert!(matches!(
            issuer.verify_signature(&kid("assert-key-01"), "text", &sign(1)),
            Err(IssuerSignatureError::SignatureMismatch)
        ));
        assert!(matches!(
            issuer.verify_signature(&kid("assert-key-01"), "text", b"short"),
            Err(IssuerSignatureError::MalformedSignature)
        ));
        let foreign_kid =
            "did:webvh:Qmotherxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com#assert-key-01"
                .parse()
                .unwrap();
        assert!(matches!(
            issuer.verify_signature(&foreign_kid, "text", &sign(2)),
            Err(IssuerSignatureError::IssuerMismatch { .. })
        ));
    }

    #[test]
    fn text_of_a_log_can_be_parsed_and_verified_again() {
        let mut log = issuer();
        log.deactivate(&ed25519_key(7)).unwrap();
        let text = log.to_string();
        assert_eq!(text.lines().count(), 2);
        let parsed = DIDLog::from_str(&text).unwrap().verify(log.did()).unwrap();
        assert_eq!(parsed.to_string(), text);
    }
}
