//! Data Integrity proofs for DID-log entries.
//!
//! Currently supports the eddsa-jcs-2022 cryptosuite from W3C
//! VC Data Integrity EdDSA Cryptosuites, used by did:webvh 1.0. The
//! module exposes typed wrappers around the
//! JSON shape so write-side code (issuer, swiyu-cli) constructs proofs
//! through one path and read-side code (verifier) destructures them
//! consistently.

use ed25519_dalek::{Signer, SigningKey};
use multihash_codetable::{Code, MultihashDigest};
use serde_json::{Map, Value, json};
use std::error::Error;
use std::fmt;
use std::str::FromStr;

use crate::multibase::{MultibaseError, decode_base58btc, encode_base58btc};

const PROOF_TYPE: &str = "DataIntegrityProof";

#[derive(Debug)]
pub enum ProofError {
    UnknownCryptosuite(String),
    UnknownProofPurpose(String),
    MissingField(&'static str),
    InvalidField {
        field: &'static str,
        message: String,
    },
    InvalidProofValue(MultibaseError),
}

impl fmt::Display for ProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownCryptosuite(s) => write!(f, "unknown cryptosuite: {s}"),
            Self::UnknownProofPurpose(s) => write!(f, "unknown proof purpose: {s}"),
            Self::MissingField(field) => write!(f, "missing field: {field}"),
            Self::InvalidField { field, message } => {
                write!(f, "invalid field '{field}': {message}")
            }
            Self::InvalidProofValue(source) => write!(f, "invalid proofValue: {source}"),
        }
    }
}

impl Error for ProofError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidProofValue(source) => Some(source),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cryptosuite {
    /// `eddsa-jcs-2022` from the W3C VC Data Integrity EdDSA
    /// Cryptosuites spec. Signs the 64-byte concatenation
    /// `SHA-256(JCS(proof_config)) || SHA-256(JCS(document))` with
    /// plain Ed25519 (not Ed25519ph). Used by `did:webvh` 1.0.
    EddsaJcs2022,
}

impl fmt::Display for Cryptosuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EddsaJcs2022 => f.write_str("eddsa-jcs-2022"),
        }
    }
}

impl FromStr for Cryptosuite {
    type Err = ProofError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "eddsa-jcs-2022" => Ok(Self::EddsaJcs2022),
            other => Err(ProofError::UnknownCryptosuite(other.into())),
        }
    }
}

/// The role the proof key plays for the document being signed.
/// Mapped to the `proofPurpose` field of the proof and constrained
/// to the purpose used by did:webvh log entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProofPurpose {
    /// `assertionMethod`. Used by `did:webvh` 1.0 log entries.
    AssertionMethod,
}

impl fmt::Display for ProofPurpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AssertionMethod => f.write_str("assertionMethod"),
        }
    }
}

impl FromStr for ProofPurpose {
    type Err = ProofError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "assertionMethod" => Ok(Self::AssertionMethod),
            other => Err(ProofError::UnknownProofPurpose(other.into())),
        }
    }
}

/// The "proof options" portion of a Data Integrity proof — every
/// field of the final proof except `proofValue`. The cryptosuite-
/// specific signing input is computed from this plus the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofConfig {
    pub cryptosuite: Cryptosuite,
    pub verification_method: String,
    pub proof_purpose: ProofPurpose,
    pub created: String,
}

impl ProofConfig {
    /// Returns the bytes the cryptosuite specifies as the input to
    /// the signing operation. For eddsa-jcs-2022 these are 64 bytes:
    /// SHA-256(JCS(self)) || SHA-256(JCS(document)).
    pub fn signing_input(&self, document: &Value) -> Vec<u8> {
        match self.cryptosuite {
            Cryptosuite::EddsaJcs2022 => {
                eddsa_jcs_2022_hash(document, &Value::from(self.clone())).to_vec()
            }
        }
    }
}

impl From<ProofConfig> for Value {
    fn from(config: ProofConfig) -> Self {
        json!({
            "type": PROOF_TYPE,
            "cryptosuite": config.cryptosuite.to_string(),
            "verificationMethod": config.verification_method,
            "proofPurpose": config.proof_purpose.to_string(),
            "created": config.created,
        })
    }
}

/// A complete Data Integrity proof: the config plus the multibase-z
/// signature in `proof_value`. This is the shape that gets serialised
/// into a DID-log entry's proof slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataIntegrityProof {
    pub config: ProofConfig,
    pub proof_value: String,
}

impl DataIntegrityProof {
    /// Signs `document` under `config` with `signer` and returns the
    /// assembled proof.
    ///
    /// The signing input is determined by the cryptosuite via
    /// [`ProofConfig::signing_input`]; for `eddsa-jcs-2022` that's the
    /// 64-byte `SHA-256(JCS(config)) || SHA-256(JCS(document))`.
    pub fn sign(signer: &SigningKey, document: &Value, config: ProofConfig) -> Self {
        let hash_data = config.signing_input(document);
        let signature = signer.sign(&hash_data);
        Self::from_signature(config, &signature.to_bytes())
    }

    /// Wraps a raw signature (64 bytes for eddsa-jcs-2022) in the
    /// multibase-z encoding the cryptosuite specifies, and returns
    /// the assembled proof.
    pub fn from_signature(config: ProofConfig, signature: &[u8]) -> Self {
        let proof_value = encode_base58btc(signature);
        Self {
            config,
            proof_value,
        }
    }

    /// Decodes `proof_value` from multibase-z (the `z` prefix marks
    /// bs58btc) into the raw signature bytes.
    pub fn decode_signature(&self) -> Result<Vec<u8>, ProofError> {
        decode_base58btc(&self.proof_value).map_err(ProofError::InvalidProofValue)
    }
}

impl From<DataIntegrityProof> for Value {
    fn from(proof: DataIntegrityProof) -> Self {
        let DataIntegrityProof {
            config,
            proof_value,
        } = proof;
        let mut obj = match Value::from(config) {
            Value::Object(m) => m,
            _ => unreachable!("ProofConfig serialises to a JSON object"),
        };
        obj.insert("proofValue".into(), Value::String(proof_value));
        Value::Object(obj)
    }
}

impl TryFrom<&Value> for DataIntegrityProof {
    type Error = ProofError;

    fn try_from(value: &Value) -> Result<Self, Self::Error> {
        let obj = value.as_object().ok_or_else(|| ProofError::InvalidField {
            field: "<proof>",
            message: "proof is not a JSON object".into(),
        })?;

        let proof_type = string_field(obj, "type")?;
        if proof_type != PROOF_TYPE {
            return Err(ProofError::InvalidField {
                field: "type",
                message: format!("expected '{PROOF_TYPE}', got '{proof_type}'"),
            });
        }

        let cryptosuite = Cryptosuite::from_str(&string_field(obj, "cryptosuite")?)?;
        let verification_method = string_field(obj, "verificationMethod")?;
        let proof_purpose = ProofPurpose::from_str(&string_field(obj, "proofPurpose")?)?;
        let created = string_field(obj, "created")?;
        let proof_value = string_field(obj, "proofValue")?;

        Ok(Self {
            config: ProofConfig {
                cryptosuite,
                verification_method,
                proof_purpose,
                created,
            },
            proof_value,
        })
    }
}

fn string_field(obj: &Map<String, Value>, field: &'static str) -> Result<String, ProofError> {
    obj.get(field)
        .ok_or(ProofError::MissingField(field))?
        .as_str()
        .ok_or_else(|| ProofError::InvalidField {
            field,
            message: "must be a string".into(),
        })
        .map(String::from)
}

/// Computes the hash input for an `eddsa-jcs-2022` data integrity proof.
///
/// Returns 64 bytes: SHA-256 of the JCS-canonicalised `proof_config` (the proof options without
/// `proofValue`) followed by SHA-256 of the JCS-canonicalised `document` (the entry without the
/// `proof` field). The caller signs this value with the authorised Ed25519 key.
///
/// Follows the hashing algorithm defined in the
/// [VC Data Integrity EdDSA Cryptosuites](https://www.w3.org/TR/vc-di-eddsa/) specification.
pub fn eddsa_jcs_2022_hash(document: &Value, proof_config: &Value) -> [u8; 64] {
    let proof_bytes = serde_jcs::to_vec(proof_config).expect("proof config is serialisable");
    let doc_bytes = serde_jcs::to_vec(document).expect("document is serialisable");
    let proof_hash = Code::Sha2_256.digest(&proof_bytes);
    let doc_hash = Code::Sha2_256.digest(&doc_bytes);
    let mut result = [0u8; 64];
    result[..32].copy_from_slice(proof_hash.digest());
    result[32..].copy_from_slice(doc_hash.digest());
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_config() -> ProofConfig {
        ProofConfig {
            cryptosuite: Cryptosuite::EddsaJcs2022,
            verification_method: "did:key:z6Mk-abc#z6Mk-abc".into(),
            proof_purpose: ProofPurpose::AssertionMethod,
            created: "2026-05-04T12:00:00Z".into(),
        }
    }

    #[test]
    fn cryptosuite_round_trips() {
        assert_eq!(
            Cryptosuite::from_str("eddsa-jcs-2022").unwrap(),
            Cryptosuite::EddsaJcs2022
        );
        assert_eq!(Cryptosuite::EddsaJcs2022.to_string(), "eddsa-jcs-2022");
    }

    #[test]
    fn cryptosuite_parse_rejects_unknown() {
        assert!(Cryptosuite::from_str("eddsa-rdfc-2022").is_err());
    }

    #[test]
    fn proof_purpose_round_trips() {
        let purpose = ProofPurpose::AssertionMethod;
        assert_eq!(
            ProofPurpose::from_str(&purpose.to_string()).unwrap(),
            purpose
        );
    }

    #[test]
    fn proof_purpose_parse_rejects_unknown() {
        assert!(ProofPurpose::from_str("capabilityInvocation").is_err());
        assert!(ProofPurpose::from_str("authentication").is_err());
    }

    #[test]
    fn proof_config_to_value_includes_type_and_all_fields() {
        let value = Value::from(fixture_config());
        assert_eq!(value["type"], "DataIntegrityProof");
        assert_eq!(value["cryptosuite"], "eddsa-jcs-2022");
        assert_eq!(value["verificationMethod"], "did:key:z6Mk-abc#z6Mk-abc");
        assert_eq!(value["proofPurpose"], "assertionMethod");
        assert_eq!(value["created"], "2026-05-04T12:00:00Z");
    }

    #[test]
    fn signing_input_for_eddsa_jcs_2022_is_64_bytes() {
        let document = json!({"id": "did:webvh:abc:example.com"});
        let input = fixture_config().signing_input(&document);
        assert_eq!(input.len(), 64);
    }

    #[test]
    fn signing_input_is_deterministic() {
        let document = json!({"a": 1, "b": 2});
        let a = fixture_config().signing_input(&document);
        let b = fixture_config().signing_input(&document);
        assert_eq!(a, b);
    }

    #[test]
    fn sign_produces_proof_that_self_verifies() {
        use ed25519_dalek::Verifier;
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let document = json!({"id": "did:webvh:abc:example.com"});

        let proof = DataIntegrityProof::sign(&signer, &document, fixture_config());

        let signature = proof.decode_signature().unwrap();
        let signature_arr: [u8; 64] = signature.try_into().unwrap();
        let hash_data = proof.config.signing_input(&document);
        signer
            .verifying_key()
            .verify(
                &hash_data,
                &ed25519_dalek::Signature::from_bytes(&signature_arr),
            )
            .unwrap();
    }

    #[test]
    fn data_integrity_proof_value_round_trips() {
        let signature = [0x42_u8; 64];
        let proof = DataIntegrityProof::from_signature(fixture_config(), &signature);

        let value = Value::from(proof.clone());
        assert_eq!(value["type"], "DataIntegrityProof");
        assert!(value["proofValue"].as_str().unwrap().starts_with('z'));

        let parsed = DataIntegrityProof::try_from(&value).unwrap();
        assert_eq!(parsed, proof);
    }

    #[test]
    fn decode_signature_recovers_raw_bytes() {
        let signature = (0..64_u8).collect::<Vec<u8>>();
        let proof = DataIntegrityProof::from_signature(fixture_config(), &signature);
        assert_eq!(proof.decode_signature().unwrap(), signature);
    }

    #[test]
    fn try_from_value_rejects_wrong_type() {
        let mut value = Value::from(DataIntegrityProof::from_signature(
            fixture_config(),
            &[0; 64],
        ));
        value["type"] = json!("VerifiableCredential");
        let err = DataIntegrityProof::try_from(&value).unwrap_err();
        assert!(matches!(
            err,
            ProofError::InvalidField { field: "type", .. }
        ));
    }

    #[test]
    fn try_from_value_rejects_missing_proof_value() {
        let mut value = Value::from(DataIntegrityProof::from_signature(
            fixture_config(),
            &[0; 64],
        ));
        value.as_object_mut().unwrap().remove("proofValue");
        let err = DataIntegrityProof::try_from(&value).unwrap_err();
        assert!(matches!(err, ProofError::MissingField("proofValue")));
    }

    #[test]
    fn try_from_value_rejects_unknown_cryptosuite() {
        let mut value = Value::from(DataIntegrityProof::from_signature(
            fixture_config(),
            &[0; 64],
        ));
        value["cryptosuite"] = json!("eddsa-rdfc-2022");
        let err = DataIntegrityProof::try_from(&value).unwrap_err();
        assert!(matches!(err, ProofError::UnknownCryptosuite(_)));
    }

    #[test]
    fn decode_signature_rejects_missing_z_prefix() {
        let proof = DataIntegrityProof {
            config: fixture_config(),
            proof_value: "abcdef".into(),
        };
        assert!(matches!(
            proof.decode_signature(),
            Err(ProofError::InvalidProofValue(_))
        ));
    }

    #[test]
    fn eddsa_jcs_2022_hash_structure() {
        let doc = json!({"id": "did:example:123", "b": 2, "a": 1});
        let proof_config = json!({"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022"});

        let result = eddsa_jcs_2022_hash(&doc, &proof_config);

        let expected_proof_hash = Code::Sha2_256
            .digest(&serde_jcs::to_vec(&proof_config).unwrap())
            .digest()
            .to_vec();
        let expected_doc_hash = Code::Sha2_256
            .digest(&serde_jcs::to_vec(&doc).unwrap())
            .digest()
            .to_vec();

        assert_eq!(&result[..32], expected_proof_hash.as_slice());
        assert_eq!(&result[32..], expected_doc_hash.as_slice());
    }

    #[test]
    fn eddsa_jcs_2022_hash_is_key_order_independent() {
        let doc_a = json!({"b": 2, "a": 1});
        let doc_b = json!({"a": 1, "b": 2});
        let proof_config = json!({"type": "DataIntegrityProof"});

        assert_eq!(
            eddsa_jcs_2022_hash(&doc_a, &proof_config),
            eddsa_jcs_2022_hash(&doc_b, &proof_config),
        );
    }
}
