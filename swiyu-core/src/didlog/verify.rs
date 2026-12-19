//! Verifies a DID log against the chain integrity rules of did:webvh 1.0.
//!
//! For every fetched DID log this module:
//! - re-derives the SCID from the genesis entry's preliminary form and matches
//!   it against the SCID encoded in the DID,
//! - re-derives the entryHash for every entry and matches it against the
//!   versionId,
//! - verifies each entry's `eddsa-jcs-2022` proof signature using the
//!   authorized keys in `parameters.updateKeys` (carried forward from the
//!   previous entry unless rotated).
//!
//! The entry hash is computed over the entry object without its proof; the
//! proof signs the whole entry without its proof.

use std::str::FromStr;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::Value;

use crate::did::{DID, SCID_PLACEHOLDER};
use crate::diddoc::DIDDocError;
use crate::diddoc::public_keys::PublicKeyMultibase;
use crate::didlog::entry_edits::{replace_in_strings, set_version_id, strip_proof_slot};
use crate::didlog::scid::{derive_entry_hash, derive_scid};
use crate::didlog::{DIDLog, DIDLogEntry};
use crate::key_id::KeyId;
use crate::multibase::decode_base58btc;
use crate::proof::{self, Cryptosuite, ProofError, eddsa_jcs_2022_hash};

#[derive(Debug, thiserror::Error)]
pub enum DIDLogVerifyError {
    #[error("DID log is empty")]
    Empty,
    #[error("DID '{did}' has no SCID — cannot verify a did:webvh log against it")]
    DidWithoutScid { did: String },
    #[error("genesis SCID mismatch: derived '{derived}', DID claims '{claimed}'")]
    ScidMismatch { derived: String, claimed: String },
    #[error("entry {entry}: DID document id is '{actual}', expected '{expected}'")]
    DidIdentifierMismatch {
        entry: usize,
        expected: String,
        actual: String,
    },
    #[error(
        "entry {entry}: versionId '{actual}' does not have the expected '{expected_seq}-' sequence prefix"
    )]
    VersionIdSequenceMismatch {
        entry: usize,
        expected_seq: u32,
        actual: String,
    },
    #[error(
        "entry {entry}: entryHash mismatch — versionId claims '{claimed}', recomputed '{derived}'"
    )]
    EntryHashMismatch {
        entry: usize,
        claimed: String,
        derived: String,
    },
    #[error("genesis entry must announce parameters.updateKeys")]
    MissingGenesisUpdateKeys,
    #[error("entry {0}: no data integrity proof")]
    MissingProof(usize),
    #[error("entry {entry}: malformed proof: {message}")]
    MalformedProof { entry: usize, message: String },
    #[error("entry {entry}: malformed proof: {source}")]
    InvalidProof {
        entry: usize,
        #[source]
        source: ProofError,
    },
    #[error("entry {entry}: malformed proof key: {source}")]
    InvalidProofKey {
        entry: usize,
        #[source]
        source: DIDDocError,
    },
    #[error(
        "entry {entry}: proof verificationMethod '{verification_method}' references key '{multikey}', which is not in the authorized updateKeys"
    )]
    ProofKeyNotAuthorized {
        entry: usize,
        verification_method: String,
        multikey: String,
    },
    #[error("entry {0}: proof signature is invalid")]
    SignatureInvalid(usize),
    #[error("entry {entry}: malformed: {message}")]
    MalformedEntry { entry: usize, message: String },
}

impl DIDLog {
    /// Verifies a did:webvh 1.0 log against the chain integrity rules of the
    /// spec.
    ///
    /// Walks the log start-to-end, re-deriving the genesis SCID from the
    /// preliminary form, the `entryHash` for every entry, and verifying every
    /// entry's `eddsa-jcs-2022` proof signature against the authorized keys in
    /// `parameters.updateKeys` (carried forward across entries unless rotated).
    /// Stops at the first failure.
    ///
    /// # Errors
    ///
    /// Returns a [`DIDLogVerifyError`] on the first rejection. Notable cases:
    /// [`ScidMismatch`] for a wrong-DID or tampered genesis, [`EntryHashMismatch`]
    /// for a tampered entry body, [`SignatureInvalid`] for a forged proof, and
    /// [`ProofKeyNotAuthorized`] if a proof was signed by a key not in the
    /// carry-forward `parameters.updateKeys`.
    ///
    /// [`ScidMismatch`]: DIDLogVerifyError::ScidMismatch
    /// [`EntryHashMismatch`]: DIDLogVerifyError::EntryHashMismatch
    /// [`SignatureInvalid`]: DIDLogVerifyError::SignatureInvalid
    /// [`ProofKeyNotAuthorized`]: DIDLogVerifyError::ProofKeyNotAuthorized
    pub fn verify(&self, did: &DID) -> Result<(), DIDLogVerifyError> {
        use DIDLogVerifyError::*;

        let entries = self.entries();
        if entries.is_empty() {
            return Err(Empty);
        }

        let claimed_scid = did.scid().ok_or_else(|| DidWithoutScid {
            did: did.to_string(),
        })?;
        let expected_did = did.to_string();

        let mut effective_update_keys: Vec<String> = Vec::new();
        let mut prev_version_id: Option<String> = None;

        for (entry_index, entry) in entries.iter().enumerate() {
            let version_number = (entry_index as u32) + 1;

            // Determine which keys are authorized to sign THIS entry's proof.
            // Genesis: keys announced in entry 0. Subsequent: previous entry's
            // effective updateKeys (carried forward unless rotated).
            let auth_keys: &[String] = if entry_index == 0 {
                entry
                    .parameters()
                    .update_keys()
                    .ok_or(MissingGenesisUpdateKeys)?
            } else {
                &effective_update_keys
            };

            verify_entry(
                entry_index,
                version_number,
                entry,
                claimed_scid,
                &expected_did,
                prev_version_id.as_deref(),
                auth_keys,
            )?;

            if let Some(update_keys) = entry.parameters().update_keys() {
                effective_update_keys = update_keys.to_vec();
            }
            prev_version_id = Some(entry.version_id().to_string());
        }

        Ok(())
    }
}

fn verify_entry(
    entry_index: usize,
    version_number: u32,
    entry: &DIDLogEntry,
    claimed_scid: &str,
    expected_did: &str,
    prev_version_id: Option<&str>,
    auth_keys: &[String],
) -> Result<(), DIDLogVerifyError> {
    use DIDLogVerifyError::*;

    let actual_did = entry
        .did_doc()
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| MalformedEntry {
            entry: entry_index,
            message: "DID document id is missing or not a string".into(),
        })?;
    if actual_did != expected_did {
        return Err(DidIdentifierMismatch {
            entry: entry_index,
            expected: expected_did.to_string(),
            actual: actual_did.to_string(),
        });
    }

    let version_id = entry.version_id();
    let prefix = format!("{version_number}-");
    let actual_hash =
        version_id
            .strip_prefix(&prefix)
            .ok_or_else(|| VersionIdSequenceMismatch {
                entry: entry_index,
                expected_seq: version_number,
                actual: version_id.to_string(),
            })?;

    let previous_version_id = prev_version_id.unwrap_or(claimed_scid);
    let proof_document = entry_without_proof(entry);
    let mut hashing_entry_value = proof_document.clone();
    set_version_id(&mut hashing_entry_value, previous_version_id);

    let derived_hash = derive_entry_hash(&hashing_entry_value);
    if derived_hash != actual_hash {
        return Err(EntryHashMismatch {
            entry: entry_index,
            claimed: actual_hash.to_string(),
            derived: derived_hash,
        });
    }

    // Genesis only: re-derive SCID from the preliminary form.
    if entry_index == 0 {
        let mut preliminary_entry = hashing_entry_value;
        replace_in_strings(&mut preliminary_entry, claimed_scid, SCID_PLACEHOLDER);
        let derived_scid = derive_scid(&preliminary_entry);
        if derived_scid != claimed_scid {
            return Err(ScidMismatch {
                derived: derived_scid,
                claimed: claimed_scid.to_string(),
            });
        }
    }

    verify_proof(entry_index, entry, &proof_document, auth_keys)?;

    Ok(())
}

// The entry without its `proof` field: what the proof signs, and, with the
// previous `versionId`, what the entry hash is computed over.
fn entry_without_proof(entry: &DIDLogEntry) -> Value {
    let mut entry_json = Value::from(entry.clone());
    strip_proof_slot(&mut entry_json);
    entry_json
}

fn verify_proof(
    entry_index: usize,
    entry: &DIDLogEntry,
    document: &Value,
    auth_keys: &[String],
) -> Result<(), DIDLogVerifyError> {
    use DIDLogVerifyError::*;

    let proofs = entry.data_integrity_proofs();
    if proofs.is_empty() {
        return Err(MissingProof(entry_index));
    }
    let invalid_proof = |source| InvalidProof {
        entry: entry_index,
        source,
    };
    let proof = proofs[0].as_object().ok_or_else(|| MalformedProof {
        entry: entry_index,
        message: "proof is not a JSON object".into(),
    })?;
    // Other cryptosuites are signed over a different hash.
    let cryptosuite = proof::string_field(proof, "cryptosuite").map_err(invalid_proof)?;
    Cryptosuite::from_str(&cryptosuite).map_err(invalid_proof)?;

    let verification_method =
        proof::string_field(proof, "verificationMethod").map_err(invalid_proof)?;
    let Ok(KeyId::DidKey(multikey)) = KeyId::from_str(&verification_method) else {
        return Err(MalformedProof {
            entry: entry_index,
            message: format!("verificationMethod '{verification_method}' is not did:key:<mk>#<mk>"),
        });
    };

    if !auth_keys.contains(&multikey) {
        return Err(ProofKeyNotAuthorized {
            entry: entry_index,
            verification_method,
            multikey,
        });
    }

    let verifying_key = PublicKeyMultibase::from_str(&multikey)
        .and_then(|multibase| VerifyingKey::try_from(&multibase))
        .map_err(|source| InvalidProofKey {
            entry: entry_index,
            source,
        })?;

    let proof_value = proof::string_field(proof, "proofValue").map_err(invalid_proof)?;
    let signature_bytes = decode_base58btc(&proof_value)
        .map_err(|source| invalid_proof(ProofError::InvalidProofValue(source)))?;
    let signature = Signature::from_slice(&signature_bytes).map_err(|_| MalformedProof {
        entry: entry_index,
        message: format!(
            "proofValue must decode to 64 bytes, got {}",
            signature_bytes.len()
        ),
    })?;

    // The signature covers the proof as received, including fields this crate does not model
    // (e.g. `expires`), so the config must not be rebuilt from a typed proof.
    let mut proof_config = proof.clone();
    proof_config.remove("proofValue");
    let signing_input = eddsa_jcs_2022_hash(document, &Value::Object(proof_config));
    verifying_key
        .verify(&signing_input, &signature)
        .map_err(|_| SignatureInvalid(entry_index))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    use super::*;
    use crate::diddoc::public_keys::{P256PublicKey, ed25519_verifying_key_to_multikey};
    use crate::didlog::entry_edits::finish_genesis_entry;
    use crate::multibase::encode_base58btc;

    // A 2-entry log (genesis plus one rotation of all keys) created by
    // swiyu-cli and accepted by the SWIYU Sandbox (Public Beta). DID logs are
    // public by design.
    const VALID_LOG: &str = include_str!("../../tests/fixtures/valid_webvh_rotated_log.jsonl");
    const VALID_DID: &str = "did:webvh:QmNQGrcKEmYNMfW7ZtdTiGg75yEskBfb3kwh9NgKBGzFat:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:67851597-cc4a-499c-97f6-a9562f967e09";

    fn valid_did() -> DID {
        DID::from_str(VALID_DID).expect("fixture DID parses")
    }

    fn load_valid() -> DIDLog {
        DIDLog::from_str(VALID_LOG).expect("fixture log parses")
    }

    #[test]
    fn verifies_a_valid_log() {
        let log = load_valid();
        assert_eq!(log.entries().len(), 2);
        log.verify(&valid_did()).expect("valid log should verify");
    }

    #[test]
    fn empty_log_rejected() {
        let log = DIDLog::from_str("").unwrap();
        assert!(matches!(
            log.verify(&valid_did()),
            Err(DIDLogVerifyError::Empty)
        ));
    }

    #[test]
    fn wrong_did_rejected() {
        let log = load_valid();
        // Different SCID (single-character mutation in the SCID portion).
        let other = DID::from_str(&VALID_DID.replace("BGzFat", "BGzFaX")).unwrap();
        let err = log.verify(&other).unwrap_err();
        // The DID identifier in entry 0 doesn't match, which surfaces first.
        assert!(
            matches!(err, DIDLogVerifyError::DidIdentifierMismatch { .. }),
            "got {err:?}"
        );
    }

    // Flips one base58 character right after the 'z' of the proofValue of the
    // given entry (0-based line number).
    fn tamper_proof_value(line: usize) -> String {
        let mut lines: Vec<String> = VALID_LOG.lines().map(str::to_string).collect();
        let needle = "\"proofValue\":\"z";
        let pos = lines[line].find(needle).unwrap() + needle.len();
        let mut bytes = lines[line].clone().into_bytes();
        bytes[pos] = if bytes[pos] == b'A' { b'B' } else { b'A' };
        lines[line] = String::from_utf8(bytes).unwrap();
        lines.join("\n")
    }

    #[test]
    fn tampered_genesis_proof_signature_rejected() {
        let log = DIDLog::from_str(&tamper_proof_value(0)).expect("still parses");
        let err = log.verify(&valid_did()).unwrap_err();
        // The mutation invalidates the signature (or the base58 decoding); either
        // outcome is a reject.
        assert!(
            matches!(
                err,
                DIDLogVerifyError::SignatureInvalid(0)
                    | DIDLogVerifyError::MalformedProof { .. }
                    | DIDLogVerifyError::InvalidProof { .. }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn tampered_update_proof_signature_rejected() {
        let log = DIDLog::from_str(&tamper_proof_value(1)).expect("still parses");
        let err = log.verify(&valid_did()).unwrap_err();
        assert!(
            matches!(
                err,
                DIDLogVerifyError::SignatureInvalid(1)
                    | DIDLogVerifyError::MalformedProof { entry: 1, .. }
                    | DIDLogVerifyError::InvalidProof { entry: 1, .. }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn tampered_did_document_rejected() {
        // Changes a key id in the genesis DID document, which is part of the
        // genesis entry's hash and SCID input.
        let tampered = VALID_LOG.replacen("auth-key-01", "auth-key-09", 1);
        let log = DIDLog::from_str(&tampered).expect("tampered log still parses");
        let err = log.verify(&valid_did()).unwrap_err();
        assert!(
            matches!(
                err,
                DIDLogVerifyError::ScidMismatch { .. }
                    | DIDLogVerifyError::EntryHashMismatch { .. }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn proof_key_not_in_update_keys_rejected() {
        // Mutate the announced genesis updateKeys so that the actual proof
        // signer is no longer authorized. Because the entry's content changes,
        // the entryHash (and SCID) will also fail — the verifier surfaces
        // whichever check fires first.
        let mut text = VALID_LOG.to_string();
        let needle = "\"updateKeys\":[\"z";
        let pos = text.find(needle).unwrap() + needle.len();
        // SAFETY: the byte replaced is an ASCII base58 character and is
        // replaced with another ASCII character, so the text stays valid UTF-8.
        let bytes = unsafe { text.as_bytes_mut() };
        bytes[pos] = if bytes[pos] == b'A' { b'B' } else { b'A' };

        let log = DIDLog::from_str(&text).expect("tampered log still parses");
        assert!(log.verify(&valid_did()).is_err());
    }

    // A 1-entry log generated by DID Toolbox 2.3.0 and accepted by the SWIYU
    // Sandbox (Public Beta).
    const TOOLBOX_LOG: &str = include_str!("../../tests/fixtures/valid_webvh_log.jsonl");
    const TOOLBOX_DID: &str = "did:webvh:QmeRNdoyWo1JGLpEMBBog8w6ge9DwhifotUfyP9vGG2mV9:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:2b8e9049-1505-49a7-bcc1-a2bc73a987b8";

    fn toolbox_did() -> DID {
        DID::from_str(TOOLBOX_DID).expect("Toolbox fixture DID parses")
    }

    #[test]
    fn verifies_a_did_toolbox_log() {
        let log = DIDLog::from_str(TOOLBOX_LOG).expect("Toolbox fixture parses");
        log.verify(&toolbox_did())
            .expect("DID Toolbox log should verify");
    }

    #[test]
    fn tampered_toolbox_document_is_rejected() {
        let tampered = TOOLBOX_LOG.replace("auth-key-01", "auth-key-99");
        let log = DIDLog::from_str(&tampered).unwrap();
        assert!(matches!(
            log.verify(&toolbox_did()),
            Err(DIDLogVerifyError::EntryHashMismatch { .. })
        ));
    }

    #[test]
    fn tampered_toolbox_proof_is_rejected() {
        let mut entry: Value = serde_json::from_str(TOOLBOX_LOG.trim()).unwrap();
        entry["proof"][0]["created"] = Value::String("2026-11-01T12:34:33Z".into());
        let log = DIDLog::from_str(&entry.to_string()).unwrap();
        assert!(matches!(
            log.verify(&toolbox_did()),
            Err(DIDLogVerifyError::SignatureInvalid(0))
        ));
    }

    // A genesis entry whose proof has the Data Integrity fields another tool may write: the
    // optional `expires` is present, the optional `created` is not.
    fn genesis_entry_with_optional_proof_fields() -> (Value, DID) {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let multikey = ed25519_verifying_key_to_multikey(signing_key.verifying_key().as_bytes());
        let placeholder = DID::from_str("did:webvh:{SCID}:example.com").unwrap();
        let entry = DIDLogEntry::new_genesis(
            &multikey,
            &placeholder,
            &P256PublicKey {
                x: [1; 32],
                y: [2; 32],
            },
            &P256PublicKey {
                x: [3; 32],
                y: [4; 32],
            },
            "2026-05-04T09:00:00Z",
        );
        let (mut entry, scid) = finish_genesis_entry(entry, &signing_key);
        strip_proof_slot(&mut entry);

        let mut proof = json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "verificationMethod": format!("did:key:{multikey}#{multikey}"),
            "proofPurpose": "assertionMethod",
            "expires": "2030-01-01T00:00:00Z"
        });
        let signature = signing_key.sign(&eddsa_jcs_2022_hash(&entry, &proof));
        proof["proofValue"] = json!(encode_base58btc(&signature.to_bytes()));
        entry["proof"] = json!([proof]);
        (entry, placeholder.with_scid(scid))
    }

    #[test]
    fn verifies_a_proof_with_optional_fields() {
        let (entry, did) = genesis_entry_with_optional_proof_fields();
        let log = DIDLog::from_str(&entry.to_string()).unwrap();
        log.verify(&did)
            .expect("the signature covers the proof as received");
    }

    #[test]
    fn tampered_optional_proof_field_is_rejected() {
        let (mut entry, did) = genesis_entry_with_optional_proof_fields();
        entry["proof"][0]["expires"] = json!("2040-01-01T00:00:00Z");
        let log = DIDLog::from_str(&entry.to_string()).unwrap();
        assert!(matches!(
            log.verify(&did),
            Err(DIDLogVerifyError::SignatureInvalid(0))
        ));
    }

    #[test]
    fn toolbox_log_for_another_did_is_rejected() {
        let log = DIDLog::from_str(TOOLBOX_LOG).unwrap();
        let other = DID::from_str(&TOOLBOX_DID.replace("2b8e9049", "3b8e9049")).unwrap();
        assert!(log.verify(&other).is_err());
    }

    fn verify_genesis(entry: &Value, did: &DID) -> Result<(), DIDLogVerifyError> {
        DIDLog::from_str(&entry.to_string()).unwrap().verify(did)
    }

    // Verifies an otherwise valid genesis entry whose proof field `name` is set to `value`. The
    // proof is not part of the entry hash, so the verifier gets as far as checking the proof.
    fn verify_with_proof_field(name: &str, value: Value) -> DIDLogVerifyError {
        let (mut entry, did) = genesis_entry_with_optional_proof_fields();
        entry["proof"][0][name] = value;
        verify_genesis(&entry, &did).unwrap_err()
    }

    #[test]
    fn did_without_scid_is_rejected() {
        let did = DID::from_str("did:webvh::example.com").unwrap();
        assert!(matches!(
            load_valid().verify(&did),
            Err(DIDLogVerifyError::DidWithoutScid { .. })
        ));
    }

    #[test]
    fn genesis_without_update_keys_is_rejected() {
        let (mut entry, did) = genesis_entry_with_optional_proof_fields();
        entry["parameters"]
            .as_object_mut()
            .unwrap()
            .remove("updateKeys");
        assert!(matches!(
            verify_genesis(&entry, &did),
            Err(DIDLogVerifyError::MissingGenesisUpdateKeys)
        ));
    }

    #[test]
    fn document_without_id_is_rejected() {
        let (mut entry, did) = genesis_entry_with_optional_proof_fields();
        entry["state"].as_object_mut().unwrap().remove("id");
        assert!(matches!(
            verify_genesis(&entry, &did),
            Err(DIDLogVerifyError::MalformedEntry { entry: 0, .. })
        ));
    }

    #[test]
    fn log_with_a_missing_entry_is_rejected() {
        let genesis = VALID_LOG.lines().next().unwrap();
        let log = DIDLog::from_str(&format!("{genesis}\n{genesis}\n")).unwrap();
        assert!(matches!(
            log.verify(&valid_did()),
            Err(DIDLogVerifyError::VersionIdSequenceMismatch {
                entry: 1,
                expected_seq: 2,
                ..
            })
        ));
    }

    // An attacker can recompute the entry hash of a changed genesis entry, but then the SCID in
    // the DID no longer matches.
    #[test]
    fn changed_genesis_with_a_recomputed_entry_hash_is_rejected() {
        let (mut entry, did) = genesis_entry_with_optional_proof_fields();
        entry["versionTime"] = json!("2026-05-05T09:00:00Z");
        let mut hash_input = entry.clone();
        strip_proof_slot(&mut hash_input);
        set_version_id(&mut hash_input, did.scid().unwrap());
        let entry_hash = derive_entry_hash(&hash_input);
        set_version_id(&mut entry, &format!("1-{entry_hash}"));

        assert!(matches!(
            verify_genesis(&entry, &did),
            Err(DIDLogVerifyError::ScidMismatch { .. })
        ));
    }

    #[test]
    fn entry_without_proof_is_rejected() {
        let (mut entry, did) = genesis_entry_with_optional_proof_fields();
        entry["proof"] = json!([]);
        assert!(matches!(
            verify_genesis(&entry, &did),
            Err(DIDLogVerifyError::MissingProof(0))
        ));
    }

    #[test]
    fn proof_that_is_not_an_object_is_rejected() {
        let (mut entry, did) = genesis_entry_with_optional_proof_fields();
        entry["proof"] = json!(["not a proof"]);
        assert!(matches!(
            verify_genesis(&entry, &did),
            Err(DIDLogVerifyError::MalformedProof { entry: 0, .. })
        ));
    }

    #[test]
    fn proof_with_another_cryptosuite_is_rejected() {
        let error = verify_with_proof_field("cryptosuite", json!("ecdsa-jcs-2019"));
        assert!(
            matches!(error, DIDLogVerifyError::InvalidProof { entry: 0, .. }),
            "got {error:?}"
        );
    }

    #[test]
    fn proof_key_that_is_not_a_did_key_is_rejected() {
        let error =
            verify_with_proof_field("verificationMethod", json!("did:webvh:abc:example.com#key"));
        assert!(
            matches!(error, DIDLogVerifyError::MalformedProof { entry: 0, .. }),
            "got {error:?}"
        );
    }

    #[test]
    fn proof_by_a_key_outside_the_update_keys_is_rejected() {
        let stranger = SigningKey::from_bytes(&[8u8; 32]);
        let multikey = ed25519_verifying_key_to_multikey(stranger.verifying_key().as_bytes());
        let error = verify_with_proof_field(
            "verificationMethod",
            json!(format!("did:key:{multikey}#{multikey}")),
        );
        assert!(
            matches!(
                error,
                DIDLogVerifyError::ProofKeyNotAuthorized { entry: 0, .. }
            ),
            "got {error:?}"
        );
    }

    #[test]
    fn proof_value_that_is_not_base58btc_is_rejected() {
        let error = verify_with_proof_field("proofValue", json!("z0OIl"));
        assert!(
            matches!(error, DIDLogVerifyError::InvalidProof { entry: 0, .. }),
            "got {error:?}"
        );
    }

    #[test]
    fn proof_value_with_a_wrong_length_is_rejected() {
        let error = verify_with_proof_field("proofValue", json!(encode_base58btc(&[1u8; 63])));
        assert!(
            matches!(error, DIDLogVerifyError::MalformedProof { entry: 0, .. }),
            "got {error:?}"
        );
    }
}
