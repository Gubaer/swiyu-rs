// The entry hash is computed over the entry object without its proof; the proof signs the whole
// entry without its proof.

use std::str::FromStr;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::did::{DID, METHOD_VERSION, SCID_PLACEHOLDER};
use crate::diddoc::DIDDocError;
use crate::diddoc::public_keys::PublicKeyMultibase;
use crate::didlog::entry_edits::{replace_in_strings, set_version_id, strip_proof_slot};
use crate::didlog::scid::{derive_entry_hash, derive_key_hash, derive_scid};
use crate::didlog::{DIDLog, DIDLogEntry, LogParameters, VerifiedDIDLog};
use crate::key_id::KeyId;
use crate::multibase::decode_base58btc;
use crate::proof::{self, Cryptosuite, ProofPurpose, eddsa_jcs_2022_hash};

pub use crate::proof::ProofError;

// How far a `versionTime` may be ahead of the local clock, because clocks differ.
const CLOCK_TOLERANCE: Duration = Duration::minutes(5);

// The longest encoding of an Ed25519 signature: `z` and 88 base58 characters for 64 bytes. An
// Ed25519 key is shorter.
const MAX_MULTIBASE_LENGTH: usize = 89;

/// The rule of did:webvh 1.0 or of the Swiss profile that a DID log breaks, see [`DIDLog::verify`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
#[expect(clippy::upper_case_acronyms, reason = "DID is written in capitals")]
pub enum DIDLogVerifyError {
    /// The log has no entries.
    #[error("DID log is empty")]
    Empty,
    /// The DID to verify the log against has no SCID.
    #[error("DID '{did}' has no SCID — cannot verify a did:webvh log against it")]
    DidWithoutScid {
        /// The DID.
        did: String,
    },
    /// The first entry does not state the DID method.
    #[error("genesis entry must announce parameters.method")]
    MissingGenesisMethod,
    /// An entry states another DID method or version than [`METHOD_VERSION`].
    #[error("entry {entry}: method '{method}' is not supported, only '{METHOD_VERSION}' is")]
    UnsupportedMethod {
        /// The index of the entry, starting at 0.
        entry: usize,
        /// The stated method.
        method: String,
    },
    /// An entry sets a parameter that the Swiss profile excludes.
    #[error("entry {entry}: parameters.{parameter} is not supported by the Swiss profile")]
    UnsupportedParameter {
        /// The index of the entry, starting at 0.
        entry: usize,
        /// The name of the parameter.
        parameter: &'static str,
    },
    /// The SCID is not the hash of the first entry: the log belongs to another DID or was changed.
    #[error("genesis SCID mismatch: derived '{derived}', DID claims '{claimed}'")]
    ScidMismatch {
        /// The SCID computed from the first entry.
        derived: String,
        /// The SCID in the DID.
        claimed: String,
    },
    /// A DID document describes another DID.
    #[error("entry {entry}: DID document id is '{actual}', expected '{expected}'")]
    DidIdentifierMismatch {
        /// The index of the entry, starting at 0.
        entry: usize,
        /// The DID the log is verified against.
        expected: String,
        /// The `id` of the DID document.
        actual: String,
    },
    /// The entries are not numbered 1, 2, 3, …
    #[error(
        "entry {entry}: versionId '{actual}' does not have the expected '{expected_seq}-' sequence prefix"
    )]
    VersionIdSequenceMismatch {
        /// The index of the entry, starting at 0.
        entry: usize,
        /// The expected number.
        expected_seq: u32,
        /// The `versionId`.
        actual: String,
    },
    /// The hash in a `versionId` is not the one of the entry: the entry was changed.
    #[error(
        "entry {entry}: entryHash mismatch — versionId claims '{claimed}', recomputed '{derived}'"
    )]
    EntryHashMismatch {
        /// The index of the entry, starting at 0.
        entry: usize,
        /// The hash in the `versionId`.
        claimed: String,
        /// The hash computed from the entry.
        derived: String,
    },
    /// The first entry does not state the update keys.
    #[error("genesis entry must announce parameters.updateKeys")]
    MissingGenesisUpdateKeys,
    /// Key pre-rotation is active and an entry leaves out a parameter that is then required.
    #[error(
        "entry {entry}: parameters.{parameter} is missing; it is required because the previous entry commits to its next keys (nextKeyHashes)"
    )]
    MissingPreRotationParameter {
        /// The index of the entry, starting at 0.
        entry: usize,
        /// The name of the parameter.
        parameter: &'static str,
    },
    /// Key pre-rotation is active and the previous entry does not commit to an update key.
    #[error("entry {entry}: update key '{multikey}' is not in the previous entry's nextKeyHashes")]
    UpdateKeyNotCommitted {
        /// The index of the entry, starting at 0.
        entry: usize,
        /// The multikey of the key.
        multikey: String,
    },
    /// The entry with the index given as value is not signed.
    #[error("entry {0}: no data integrity proof")]
    MissingProof(usize),
    /// A proof cannot be read.
    #[error("entry {entry}: malformed proof: {message}")]
    MalformedProof {
        /// The index of the entry, starting at 0.
        entry: usize,
        /// What is wrong.
        message: String,
    },
    /// A field of a proof is missing or not valid.
    #[error("entry {entry}: malformed proof: {source}")]
    InvalidProof {
        /// The index of the entry, starting at 0.
        entry: usize,
        /// The underlying error.
        #[source]
        source: ProofError,
    },
    /// The key that signed an entry is not an Ed25519 multikey.
    #[error("entry {entry}: malformed proof key: {source}")]
    InvalidProofKey {
        /// The index of the entry, starting at 0.
        entry: usize,
        /// The underlying error.
        #[source]
        source: DIDDocError,
    },
    /// An entry is signed by a key that may not sign it.
    #[error(
        "entry {entry}: proof verificationMethod '{verification_method}' references key '{multikey}', which is not in the authorized updateKeys"
    )]
    ProofKeyNotAuthorized {
        /// The index of the entry, starting at 0.
        entry: usize,
        /// The key id in the proof.
        verification_method: String,
        /// The multikey of the key.
        multikey: String,
    },
    /// The signature of the entry with the index given as value is wrong.
    #[error("entry {0}: proof signature is invalid")]
    SignatureInvalid(usize),
    /// A `versionTime` is not an RFC 3339 time in UTC.
    #[error("entry {entry}: versionTime '{version_time}' is not an ISO-8601 time in UTC")]
    InvalidVersionTime {
        /// The index of the entry, starting at 0.
        entry: usize,
        /// The `versionTime`.
        version_time: String,
    },
    /// A `versionTime` is not later than the one of the previous entry.
    #[error(
        "entry {entry}: versionTime '{version_time}' is not later than the previous entry's '{previous}'"
    )]
    VersionTimeNotIncreasing {
        /// The index of the entry, starting at 0.
        entry: usize,
        /// The `versionTime`.
        version_time: String,
        /// The `versionTime` of the previous entry.
        previous: String,
    },
    /// A `versionTime` is more than five minutes ahead of the system clock.
    #[error("entry {entry}: versionTime '{version_time}' is in the future")]
    VersionTimeInFuture {
        /// The index of the entry, starting at 0.
        entry: usize,
        /// The `versionTime`.
        version_time: String,
    },
    /// The entry with the index given as value follows one that deactivates the DID.
    #[error("entry {0}: the DID was deactivated by an earlier entry")]
    EntryAfterDeactivation(usize),
    /// The DID document of an entry has no `id`.
    #[error("entry {entry}: malformed: {message}")]
    MalformedEntry {
        /// The index of the entry, starting at 0.
        entry: usize,
        /// What is wrong.
        message: String,
    },
}

impl DIDLog {
    /// Verifies that this is the did:webvh 1.0 log of `did`, against the chain
    /// integrity rules of the spec.
    ///
    /// The genesis entry must announce the method `did:webvh:1.0`, and no later
    /// entry may change it.
    ///
    /// Portable DIDs and witnesses are not supported by the Swiss profile: a
    /// log with `portable: true` or a `witness` parameter that is not empty is
    /// rejected.
    ///
    /// Walks the log start-to-end, re-deriving the genesis SCID from the
    /// preliminary form, the `entryHash` for every entry, and verifying every
    /// entry's `eddsa-jcs-2022` proof signature against the authorized keys in
    /// `parameters.updateKeys` (carried forward across entries unless rotated).
    /// A proof must have the type `DataIntegrityProof` and the purpose
    /// `assertionMethod`. Stops at the first failure.
    ///
    /// While key pre-rotation is active, i.e. the previous entry has non-empty
    /// `parameters.nextKeyHashes`, an entry must state its `updateKeys` and
    /// `nextKeyHashes` itself, all its update keys must match the previous
    /// hashes, and it is signed by one of its own update keys.
    ///
    /// Every `versionTime` must be a UTC time later than the previous entry's.
    /// It may be at most five minutes ahead of the system clock. No entry may
    /// follow one that deactivates the DID.
    ///
    /// # Errors
    ///
    /// Returns a [`DIDLogVerifyError`] on the first rejection. Notable cases:
    /// [`ScidMismatch`] for a wrong-DID or tampered genesis, [`EntryHashMismatch`]
    /// for a tampered entry body, [`SignatureInvalid`] for a forged proof,
    /// [`ProofKeyNotAuthorized`] if a proof was signed by a key that may not
    /// sign the entry, and [`UpdateKeyNotCommitted`] if an update key breaks a
    /// pre-rotation commitment.
    ///
    /// [`ScidMismatch`]: DIDLogVerifyError::ScidMismatch
    /// [`EntryHashMismatch`]: DIDLogVerifyError::EntryHashMismatch
    /// [`SignatureInvalid`]: DIDLogVerifyError::SignatureInvalid
    /// [`ProofKeyNotAuthorized`]: DIDLogVerifyError::ProofKeyNotAuthorized
    /// [`UpdateKeyNotCommitted`]: DIDLogVerifyError::UpdateKeyNotCommitted
    pub fn verify(self, did: &DID) -> Result<VerifiedDIDLog, DIDLogVerifyError> {
        self.check(did)?;
        Ok(VerifiedDIDLog::new(did.clone(), self))
    }

    fn check(&self, did: &DID) -> Result<(), DIDLogVerifyError> {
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
        // Not empty while key pre-rotation is active.
        let mut committed_key_hashes: Vec<String> = Vec::new();
        let mut previous_entry: Option<&DIDLogEntry> = None;
        let mut previous_version_time: Option<OffsetDateTime> = None;

        for (entry_index, entry) in entries.iter().enumerate() {
            let version_number = (entry_index as u32) + 1;
            if previous_entry.is_some_and(DIDLogEntry::is_deactivation) {
                return Err(EntryAfterDeactivation(entry_index));
            }

            // Another method version may hash and sign entries differently, so it is checked first.
            match entry.parameters().method() {
                Some(METHOD_VERSION) => {}
                Some(method) => {
                    return Err(UnsupportedMethod {
                        entry: entry_index,
                        method: method.to_string(),
                    });
                }
                None if entry_index == 0 => return Err(MissingGenesisMethod),
                None => {}
            }
            reject_unsupported_parameters(entry_index, entry.parameters())?;

            // Determine which keys are authorized to sign THIS entry's proof.
            // Genesis: keys announced in entry 0. With pre-rotation: the entry's
            // own keys, which the previous entry committed to. Otherwise: previous
            // entry's effective updateKeys (carried forward unless rotated).
            let auth_keys: &[String] = if entry_index == 0 {
                entry
                    .parameters()
                    .update_keys()
                    .ok_or(MissingGenesisUpdateKeys)?
            } else if !committed_key_hashes.is_empty() {
                committed_update_keys(entry_index, entry, &committed_key_hashes)?
            } else {
                &effective_update_keys
            };

            verify_entry(
                entry_index,
                version_number,
                entry,
                claimed_scid,
                &expected_did,
                previous_entry.map(DIDLogEntry::version_id),
                auth_keys,
            )?;
            let version_time = verify_version_time(entry_index, entry, previous_version_time)?;

            if let Some(update_keys) = entry.parameters().update_keys() {
                effective_update_keys = update_keys.to_vec();
            }
            if let Some(next_key_hashes) = entry.parameters().next_key_hashes() {
                committed_key_hashes = next_key_hashes.to_vec();
            }
            previous_entry = Some(entry);
            previous_version_time = Some(version_time);
        }

        Ok(())
    }
}

// Ignoring these parameters is not safe: a log with witnesses is only valid with their approval.
fn reject_unsupported_parameters(
    entry_index: usize,
    parameters: &LogParameters,
) -> Result<(), DIDLogVerifyError> {
    let unsupported = |parameter| DIDLogVerifyError::UnsupportedParameter {
        entry: entry_index,
        parameter,
    };
    if parameters.portable() == Some(true) {
        return Err(unsupported("portable"));
    }
    if parameters
        .witness()
        .is_some_and(|witness| !is_empty_witness(witness))
    {
        return Err(unsupported("witness"));
    }
    Ok(())
}

// did:webvh 1.0 states "no witnesses" as `{}`, early implementations as `null`.
fn is_empty_witness(witness: &Value) -> bool {
    match witness {
        Value::Null => true,
        Value::Object(fields) => fields.iter().all(|(name, value)| match name.as_str() {
            "threshold" => *value == 0,
            "witnesses" => value.as_array().is_some_and(Vec::is_empty),
            _ => false,
        }),
        _ => false,
    }
}

// The update keys of an entry that follows a pre-rotation commitment. The entry that ends
// pre-rotation with an empty `nextKeyHashes` is still bound by the commitment before it.
fn committed_update_keys<'entry>(
    entry_index: usize,
    entry: &'entry DIDLogEntry,
    committed_key_hashes: &[String],
) -> Result<&'entry [String], DIDLogVerifyError> {
    let missing = |parameter| DIDLogVerifyError::MissingPreRotationParameter {
        entry: entry_index,
        parameter,
    };
    let parameters = entry.parameters();
    let update_keys = parameters
        .update_keys()
        .ok_or_else(|| missing("updateKeys"))?;
    if parameters.next_key_hashes().is_none() {
        return Err(missing("nextKeyHashes"));
    }
    for multikey in update_keys {
        if !committed_key_hashes.contains(&derive_key_hash(multikey)) {
            return Err(DIDLogVerifyError::UpdateKeyNotCommitted {
                entry: entry_index,
                multikey: multikey.clone(),
            });
        }
    }
    Ok(update_keys)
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

    // The hash functions below panic without a canonical form. An application can enable the
    // feature `arbitrary_precision` of serde_json, which accepts numbers that have none.
    serde_jcs::to_vec(&Value::from(entry.clone())).map_err(|source| MalformedEntry {
        entry: entry_index,
        message: format!("it has no canonical JSON form: {source}"),
    })?;

    let actual_did = entry
        .state()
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

// Returns the parsed time, which the next entry is compared with.
fn verify_version_time(
    entry_index: usize,
    entry: &DIDLogEntry,
    previous: Option<OffsetDateTime>,
) -> Result<OffsetDateTime, DIDLogVerifyError> {
    let text = entry.version_time();
    // `time` accepts any character between the date and the time.
    let has_valid_separator = matches!(text.as_bytes().get(10), Some(b'T' | b't' | b' '));
    // did:webvh rejects other time zones instead of converting them.
    let version_time = match OffsetDateTime::parse(text, &Rfc3339) {
        Ok(time) if time.offset().is_utc() && has_valid_separator => time,
        _ => {
            return Err(DIDLogVerifyError::InvalidVersionTime {
                entry: entry_index,
                version_time: text.to_string(),
            });
        }
    };
    if let Some(previous) = previous
        && version_time <= previous
    {
        return Err(DIDLogVerifyError::VersionTimeNotIncreasing {
            entry: entry_index,
            version_time: text.to_string(),
            previous: previous
                .format(&Rfc3339)
                .expect("a UTC time parsed from RFC 3339 can be formatted as RFC 3339"),
        });
    }
    if version_time > OffsetDateTime::now_utc() + CLOCK_TOLERANCE {
        return Err(DIDLogVerifyError::VersionTimeInFuture {
            entry: entry_index,
            version_time: text.to_string(),
        });
    }
    Ok(version_time)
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
    proof::check_type(proof).map_err(invalid_proof)?;
    // A key may sign for several purposes; only this one is meant for log entries.
    let proof_purpose = proof::string_field(proof, "proofPurpose").map_err(invalid_proof)?;
    ProofPurpose::from_str(&proof_purpose).map_err(invalid_proof)?;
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

    check_multibase_length(entry_index, "the key of verificationMethod", &multikey)?;
    let verifying_key = PublicKeyMultibase::from_str(&multikey)
        .and_then(|multibase| VerifyingKey::try_from(&multibase))
        .map_err(|source| InvalidProofKey {
            entry: entry_index,
            source,
        })?;

    let proof_value = proof::string_field(proof, "proofValue").map_err(invalid_proof)?;
    check_multibase_length(entry_index, "proofValue", &proof_value)?;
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

// Decoding base58 takes quadratic time: minutes for a text as long as the largest accepted log. The
// entry hash does not cover the proof, so anyone who can change the log could put such a text
// there.
fn check_multibase_length(
    entry_index: usize,
    field: &str,
    text: &str,
) -> Result<(), DIDLogVerifyError> {
    if text.len() > MAX_MULTIBASE_LENGTH {
        return Err(DIDLogVerifyError::MalformedProof {
            entry: entry_index,
            message: format!(
                "{field} has {} characters, at most {MAX_MULTIBASE_LENGTH} are possible",
                text.len()
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    use super::*;
    use crate::didlog::entry_edits::{finish_genesis_entry, finish_update_entry};
    use crate::multibase::encode_base58btc;
    use crate::test_support::p256_public_key;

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

    // The invalid character at the end shows whether the value was decoded.
    #[test]
    fn too_long_proof_value_is_rejected_without_decoding_it() {
        let mut lines: Vec<Value> = VALID_LOG
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        lines[0]["proof"][0]["proofValue"] = json!(format!("z{}0", "2".repeat(5000)));
        let text = format!("{}\n{}", lines[0], lines[1]);
        let error = DIDLog::from_str(&text)
            .unwrap()
            .verify(&valid_did())
            .unwrap_err();
        assert!(
            matches!(error, DIDLogVerifyError::MalformedProof { entry: 0, .. }),
            "got {error:?}"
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

    fn placeholder_did() -> DID {
        DID::try_new(None, "example.com".into(), None).unwrap()
    }

    fn unsigned_genesis_entry(multikey: &str) -> DIDLogEntry {
        DIDLogEntry::new_genesis(
            multikey,
            &[],
            &placeholder_did(),
            &p256_public_key(1),
            &p256_public_key(2),
            "2026-05-04T09:00:00Z",
        )
    }

    // A genesis entry whose proof has the Data Integrity fields another tool may write: the
    // optional `expires` is present, the optional `created` is not.
    fn genesis_entry_with_optional_proof_fields() -> (Value, DID) {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let multikey =
            PublicKeyMultibase::from_ed25519_bytes(signing_key.verifying_key().as_bytes())
                .to_string();
        let (mut entry, scid) =
            finish_genesis_entry(unsigned_genesis_entry(&multikey), &signing_key);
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
        (entry, placeholder_did().with_scid(scid).unwrap())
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
        DIDLog::from_str(&entry.to_string()).unwrap().check(did)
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
        assert!(matches!(
            load_valid().verify(&placeholder_did()),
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
    fn proof_with_another_type_or_purpose_is_rejected() {
        for (name, value) in [
            ("type", json!("Ed25519Signature2020")),
            ("type", Value::Null),
            ("proofPurpose", json!("authentication")),
            ("proofPurpose", Value::Null),
        ] {
            let error = verify_with_proof_field(name, value);
            assert!(
                matches!(error, DIDLogVerifyError::InvalidProof { entry: 0, .. }),
                "{name}: got {error:?}"
            );
        }
    }

    #[test]
    fn proof_key_that_is_not_a_did_key_is_rejected() {
        let error = verify_with_proof_field(
            "verificationMethod",
            json!("did:webvh:QmAbcxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com#key"),
        );
        assert!(
            matches!(error, DIDLogVerifyError::MalformedProof { entry: 0, .. }),
            "got {error:?}"
        );
    }

    #[test]
    fn proof_by_a_key_outside_the_update_keys_is_rejected() {
        let stranger = SigningKey::from_bytes(&[8u8; 32]);
        let multikey =
            PublicKeyMultibase::from_ed25519_bytes(stranger.verifying_key().as_bytes()).to_string();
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
    fn proof_without_a_value_is_rejected() {
        let (mut entry, did) = genesis_entry_with_optional_proof_fields();
        entry["proof"][0]
            .as_object_mut()
            .unwrap()
            .remove("proofValue");
        assert!(matches!(
            verify_genesis(&entry, &did),
            Err(DIDLogVerifyError::InvalidProof {
                entry: 0,
                source: ProofError::MissingField("proofValue")
            })
        ));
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

    struct UpdateKey {
        signing_key: SigningKey,
        multikey: String,
    }

    fn update_key(seed: u8) -> UpdateKey {
        let signing_key = SigningKey::from_bytes(&[seed; 32]);
        let multikey =
            PublicKeyMultibase::from_ed25519_bytes(signing_key.verifying_key().as_bytes())
                .to_string();
        UpdateKey {
            signing_key,
            multikey,
        }
    }

    fn update_parameters(
        update_keys: Option<&[&UpdateKey]>,
        next_key_hashes: Option<&[&str]>,
    ) -> LogParameters {
        let mut parameters = LogParameters::empty();
        parameters.update_keys =
            update_keys.map(|keys| keys.iter().map(|key| key.multikey.clone()).collect());
        parameters.next_key_hashes =
            next_key_hashes.map(|hashes| hashes.iter().map(|hash| hash.to_string()).collect());
        parameters
    }

    // Verifies a log whose genesis entry is signed by `first` and commits to `committed`, followed
    // by `updates`: the parameters of each entry and the key that signs it.
    fn verify_after_commitment(
        first: &UpdateKey,
        committed: &UpdateKey,
        updates: Vec<(LogParameters, &UpdateKey)>,
    ) -> Result<(), DIDLogVerifyError> {
        let mut genesis = unsigned_genesis_entry(&first.multikey);
        genesis.parameters.next_key_hashes = Some(vec![derive_key_hash(&committed.multikey)]);
        let mut timed_updates = Vec::new();
        for (index, (parameters, signer)) in updates.into_iter().enumerate() {
            let version_time = format!("2026-05-05T09:00:{index:02}Z");
            timed_updates.push((version_time, parameters, signer));
        }
        verify_signed_log(genesis, first, timed_updates)
    }

    // Signs and verifies a log of `genesis`, signed by `first`, and `updates`: the version time and
    // parameters of each entry and the key that signs it.
    fn verify_signed_log(
        genesis: DIDLogEntry,
        first: &UpdateKey,
        updates: Vec<(String, LogParameters, &UpdateKey)>,
    ) -> Result<(), DIDLogVerifyError> {
        let (genesis, scid) = finish_genesis_entry(genesis, &first.signing_key);
        let mut version_id = genesis["versionId"].as_str().unwrap().to_string();
        let mut lines = vec![genesis.to_string()];
        for (index, (version_time, parameters, signer)) in updates.into_iter().enumerate() {
            let entry = DIDLogEntry::new(
                version_id,
                version_time,
                parameters,
                genesis["state"].clone(),
                vec![],
            );
            let sequence_number = index as u32 + 2;
            let (entry, new_version_id) =
                finish_update_entry(entry, sequence_number, &signer.signing_key);
            version_id = new_version_id;
            lines.push(entry.to_string());
        }
        let log = DIDLog::from_str(&lines.join("\n")).unwrap();
        log.check(&placeholder_did().with_scid(scid).unwrap())
    }

    #[test]
    fn pre_rotation_can_be_ended_by_an_entry_that_keeps_the_commitment() {
        let (first, second, third) = (update_key(1), update_key(2), update_key(3));
        let end_pre_rotation = (update_parameters(Some(&[&second]), Some(&[])), &second);
        // Back to the rules without pre-rotation: the previous key signs, a new key is announced.
        let plain_rotation = (update_parameters(Some(&[&third]), None), &second);
        let unchanged_keys = (update_parameters(None, None), &third);

        verify_after_commitment(
            &first,
            &second,
            vec![end_pre_rotation, plain_rotation, unchanged_keys],
        )
        .unwrap();
    }

    #[test]
    fn update_key_without_a_commitment_is_rejected() {
        let (first, second, stranger) = (update_key(1), update_key(2), update_key(3));
        // A key thief has the current key `first`, but not the committed one.
        let thief_keeps_the_key = (update_parameters(Some(&[&first]), Some(&[])), &first);
        let thief_sets_own_key = (update_parameters(Some(&[&stranger]), Some(&[])), &stranger);
        let additional_key = (
            update_parameters(Some(&[&second, &stranger]), Some(&[])),
            &second,
        );
        for update in [thief_keeps_the_key, thief_sets_own_key, additional_key] {
            let result = verify_after_commitment(&first, &second, vec![update]);
            assert!(
                matches!(
                    result,
                    Err(DIDLogVerifyError::UpdateKeyNotCommitted { entry: 1, .. })
                ),
                "{result:?}"
            );
        }
    }

    #[test]
    fn with_pre_rotation_the_previous_key_cannot_sign() {
        let (first, second) = (update_key(1), update_key(2));
        for update_keys in [&[&second][..], &[]] {
            let update = (update_parameters(Some(update_keys), Some(&[])), &first);
            let result = verify_after_commitment(&first, &second, vec![update]);
            assert!(
                matches!(
                    result,
                    Err(DIDLogVerifyError::ProofKeyNotAuthorized { entry: 1, .. })
                ),
                "{result:?}"
            );
        }
    }

    #[test]
    fn with_pre_rotation_next_key_hashes_must_be_stated() {
        let (first, second) = (update_key(1), update_key(2));
        let update = (update_parameters(Some(&[&second]), None), &second);
        assert!(matches!(
            verify_after_commitment(&first, &second, vec![update]),
            Err(DIDLogVerifyError::MissingPreRotationParameter {
                entry: 1,
                parameter: "nextKeyHashes"
            })
        ));
    }

    // Verifies a log with one entry per version time. Apart from the times, the log is valid.
    fn verify_version_times(
        genesis_time: &str,
        update_time: &str,
    ) -> Result<(), DIDLogVerifyError> {
        let key = update_key(1);
        let mut genesis = unsigned_genesis_entry(&key.multikey);
        genesis.version_time = genesis_time.into();
        let update = (update_time.into(), update_parameters(None, None), &key);
        verify_signed_log(genesis, &key, vec![update])
    }

    #[test]
    fn later_version_time_is_accepted() {
        // As text, the second time of the first pair sorts before the first one.
        for (genesis_time, update_time) in [
            ("2026-05-04T09:00:00Z", "2026-05-04T09:00:00.5Z"),
            ("2026-05-04T09:00:00Z", "2026-05-04T09:00:01+00:00"),
            ("2026-05-04T09:00:00Z", "2026-05-04t09:00:01z"),
            ("2026-05-04T09:00:00Z", "2026-05-04 09:00:01Z"),
        ] {
            verify_version_times(genesis_time, update_time).unwrap();
        }
    }

    #[test]
    fn equal_version_time_is_rejected() {
        for update_time in ["2026-05-04T09:00:00Z", "2026-05-04T09:00:00.000+00:00"] {
            let result = verify_version_times("2026-05-04T09:00:00Z", update_time);
            assert!(
                matches!(
                    result,
                    Err(DIDLogVerifyError::VersionTimeNotIncreasing { entry: 1, .. })
                ),
                "{result:?}"
            );
        }
    }

    #[test]
    fn version_time_that_is_not_rfc3339_in_utc_is_rejected() {
        for update_time in [
            "2026-05-05T09:00:00",
            "2026-05-05T09:00:00+02:00",
            "2026-05-05T09:00Z",
            "20260505T090000Z",
            "2026-05-05T09:00:00Z[UTC]",
            "2026-05-05_09:00:00Z",
            "2026-05-05T09:00:60Z",
            "yesterday",
        ] {
            let result = verify_version_times("2026-05-04T09:00:00Z", update_time);
            assert!(
                matches!(
                    result,
                    Err(DIDLogVerifyError::InvalidVersionTime { entry: 1, .. })
                ),
                "{result:?}"
            );
        }
    }

    #[test]
    fn version_time_in_the_future_is_rejected_beyond_the_clock_tolerance() {
        let within_tolerance = OffsetDateTime::now_utc() + Duration::minutes(4);
        verify_version_times(
            "2026-05-04T09:00:00Z",
            &within_tolerance.format(&Rfc3339).unwrap(),
        )
        .unwrap();

        let beyond_tolerance = OffsetDateTime::now_utc() + Duration::minutes(6);
        assert!(matches!(
            verify_version_times(
                "2026-05-04T09:00:00Z",
                &beyond_tolerance.format(&Rfc3339).unwrap()
            ),
            Err(DIDLogVerifyError::VersionTimeInFuture { entry: 1, .. })
        ));
    }

    #[test]
    fn entry_after_a_deactivation_is_rejected() {
        let key = update_key(1);
        // Without `updateKeys: []`, the key could still sign another entry.
        let mut deactivation = LogParameters::empty();
        deactivation.deactivated = Some(true);
        let mut reactivation = LogParameters::empty();
        reactivation.deactivated = Some(false);
        let deactivate = ("2026-05-05T09:00:00Z".to_string(), deactivation, &key);
        let reactivate = ("2026-05-06T09:00:00Z".into(), reactivation, &key);

        let genesis = unsigned_genesis_entry(&key.multikey);
        verify_signed_log(genesis.clone(), &key, vec![deactivate.clone()]).unwrap();
        assert!(matches!(
            verify_signed_log(genesis, &key, vec![deactivate, reactivate]),
            Err(DIDLogVerifyError::EntryAfterDeactivation(2))
        ));
    }

    #[test]
    fn method_must_be_announced_by_the_genesis_entry() {
        let key = update_key(1);
        let mut genesis = unsigned_genesis_entry(&key.multikey);
        genesis.parameters.method = None;
        assert!(matches!(
            verify_signed_log(genesis, &key, vec![]),
            Err(DIDLogVerifyError::MissingGenesisMethod)
        ));
    }

    #[test]
    fn unsupported_method_is_rejected_in_every_entry() {
        let key = update_key(1);
        let mut genesis = unsigned_genesis_entry(&key.multikey);
        let verify_update_with_method = |method: &str| {
            let mut parameters = LogParameters::empty();
            parameters.method = Some(method.into());
            let update = ("2026-05-05T09:00:00Z".into(), parameters, &key);
            verify_signed_log(genesis.clone(), &key, vec![update])
        };
        verify_update_with_method("did:webvh:1.0").unwrap();
        assert!(matches!(
            verify_update_with_method("did:webvh:99.0"),
            Err(DIDLogVerifyError::UnsupportedMethod { entry: 1, .. })
        ));

        genesis.parameters.method = Some("did:webvh:0.5".into());
        assert!(matches!(
            verify_signed_log(genesis, &key, vec![]),
            Err(DIDLogVerifyError::UnsupportedMethod { entry: 0, .. })
        ));
    }

    // Verifies a log whose genesis entry sets `portable` and `witness`.
    fn verify_genesis_parameters(
        portable: Option<bool>,
        witness: Option<Value>,
    ) -> Result<(), DIDLogVerifyError> {
        let key = update_key(1);
        let mut genesis = unsigned_genesis_entry(&key.multikey);
        genesis.parameters.portable = portable;
        genesis.parameters.witness = witness;
        verify_signed_log(genesis, &key, vec![])
    }

    #[test]
    fn portable_did_is_rejected() {
        verify_genesis_parameters(Some(false), None).unwrap();
        assert!(matches!(
            verify_genesis_parameters(Some(true), None),
            Err(DIDLogVerifyError::UnsupportedParameter {
                entry: 0,
                parameter: "portable"
            })
        ));
    }

    #[test]
    fn only_an_empty_witness_parameter_is_accepted() {
        for witness in [
            json!(null),
            json!({}),
            json!({"threshold": 0, "witnesses": []}),
        ] {
            verify_genesis_parameters(None, Some(witness)).unwrap();
        }
        for witness in [
            json!({"threshold": 1, "witnesses": [{"id": "did:key:z6Mk"}]}),
            json!({"threshold": 0, "witnesses": [{"id": "did:key:z6Mk"}]}),
            json!({"threshold": 1, "witnesses": []}),
            json!({"witnesses": {}}),
            json!({"weight": 1}),
            json!([]),
        ] {
            let result = verify_genesis_parameters(None, Some(witness.clone()));
            assert!(
                matches!(
                    result,
                    Err(DIDLogVerifyError::UnsupportedParameter {
                        entry: 0,
                        parameter: "witness"
                    })
                ),
                "{witness}: {result:?}"
            );
        }
    }

    // Without the feature `arbitrary_precision` of serde_json, such a number is already a parse
    // error. To test the check in `verify`, run this with
    // `--features serde_json/arbitrary_precision`.
    #[test]
    fn number_without_canonical_form_is_an_error() {
        for field in [r#""state":{"#, r#""proof":[{"#] {
            let text = VALID_LOG.replacen(field, &format!(r#"{field}"number":1e999,"#), 1);
            assert_ne!(text, VALID_LOG);
            let Ok(log) = DIDLog::from_str(&text) else {
                continue;
            };
            let error = log.verify(&valid_did()).unwrap_err();
            assert!(
                matches!(error, DIDLogVerifyError::MalformedEntry { entry: 0, .. }),
                "got {error:?}"
            );
        }
    }

    #[test]
    fn too_long_proof_key_is_rejected_without_decoding_it() {
        let signing_key = update_key(1).signing_key;
        let multikey = format!("z{}0", "2".repeat(5000));
        let (mut entry, scid) =
            finish_genesis_entry(unsigned_genesis_entry(&multikey), &signing_key);
        entry["proof"][0]["verificationMethod"] = json!(format!("did:key:{multikey}#{multikey}"));
        let did = placeholder_did().with_scid(scid).unwrap();
        let error = verify_genesis(&entry, &did).unwrap_err();
        assert!(
            matches!(error, DIDLogVerifyError::MalformedProof { entry: 0, .. }),
            "got {error:?}"
        );
    }

    // did:webvh 1.0 does not define `prerotation`, but a log that contains it is accepted, and the
    // entry hash covers it.
    #[test]
    fn prerotation_parameter_is_accepted_and_covered_by_the_entry_hash() {
        let key = update_key(1);
        for prerotation in [true, false] {
            let mut genesis = unsigned_genesis_entry(&key.multikey);
            genesis.parameters.prerotation = Some(prerotation);
            let (mut entry, scid) = finish_genesis_entry(genesis, &key.signing_key);
            let did = placeholder_did().with_scid(scid).unwrap();
            assert_eq!(entry["parameters"]["prerotation"], json!(prerotation));
            verify_genesis(&entry, &did).unwrap();

            entry["parameters"]["prerotation"] = json!(!prerotation);
            assert!(matches!(
                verify_genesis(&entry, &did),
                Err(DIDLogVerifyError::EntryHashMismatch { entry: 0, .. })
            ));
        }
    }

    #[test]
    fn witnesses_added_by_a_later_entry_are_rejected() {
        let key = update_key(1);
        let mut parameters = LogParameters::empty();
        parameters.witness = Some(json!({"threshold": 1, "witnesses": [{"id": "did:key:z6Mk"}]}));
        let update = ("2026-05-05T09:00:00Z".into(), parameters, &key);
        let genesis = unsigned_genesis_entry(&key.multikey);
        assert!(matches!(
            verify_signed_log(genesis, &key, vec![update]),
            Err(DIDLogVerifyError::UnsupportedParameter {
                entry: 1,
                parameter: "witness"
            })
        ));
    }
}
