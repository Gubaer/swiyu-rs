//! Completes and signs new log entries.
//!
//! Build an entry with one of the constructors of [`DIDLogEntry`], then pass it to
//! [`finish_genesis_entry`] or [`finish_update_entry`]. They compute the hashes and the proof, and
//! return the entry as JSON: one line of the log.
//!
//! # Examples
//!
//! Create a DID, then deactivate it:
//!
//! ```
//! # use std::error::Error;
//! #
//! # fn main() -> Result<(), Box<dyn Error>> {
//! use swiyu_core::diddoc::PublicKeyMultibase;
//! use swiyu_core::diddoc::public_keys::P256PublicKey;
//! use swiyu_core::didlog::DIDLogEntry;
//! use swiyu_core::didlog::entry_edits::{finish_genesis_entry, finish_update_entry};
//! use swiyu_core::ed25519_dalek::SigningKey;
//! use swiyu_core::{DID, DIDLog};
//!
//! // Use random keys in practice.
//! let update_key = SigningKey::from_bytes(&[7; 32]);
//! # let authentication_key = P256PublicKey { x: [1; 32], y: [2; 32] };
//! # let assertion_key = P256PublicKey { x: [3; 32], y: [4; 32] };
//!
//! // The DID gets its SCID when the first entry is complete.
//! let did = DID::from_log_url("https://example.com/dids/issuer/did.jsonl")?;
//! let multikey = PublicKeyMultibase::from_ed25519_bytes(update_key.verifying_key().as_bytes());
//! let entry = DIDLogEntry::new_genesis(
//!     &multikey.to_string(),
//!     &[],
//!     &did,
//!     &authentication_key,
//!     &assertion_key,
//!     "2026-01-01T09:00:00Z",
//! );
//! let (genesis, scid) = finish_genesis_entry(entry, &update_key);
//! let did = did.with_scid(scid)?;
//! let log: DIDLog = genesis.to_string().parse()?;
//! log.verify(&did)?;
//!
//! let last = log.entries().last().ok_or("the log is empty")?;
//! let entry = DIDLogEntry::new_deactivation(
//!     last.version_id(),
//!     last.state().clone(),
//!     "2026-01-02T09:00:00Z",
//! );
//! let (deactivation, _version_id) = finish_update_entry(entry, 2, &update_key);
//! let log: DIDLog = format!("{genesis}\n{deactivation}\n").parse()?;
//! log.verify(&did)?;
//! assert!(log.is_deactivated());
//! #
//! #     Ok(())
//! # }
//! ```

// The functions edit a `serde_json::Value` and not the typed `DIDLogEntry`, because the SCID, the
// entry hash and the proof are computed over different forms of the same JSON.

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

use super::DIDLogEntry;
use super::scid::{derive_entry_hash, derive_scid};
use crate::did::SCID_PLACEHOLDER;
use crate::diddoc::public_keys::PublicKeyMultibase;
use crate::key_id::KeyId;
use crate::proof::{Cryptosuite, DataIntegrityProof, ProofConfig, ProofPurpose};

/// Removes the `proof` field from a serialised entry so the SCID and
/// entryHash can be computed over the preliminary form.
pub(super) fn strip_proof_slot(entry: &mut Value) {
    if let Some(obj) = entry.as_object_mut() {
        obj.remove("proof");
    }
}

/// Sets the `versionId` field of a serialised entry.
pub(super) fn set_version_id(entry: &mut Value, version_id: &str) {
    if let Some(obj) = entry.as_object_mut() {
        obj.insert("versionId".into(), json!(version_id));
    }
}

// The proof is wrapped in a one-element JSON array per the cryptosuite
// convention.
fn append_proof(entry: &mut Value, proof: Value) {
    if let Some(obj) = entry.as_object_mut() {
        obj.insert("proof".into(), json!([proof]));
    }
}

// The entry must already carry its final `versionId`, which the proof
// covers. Any existing proof is removed first: the proof signs the entry
// without proof.
fn sign_entry(entry: &mut Value, signing_key: &SigningKey, created: &str) {
    strip_proof_slot(entry);
    let multikey =
        PublicKeyMultibase::from_ed25519_bytes(signing_key.verifying_key().as_bytes()).to_string();
    let config = ProofConfig {
        cryptosuite: Cryptosuite::EddsaJcs2022,
        verification_method: KeyId::DidKey(multikey).to_string(),
        proof_purpose: ProofPurpose::AssertionMethod,
        created: created.to_string(),
    };
    let proof = DataIntegrityProof::sign(signing_key, entry, config);
    append_proof(entry, Value::from(proof));
}

/// Completes a genesis entry built by [`DIDLogEntry::new_genesis`] (with
/// `{SCID}` placeholders): derives the SCID, substitutes it everywhere,
/// computes the entry hash with the bare SCID as `versionId`, sets the final
/// `versionId` `"1-<entryHash>"`, and signs the entry with `signing_key`, the
/// key announced in `parameters.updateKeys`.
///
/// Returns the signed entry and the SCID. The proof's `created` is the
/// entry's `versionTime`.
pub fn finish_genesis_entry(entry: DIDLogEntry, signing_key: &SigningKey) -> (Value, String) {
    let created = entry.version_time().to_string();

    let mut value = Value::from(entry);
    strip_proof_slot(&mut value);
    let scid = derive_scid(&value);
    // After this the versionId is the bare SCID, the input the entry hash needs.
    replace_in_strings(&mut value, SCID_PLACEHOLDER, &scid);

    let entry_hash = derive_entry_hash(&value);
    set_version_id(&mut value, &format!("1-{entry_hash}"));
    sign_entry(&mut value, signing_key, &created);
    (value, scid)
}

pub(super) fn replace_in_strings(value: &mut Value, from: &str, to: &str) {
    match value {
        Value::String(text) => {
            if text.contains(from) {
                *text = text.replace(from, to);
            }
        }
        Value::Array(items) => {
            for item in items {
                replace_in_strings(item, from, to);
            }
        }
        Value::Object(fields) => {
            for field in fields.values_mut() {
                replace_in_strings(field, from, to);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Completes an update entry built by [`DIDLogEntry::new_rotation`] or
/// [`DIDLogEntry::new_deactivation`] (whose `versionId` is still the
/// previous entry's): computes the entry hash, sets the final
/// `versionId` `"<sequence_number>-<entryHash>"`, and signs the entry with
/// `signing_key`, which must be the update key active before this entry.
///
/// Returns the signed entry and its new `versionId`. The proof's `created`
/// is the entry's `versionTime`.
pub fn finish_update_entry(
    entry: DIDLogEntry,
    sequence_number: u32,
    signing_key: &SigningKey,
) -> (Value, String) {
    let created = entry.version_time().to_string();

    let mut value = Value::from(entry);
    strip_proof_slot(&mut value);
    let entry_hash = derive_entry_hash(&value);
    let version_id = format!("{sequence_number}-{entry_hash}");
    set_version_id(&mut value, &version_id);
    sign_entry(&mut value, signing_key, &created);
    (value, version_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::did::DID;
    use crate::diddoc::public_keys::P256PublicKey;
    use crate::multibase::decode_base58btc;
    use crate::proof::eddsa_jcs_2022_hash;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::Verifier;

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn verify(document: &Value, proof: &Value) {
        let mut config = proof.clone();
        config.as_object_mut().unwrap().remove("proofValue");
        let signature = decode_base58btc(proof["proofValue"].as_str().unwrap()).unwrap();
        let signature = ed25519_dalek::Signature::from_bytes(&signature.try_into().unwrap());
        signing_key()
            .verifying_key()
            .verify(&eddsa_jcs_2022_hash(document, &config), &signature)
            .expect("proof verifies");
    }

    #[test]
    fn sign_entry_signs_the_whole_entry_without_challenge() {
        let unsigned = json!({"versionId": "2-QmHash", "versionTime": "now", "parameters": {}, "state": {"id": "did:webvh:x"}});
        let mut entry = unsigned.clone();
        sign_entry(&mut entry, &signing_key(), "now");
        let proof = &entry["proof"][0];
        assert!(proof.get("challenge").is_none());
        assert_eq!(proof["proofPurpose"], "assertionMethod");
        verify(&unsigned, proof);
    }

    #[test]
    fn sign_entry_replaces_an_existing_proof() {
        let unsigned = json!({"versionId": "2-QmHash", "versionTime": "now", "parameters": {}, "state": {"id": "did:webvh:x"}});
        let mut entry = unsigned.clone();
        entry["proof"] = json!([{"proofValue": "zStale"}]);
        sign_entry(&mut entry, &signing_key(), "now");
        assert_eq!(entry["proof"].as_array().unwrap().len(), 1);
        verify(&unsigned, &entry["proof"][0]);
    }

    #[test]
    fn finish_genesis_entry_substitutes_the_scid_everywhere() {
        let entry = DIDLogEntry::new_genesis(
            "z6Mk-authorized",
            &[],
            &DID::try_new(None, "example.com".into(), None).unwrap(),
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
        let (value, scid) = finish_genesis_entry(entry, &signing_key());
        assert!(!value.to_string().contains("{SCID}"));
        assert_eq!(value["parameters"]["scid"], scid);
        assert_eq!(
            value["state"]["id"],
            format!("did:webvh:{scid}:example.com")
        );
        assert!(value["versionId"].as_str().unwrap().starts_with("1-Qm"));
    }

    fn p256_key_of(entry: &Value, index: usize) -> P256PublicKey {
        let jwk = &entry["state"]["verificationMethod"][index]["publicKeyJwk"];
        let decode = |field: &str| -> [u8; 32] {
            let encoded = jwk[field].as_str().unwrap();
            URL_SAFE_NO_PAD.decode(encoded).unwrap().try_into().unwrap()
        };
        P256PublicKey {
            x: decode("x"),
            y: decode("y"),
        }
    }

    // A log that DID Toolbox 2.3.0 generated and the SWIYU Sandbox accepted. Its private keys are
    // not available, so the proof cannot be reproduced. The rest of the entry must be the same.
    #[test]
    fn genesis_entry_matches_did_toolbox() {
        let log = include_str!("../../tests/fixtures/valid_webvh_log.jsonl");
        let mut expected: Value = serde_json::from_str(log.trim()).unwrap();
        let log_url = "https://identifier-reg.trust-infra.swiyu-int.admin.ch/api/v1/did/2b8e9049-1505-49a7-bcc1-a2bc73a987b8/did.jsonl";
        let entry = DIDLogEntry::new_genesis(
            expected["parameters"]["updateKeys"][0].as_str().unwrap(),
            &[],
            &DID::from_log_url(log_url).unwrap(),
            &p256_key_of(&expected, 0),
            &p256_key_of(&expected, 1),
            expected["versionTime"].as_str().unwrap(),
        );

        let (mut rebuilt, scid) = finish_genesis_entry(entry, &signing_key());

        assert_eq!(scid, expected["parameters"]["scid"].as_str().unwrap());
        assert_eq!(rebuilt["versionId"], expected["versionId"]);
        strip_proof_slot(&mut rebuilt);
        strip_proof_slot(&mut expected);
        assert_eq!(rebuilt, expected);
    }

    #[test]
    fn finish_update_entry_numbers_and_signs_the_entry() {
        let entry = DIDLogEntry::new_deactivation(
            "1-QmPrevious",
            json!({"id": "did:webvh:x"}),
            "2026-05-04T09:00:00Z",
        );
        let (value, version_id) = finish_update_entry(entry, 2, &signing_key());
        assert!(version_id.starts_with("2-Qm"));
        assert_eq!(value["versionId"], version_id);
        assert_eq!(value["proof"][0]["created"], "2026-05-04T09:00:00Z");
    }

    #[test]
    fn strip_proof_slot_removes_the_proof_field() {
        let mut entry = json!({"versionId": "v1", "proof": [{"proofValue": "..."}]});
        strip_proof_slot(&mut entry);
        assert!(entry.as_object().unwrap().get("proof").is_none());
        assert_eq!(entry["versionId"], "v1");
    }

    #[test]
    fn set_version_id_writes_the_field() {
        let mut entry = json!({"versionId": "{SCID}"});
        set_version_id(&mut entry, "1-abcdef");
        assert_eq!(entry["versionId"], "1-abcdef");
    }

    #[test]
    fn append_proof_adds_the_proof_field() {
        let mut entry = json!({"versionId": "v1"});
        let proof = json!({"proofValue": "..."});
        append_proof(&mut entry, proof);
        assert!(entry["proof"].is_array());
        assert_eq!(entry["proof"][0]["proofValue"], "...");
    }
}
