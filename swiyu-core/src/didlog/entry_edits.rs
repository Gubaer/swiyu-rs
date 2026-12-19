//! Small mutators that edit a serialised DID log entry in place
//! during the SCID/entry-hash/proof derivation pipeline.
//!
//! They operate on `serde_json::Value` rather than the typed
//! `DIDLogEntry` because the pipeline is bytes-sensitive: the SCID
//! is derived by string-replacing `{SCID}` in the JSON text, the
//! entry hash is computed over a specific serialised form, and the
//! proof signs over a serialised view of the document. Going
//! through the typed model would invalidate any hash already
//! computed over a prior form.
//!
//! [`finish_genesis_entry`] and [`finish_update_entry`] hold the rules
//! for signing, so callers never decide themselves what a proof covers.
//!
//! Pure: no I/O, no async, no dependence on any specific keystore.
//! Callers — `swiyu-cli` for CLI flows, `swiyu-issuer` for the
//! issuer-management task flow — splice these in between the
//! typed `DIDLogEntry` constructors and the final serialised entry.

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

use super::DIDLogEntry;
use super::scid::{derive_entry_hash, derive_scid};
use crate::did::SCID_PLACEHOLDER;
use crate::diddoc::public_keys::ed25519_verifying_key_to_multikey;
use crate::key_id::KeyId;
use crate::proof::{Cryptosuite, DataIntegrityProof, ProofConfig, ProofPurpose};

/// Removes the `proof` field from a serialised entry so the SCID and
/// entryHash can be computed over the preliminary form.
pub fn strip_proof_slot(entry: &mut Value) {
    if let Some(obj) = entry.as_object_mut() {
        obj.remove("proof");
    }
}

/// Sets the `versionId` field of a serialised entry.
pub fn set_version_id(entry: &mut Value, version_id: &str) {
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
    let multikey = ed25519_verifying_key_to_multikey(signing_key.verifying_key().as_bytes());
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

pub(crate) fn replace_in_strings(value: &mut Value, from: &str, to: &str) {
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
    use crate::proof::eddsa_jcs_2022_hash;
    use ed25519_dalek::Verifier;
    use std::str::FromStr;

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn verify(document: &Value, proof: &Value) {
        let mut config = proof.clone();
        config.as_object_mut().unwrap().remove("proofValue");
        let signature = DataIntegrityProof::try_from(proof)
            .unwrap()
            .decode_signature()
            .unwrap();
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
            &DID::from_str("did:webvh:{SCID}:example.com").unwrap(),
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
