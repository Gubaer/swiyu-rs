//! Checks that `swiyu-core` builds a did:webvh 1.0 genesis entry exactly as
//! DID Toolbox 2.3.0 does in the SWIYU Sandbox.
//!
//! The fixture `valid_webvh_log.jsonl` is a log the Toolbox generated and the
//! SWIYU Sandbox Identifier Registry accepted. Its private keys are not
//! available, so the proof cannot be reproduced; instead the test rebuilds
//! the unsigned entry from the fixture's public keys, timestamp and DID, and
//! requires the same SCID, the same entry hash and the same entry body. The
//! proof itself is covered by the verifier tests in `didlog::verify`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

use swiyu_core::diddoc::public_keys::P256PublicKey;
use swiyu_core::didlog::entry_edits::{set_version_id, strip_proof_slot};
use swiyu_core::didlog::scid::{derive_entry_hash, derive_scid};
use swiyu_core::didlog::{DIDLogEntry, LogEntryFormat};

const FIXTURE: &str = include_str!("fixtures/valid_webvh_log.jsonl");
const DID_PLACEHOLDER: &str = "did:webvh:{SCID}:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:2b8e9049-1505-49a7-bcc1-a2bc73a987b8";

fn fixture_entry() -> Value {
    serde_json::from_str(FIXTURE.trim()).expect("fixture is one JSON line")
}

fn p256_key_of(entry: &Value, index: usize) -> P256PublicKey {
    let jwk = &entry["state"]["verificationMethod"][index]["publicKeyJwk"];
    let decode = |field: &str| -> [u8; 32] {
        let encoded = jwk[field].as_str().expect("coordinate is a string");
        URL_SAFE_NO_PAD
            .decode(encoded)
            .expect("coordinate is base64url")
            .try_into()
            .expect("coordinate is 32 bytes")
    };
    P256PublicKey {
        x: decode("x"),
        y: decode("y"),
    }
}

fn rebuild_preliminary_entry(fixture: &Value) -> Value {
    let update_key = fixture["parameters"]["updateKeys"][0].as_str().unwrap();
    let version_time = fixture["versionTime"].as_str().unwrap();
    let entry = DIDLogEntry::new_genesis(
        &LogEntryFormat::WebVH10,
        update_key,
        DID_PLACEHOLDER,
        &p256_key_of(fixture, 0),
        &p256_key_of(fixture, 1),
        version_time,
    );
    let mut preliminary = Value::from(entry);
    strip_proof_slot(&mut preliminary, &LogEntryFormat::WebVH10);
    preliminary
}

#[test]
fn genesis_entry_matches_did_toolbox() {
    let fixture = fixture_entry();
    let preliminary = rebuild_preliminary_entry(&fixture);

    let scid = derive_scid(&preliminary);
    assert_eq!(scid, fixture["parameters"]["scid"].as_str().unwrap());

    let with_scid: Value =
        serde_json::from_str(&preliminary.to_string().replace("{SCID}", &scid)).unwrap();
    let entry_hash = derive_entry_hash(&with_scid);
    let version_id = format!("1-{entry_hash}");
    assert_eq!(version_id, fixture["versionId"].as_str().unwrap());

    let mut rebuilt = with_scid;
    set_version_id(&mut rebuilt, &version_id, &LogEntryFormat::WebVH10);
    let mut expected = fixture.clone();
    strip_proof_slot(&mut expected, &LogEntryFormat::WebVH10);
    assert_eq!(rebuilt, expected);
}

#[test]
fn fixture_round_trips_through_the_typed_model() {
    let fixture = fixture_entry();
    let entry = DIDLogEntry::try_from(&fixture).expect("fixture parses");
    assert_eq!(entry.format(), &LogEntryFormat::WebVH10);
    assert_eq!(Value::from(entry), fixture);
}
