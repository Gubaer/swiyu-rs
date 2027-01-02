// Fixtures shared by the tests of the `trust` commands.

use std::str::FromStr;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use reqwest::blocking::Client;
use serde_json::{Value, json};
use swiyu_core::did::DID;
use swiyu_core::didlog::DIDLog;
use swiyu_core::statuslist::{StatusList, StatusValue};
use swiyu_core::truststatement::IdentityTrustStatement;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::checks::VerifyContext;
use crate::cmd::block_on;

pub(crate) const SUBJECT: &str =
    "did:webvh:QmSubjectxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:actor.example.com";
pub(crate) const ISSUER: &str =
    "did:webvh:QmUDAWNjsG9ZPLYqcqScPJR3q6jcFXcw7pAEi9yFefRKB4:trust.example.com";
// The DID log of `ISSUER`, with the keys that `issuer_update_key` and `trusted_issuer` return.
const ISSUER_LOG: &str = include_str!("../../../tests/fixtures/trusted_issuer_did.jsonl");
pub(crate) const ISSUER_KEY_ID: &str =
    "did:webvh:QmUDAWNjsG9ZPLYqcqScPJR3q6jcFXcw7pAEi9yFefRKB4:trust.example.com#assert-key-01";
pub(crate) const NOW: u64 = 1_790_000_000;
// The slot of the status list that `build_identity_statement_jwt` points to.
pub(crate) const STATUS_INDEX: u64 = 7;

pub(crate) fn did(text: &str) -> DID {
    DID::from_str(text).unwrap()
}

// Builds an identity trust statement (Trust Protocol 2.0) about `subject`, issued by `ISSUER`.
// `payload_overrides` replace or add payload claims. The signature segment is junk.
pub(crate) fn build_identity_statement_jwt(subject: &str, payload_overrides: Value) -> String {
    let header = json!({
        "typ": "swiyu-identity-trust-statement+jwt",
        "profile_version": "swiss-profile-trust:1.0.0",
        "alg": "ES256",
        "kid": ISSUER_KEY_ID,
    });
    let mut payload = json!({
        "sub": subject,
        "jti": "07f289d5-8b1f-4604-bf72-53bdcb71ee05",
        "iat": 1776683538u64,
        "exp": 1798761600u64,
        "status": {
            "status_list": {
                "idx": STATUS_INDEX,
                "uri": "https://status-reg.example.com/api/v1/statuslist/abc.jwt",
            }
        },
        "entity_name": "Example AG",
        "is_state_actor": false,
    });
    if let Some(overrides) = payload_overrides.as_object() {
        for (claim, value) in overrides {
            payload[claim] = value.clone();
        }
    }
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
    let signature_b64 = URL_SAFE_NO_PAD.encode(b"junk-signature-not-verified");
    format!("{header_b64}.{payload_b64}.{signature_b64}")
}

// Builds a verification query public statement about `SUBJECT`, issued by `ISSUER` and signed with
// `key`.
pub(crate) fn build_verification_query_jwt(
    scope: &str,
    payload_overrides: Value,
    key: &SigningKey,
) -> String {
    let header = json!({
        "typ": "swiyu-verification-query-public-statement+jwt",
        "profile_version": "swiss-profile-trust:1.0.0",
        "alg": "ES256",
        "kid": ISSUER_KEY_ID,
    });
    let mut payload = json!({
        "sub": SUBJECT,
        "jti": "ec2e8970-f646-4e43-9978-9834a2bd9587",
        "iat": NOW - 3600,
        "nbf": NOW - 3600,
        "exp": NOW + 3600,
        "purpose_name": "Age check",
        "purpose_name#de-CH": "Alterskontrolle",
        "purpose_description": "We check that you are over 18.",
        "request": {
            "type": "DCQL",
            "scope": scope,
            "query": {
                "credentials": [{
                    "id": "eid",
                    "format": "dc+sd-jwt",
                    "meta": { "vct_values": ["urn:vct:example", "example-sdjwt"] },
                    "claims": [{ "path": ["age_over_18"] }, { "path": ["address", "town"] }]
                }]
            }
        }
    });
    if let Some(overrides) = payload_overrides.as_object() {
        for (claim, value) in overrides {
            payload[claim] = value.clone();
        }
    }
    signed_jwt(&header, &payload, key)
}

// Builds a protected verification authorization about `SUBJECT`, issued by `ISSUER` and signed with
// `key`.
pub(crate) fn build_verification_authorization_jwt(
    authorized_fields: &[&str],
    status_list_url: &str,
    key: &SigningKey,
) -> String {
    build_statement_jwt(
        "swiyu-protected-verification-authorization-trust-statement+jwt",
        true,
        "authorized_fields",
        json!(authorized_fields),
        status_list_url,
        key,
    )
}

// Builds a protected issuance authorization about `SUBJECT`, issued by `ISSUER` and signed with
// `key`.
pub(crate) fn build_issuance_authorization_jwt(
    vct: &str,
    status_list_url: &str,
    key: &SigningKey,
) -> String {
    let can_issue = json!({
        "vct": vct,
        "vct_name": "Example ID",
        "vct_name#de-CH": "Beispiel-ID",
        "reason": "Official issuer",
    });
    build_statement_jwt(
        "swiyu-protected-issuance-authorization-trust-statement+jwt",
        true,
        "can_issue",
        can_issue,
        status_list_url,
        key,
    )
}

pub(crate) fn build_protected_issuance_list_jwt(
    vct_values: &[&str],
    status_list_url: &str,
    key: &SigningKey,
) -> String {
    build_statement_jwt(
        "swiyu-protected-issuance-trust-list-statement+jwt",
        false,
        "vct_values",
        json!(vct_values),
        status_list_url,
        key,
    )
}

pub(crate) fn build_non_compliance_list_jwt(
    actors: &[&str],
    status_list_url: &str,
    key: &SigningKey,
) -> String {
    let entries: Vec<Value> = actors
        .iter()
        .map(|actor| {
            json!({
                "actor": actor,
                "flagged_at": "2026-12-01T08:00:00Z",
                "reason": "Phishing",
                "reason#de-CH": "Phishing-Versuche",
            })
        })
        .collect();
    build_statement_jwt(
        "swiyu-non-compliance-trust-list-statement+jwt",
        false,
        "non_compliant_actors",
        json!(entries),
        status_list_url,
        key,
    )
}

// Builds a statement with a status list whose content is the single claim `claim`.
fn build_statement_jwt(
    typ: &str,
    has_subject: bool,
    claim: &str,
    value: Value,
    status_list_url: &str,
    key: &SigningKey,
) -> String {
    let header = json!({
        "typ": typ,
        "profile_version": "swiss-profile-trust:1.0.0",
        "alg": "ES256",
        "kid": ISSUER_KEY_ID,
    });
    let mut payload = json!({
        "sub": SUBJECT,
        "jti": "be671e25-444c-4dc1-8875-a52ffbdfc65e",
        "iat": NOW - 3600,
        "nbf": NOW - 3600,
        "exp": NOW + 3600,
        "status": { "status_list": { "idx": STATUS_INDEX, "uri": status_list_url } },
        claim: value,
    });
    if !has_subject {
        payload.as_object_mut().unwrap().remove("sub");
    }
    signed_jwt(&header, &payload, key)
}

pub(crate) fn statement(payload_overrides: Value) -> IdentityTrustStatement {
    build_identity_statement_jwt(SUBJECT, payload_overrides)
        .parse()
        .unwrap()
}

// Signs the entries of the DID log of `ISSUER`.
pub(crate) fn issuer_update_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_bytes(&[7; 32])
}

// A trusted issuer: its signing key, and a context that already holds its DID log, so that it is
// not fetched.
pub(crate) fn trusted_issuer() -> (SigningKey, VerifyContext) {
    let log = DIDLog::from_str(ISSUER_LOG)
        .unwrap()
        .verify(&did(ISSUER))
        .unwrap();
    let mut context = VerifyContext::new(Client::new());
    context.issuer_logs.insert(did(ISSUER), log);
    (SigningKey::from_slice(&[2; 32]).unwrap(), context)
}

pub(crate) fn sign(signing_input: &str, key: &SigningKey) -> Vec<u8> {
    let signature: Signature = key.sign(signing_input.as_bytes());
    signature.to_bytes().to_vec()
}

pub(crate) fn signed_statement(status_list_url: &str, key: &SigningKey) -> IdentityTrustStatement {
    build_signed_identity_statement_jwt(SUBJECT, status_list_url, key)
        .parse()
        .unwrap()
}

// Like `build_identity_statement_jwt`, but signed with `key`.
pub(crate) fn build_signed_identity_statement_jwt(
    subject: &str,
    status_list_url: &str,
    key: &SigningKey,
) -> String {
    let overrides = json!({
        "status": { "status_list": { "idx": STATUS_INDEX, "uri": status_list_url } }
    });
    let jwt = build_identity_statement_jwt(subject, overrides);
    let (signing_input, _junk_signature) = jwt.rsplit_once('.').unwrap();
    let signature = URL_SAFE_NO_PAD.encode(sign(signing_input, key));
    format!("{signing_input}.{signature}")
}

pub(crate) fn status_list_header() -> Value {
    json!({ "typ": "statuslist+jwt", "alg": "ES256", "kid": ISSUER_KEY_ID })
}

pub(crate) fn status_list_payload(url: &str, status: StatusValue) -> Value {
    let mut list = StatusList::new(2, 16).unwrap();
    list.set_at(STATUS_INDEX, status).unwrap();
    json!({
        "sub": url,
        "nbf": NOW - 3600,
        "exp": NOW + 3600,
        "status_list": Value::from(&list),
    })
}

pub(crate) fn signed_jwt(header: &Value, payload: &Value, key: &SigningKey) -> String {
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(payload.to_string())
    );
    let signature = URL_SAFE_NO_PAD.encode(sign(&signing_input, key));
    format!("{signing_input}.{signature}")
}

// Serves a status list signed with `key`. It is issued for the URL of the server, which is only
// known once the server runs.
pub(crate) fn serve_status_list(status: StatusValue, key: &SigningKey) -> MockServer {
    block_on(async {
        let server = MockServer::start().await;
        let payload = status_list_payload(&server.uri(), status);
        let jwt = signed_jwt(&status_list_header(), &payload, key);
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string(jwt))
            .expect(1)
            .mount(&server)
            .await;
        server
    })
}

// The server fails the test if it is not called exactly `expected_calls` times.
pub(crate) fn serve(response: ResponseTemplate, expected_calls: u64) -> MockServer {
    block_on(async {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(response)
            .expect(expected_calls)
            .mount(&server)
            .await;
        server
    })
}
