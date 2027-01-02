//! Checks `IdentityTrustStatement` against a real Trust Protocol 2.0
//! statement from the SWIYU Sandbox (Public Beta) trust registry.
//!
//! Fixtures, both fetched on 2026-12-10:
//! - `identity_trust_statement.jwt`: the identity trust statement of the
//!   "Beta Credential Service", from `/api/v2/identity-trust-statement/`.
//! - `trust_statement_issuer_did.jsonl`: the DID log of the trust statement
//!   issuer named in the Swiss Profile Trust, which signed the statement.
//!
//! Nothing is fetched. The test verifies the issuer's DID log and checks the
//! signature over the parsed `signing_input`. That proves the parser hands the
//! verifier the exact bytes the issuer signed. Validity period and revocation
//! are not checked: the fixture expires, and its status list is not part of the
//! fixtures.

use std::str::FromStr;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use swiyu_core::DID;
use swiyu_core::didlog::{DIDLog, IssuerSignatureError, VerifiedDIDLog};
use swiyu_core::truststatement::{IdentityTrustStatement, RegistryId, ValidityPeriod};

const STATEMENT: &str = include_str!("fixtures/identity_trust_statement.jwt");
const ISSUER_LOG: &str = include_str!("fixtures/trust_statement_issuer_did.jsonl");
const ISSUER: &str = "did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:4c131dc4-ced1-454b-bbd4-9401c7512e37";

fn statement() -> IdentityTrustStatement {
    STATEMENT
        .parse()
        .expect("the fixture is a valid identity trust statement")
}

fn issuer_log() -> VerifiedDIDLog {
    DIDLog::from_str(ISSUER_LOG)
        .unwrap()
        .verify(&DID::from_str(ISSUER).unwrap())
        .expect("the issuer's DID log verifies")
}

#[test]
fn real_statement_is_parsed() {
    let statement = statement();

    assert_eq!(statement.envelope().issuer().to_string(), ISSUER);
    assert_eq!(
        statement.envelope().kid().to_string(),
        format!("{ISSUER}#trust-statement-issuer-int-prod-assertion-01")
    );
    assert_eq!(
        statement.envelope().profile_version(),
        "swiss-profile-trust:1.0.0"
    );
    assert_eq!(
        statement.subject().to_string(),
        "did:webvh:QmdPxnNc9MzGYZ6qcHuvi8YpDVYWW7mmefnCTPcKapNEL5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:5f8a3c95-1772-4ebf-ada0-c88bafb258e1"
    );
    assert_eq!(
        statement.envelope().jti(),
        "4c2026fb-954d-4c29-ae02-d030bd35e5e8"
    );
    assert_eq!(
        statement.envelope().validity(),
        ValidityPeriod {
            iat: 1796209749,
            nbf: Some(1796209749),
            exp: 1811930949,
        }
    );
    assert_eq!(statement.entity_name().default, "Beta Credential Service");
    assert!(statement.entity_name().localized.is_empty());
    assert!(statement.is_state_actor());
    assert_eq!(
        statement.registry_ids(),
        vec![RegistryId {
            type_: "UID".into(),
            value: "CHE-444.796.174".into()
        }]
    );
    assert_eq!(statement.status().type_(), None);
    assert_eq!(statement.status().idx(), 23);
    assert_eq!(
        statement.status().uri(),
        "https://status-reg.trust-infra.swiyu-int.admin.ch/api/v1/statuslist/68e099e5-9794-48be-af52-24505c4ed830.jwt"
    );
}

#[test]
fn real_statement_signature_verifies_with_the_issuer_key() {
    statement()
        .envelope()
        .verify_signature(&issuer_log())
        .expect("the issuer signed the statement");
}

#[test]
fn altered_statement_does_not_verify() {
    let segments: Vec<&str> = STATEMENT.trim().split('.').collect();
    let [header, payload, signature] = segments[..] else {
        panic!("the fixture is a compact JWS");
    };
    let payload = String::from_utf8(URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    let altered_payload = payload.replace("Beta Credential Service", "Another Service");
    let altered_payload = URL_SAFE_NO_PAD.encode(altered_payload);

    let statement: IdentityTrustStatement = format!("{header}.{altered_payload}.{signature}")
        .parse()
        .unwrap();

    assert_eq!(statement.entity_name().default, "Another Service");
    assert!(matches!(
        statement.envelope().verify_signature(&issuer_log()),
        Err(IssuerSignatureError::SignatureMismatch)
    ));
}
