//! Checks `IdentityTrustStatement` against a real Trust Protocol 2.0
//! statement from the SWIYU Sandbox (Public Beta) trust registry.
//!
//! Fixtures, both fetched on 2026-12-10:
//! - `identity_trust_statement.jwt`: the identity trust statement of the
//!   "Beta Credential Service", from `/api/v2/identity-trust-statement/`.
//! - `trust_statement_issuer_did.jsonl`: the DID log of the trust statement
//!   issuer named in the Swiss Profile Trust, which signed the statement.
//!
//! Nothing is fetched. The test verifies the issuer's DID log, takes the key
//! the statement's `kid` names, and checks the signature over the parsed
//! `signing_input`. That proves the parser hands the verifier the exact bytes
//! the issuer signed. Validity period and revocation are not checked: the
//! fixture expires, and its status list is not part of the fixtures.

use std::str::FromStr;

use swiyu_core::did::DID;
use swiyu_core::diddoc::{DIDDoc, PublicKey};
use swiyu_core::didlog::verify::verify_log;
use swiyu_core::didlog::{DIDDocState, DIDLog};
use swiyu_core::jws::VerifyingKey;
use swiyu_core::truststatement::{IdentityTrustStatement, RegistryId};

const STATEMENT: &str = include_str!("fixtures/identity_trust_statement.jwt");
const ISSUER_LOG: &str = include_str!("fixtures/trust_statement_issuer_did.jsonl");
const ISSUER: &str = "did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:4c131dc4-ced1-454b-bbd4-9401c7512e37";

fn statement() -> IdentityTrustStatement {
    STATEMENT
        .parse()
        .expect("the fixture is a valid identity trust statement")
}

fn issuer_key(kid: &str) -> VerifyingKey {
    let did = DID::from_str(ISSUER).unwrap();
    let log = DIDLog::try_from_jsonl(ISSUER_LOG).unwrap();
    verify_log(&log, &did).expect("the issuer's DID log verifies");
    let DIDDocState::Value(document) = log.entries().last().unwrap().did_doc_state() else {
        panic!("the issuer's DID log holds a full document");
    };
    let document = DIDDoc::try_from(document).unwrap();
    let method = document
        .verification_method()
        .iter()
        .find(|method| method.id() == kid)
        .expect("the issuer's DID document lists the statement's kid");
    let PublicKey::Jwk(jwk) = method.public_key() else {
        panic!("the issuer key is a JWK");
    };
    VerifyingKey::try_from(jwk.as_ref()).unwrap()
}

#[test]
fn real_statement_is_parsed() {
    let statement = statement();

    assert_eq!(statement.issuer(), ISSUER);
    assert_eq!(
        statement.kid,
        format!("{ISSUER}#trust-statement-issuer-int-prod-assertion-01")
    );
    assert_eq!(statement.profile_version, "swiss-profile-trust:1.0.0");
    assert_eq!(
        statement.sub,
        "did:webvh:QmdPxnNc9MzGYZ6qcHuvi8YpDVYWW7mmefnCTPcKapNEL5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:5f8a3c95-1772-4ebf-ada0-c88bafb258e1"
    );
    assert_eq!(statement.jti, "4c2026fb-954d-4c29-ae02-d030bd35e5e8");
    assert_eq!(statement.iat, 1796209749);
    assert_eq!(statement.nbf, Some(1796209749));
    assert_eq!(statement.exp, 1811930949);
    assert_eq!(statement.entity_name, "Beta Credential Service");
    assert!(statement.entity_name_localized.is_empty());
    assert!(statement.is_state_actor);
    assert_eq!(
        statement.registry_ids,
        vec![RegistryId {
            type_: "UID".into(),
            value: "CHE-444.796.174".into()
        }]
    );
    assert_eq!(statement.status.type_(), None);
    assert_eq!(statement.status.idx(), 23);
    assert_eq!(
        statement.status.uri(),
        "https://status-reg.trust-infra.swiyu-int.admin.ch/api/v1/statuslist/68e099e5-9794-48be-af52-24505c4ed830.jwt"
    );
}

#[test]
fn real_statement_signature_verifies_with_the_issuer_key() {
    let statement = statement();
    let key = issuer_key(&statement.kid);

    key.verify(statement.signing_input.as_bytes(), &statement.signature)
        .expect("the issuer signed the statement");
}

#[test]
fn altered_signing_input_does_not_verify() {
    let statement = statement();
    let key = issuer_key(&statement.kid);
    let altered = format!("{}A", statement.signing_input);

    assert!(
        key.verify(altered.as_bytes(), &statement.signature)
            .is_err()
    );
}
