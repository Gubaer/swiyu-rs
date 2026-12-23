//! Checks `VerificationQueryPublicStatement` against a real statement from the
//! SWIYU Sandbox (Public Beta) trust registry.
//!
//! Fixtures, both fetched on 2026-12-23:
//! - `verification_query_public_statement.jwt`: from
//!   `/api/v2/verification-query-public-statement/`. Its DCQL query has members
//!   the parser does not model (`credential_sets`, `trusted_authorities`).
//! - `transparency_statement_issuer_did.jsonl`: the DID log of the public
//!   transparency statement issuer, which signed the statement.
//!
//! Nothing is fetched. The validity period is not checked: the fixture expires.

use std::str::FromStr;

use swiyu_core::didlog::DIDLog;
use swiyu_core::jws::VerifyingKey;
use swiyu_core::truststatement::{TrustStatement, VerificationQueryPublicStatement};

const STATEMENT: &str = include_str!("fixtures/verification_query_public_statement.jwt");
const ISSUER_LOG: &str = include_str!("fixtures/transparency_statement_issuer_did.jsonl");

fn statement() -> VerificationQueryPublicStatement {
    STATEMENT
        .trim()
        .parse()
        .expect("the fixture is a valid verification query public statement")
}

#[test]
fn real_statement_is_parsed() {
    let statement = statement();

    assert_eq!(
        statement.envelope.kid.to_string(),
        "did:webvh:QmNTHuhETA3u2ypoujoaEMaZGKf5HpPwkV6ktfgzu7JzMp:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:5e5de412-0e7d-4982-a0ed-bd55a0f25a04#public-transparency-issuer-int-prod-assertion-01"
    );
    assert_eq!(
        statement.sub.to_string(),
        "did:webvh:QmQeJSCBwz29MmNSKcXqUiLCWC63wHuAoLEJKReesB2Uk6:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:a39e0292-5394-459a-80ce-7e73e99f5aac"
    );
    assert_eq!(statement.purpose_name.default, "Swiss Beta-ID");
    assert_eq!(
        statement.purpose_description.localized["fr"],
        "Vérification de Swiss Beta-ID"
    );
    assert_eq!(
        statement.request.scope,
        "dc_5edd87251ab5903ea428437993d49bed"
    );
    let credential = &statement.request.query.credentials[0];
    assert_eq!(credential.id, "cred_0");
    assert_eq!(
        credential.meta.vct_values,
        ["urn:vct:ch.admin.bcs.betaid", "betaid-sdjwt"]
    );
    let claims: Vec<String> = credential
        .claims
        .iter()
        .map(|claim| claim.path.to_string())
        .collect();
    assert_eq!(
        claims,
        ["age_over_18", "family_name", "given_name", "expiry_date"]
    );
    assert_eq!(statement.check_content(), Ok(()));
}

#[test]
fn real_statement_signature_verifies_with_the_issuer_key() {
    let envelope = statement().envelope;
    let log = DIDLog::from_str(ISSUER_LOG).unwrap();
    log.verify(envelope.issuer())
        .expect("the issuer's DID log verifies");
    let document = log.did_doc().unwrap().unwrap();
    let method = document
        .verification_method_by_id(&envelope.kid.to_string())
        .expect("the issuer's DID document lists the statement's kid");

    VerifyingKey::try_from(method)
        .unwrap()
        .verify(envelope.signing_input.as_bytes(), &envelope.signature)
        .expect("the issuer signed the statement");
}

#[test]
fn the_statement_type_is_taken_from_the_typ() {
    let query = TrustStatement::from_str(STATEMENT.trim()).unwrap();
    assert!(matches!(query, TrustStatement::VerificationQuery(_)));
    assert!(query.status().is_none());

    let identity =
        TrustStatement::from_str(include_str!("fixtures/identity_trust_statement.jwt")).unwrap();
    assert!(matches!(identity, TrustStatement::Identity(_)));
    assert!(identity.status().is_some());
}
