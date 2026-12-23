//! Checks the protected authorization trust statements against real statements
//! from the SWIYU Sandbox (Public Beta) trust registry.
//!
//! Fixtures:
//! - `protected_verification_authorization.jwt` and
//!   `protected_issuance_authorization.jwt`: statements about the "Beta
//!   Credential Service", fetched on 2026-12-23.
//! - `trust_statement_issuer_did.jsonl`: the DID log of the trust statement
//!   issuer, which signed both, fetched on 2026-12-10.
//!
//! Nothing is fetched. Validity period and revocation are not checked.

use std::str::FromStr;

use swiyu_core::didlog::DIDLog;
use swiyu_core::jws::VerifyingKey;
use swiyu_core::truststatement::TrustStatement;

const VERIFICATION: &str = include_str!("fixtures/protected_verification_authorization.jwt");
const ISSUANCE: &str = include_str!("fixtures/protected_issuance_authorization.jwt");
const ISSUER_LOG: &str = include_str!("fixtures/trust_statement_issuer_did.jsonl");

fn statement(fixture: &str) -> TrustStatement {
    fixture
        .trim()
        .parse()
        .expect("the fixture is a valid statement")
}

#[test]
fn real_verification_authorization_is_parsed() {
    let TrustStatement::VerificationAuthorization(statement) = statement(VERIFICATION) else {
        panic!("expected a verification authorization");
    };
    assert_eq!(
        statement.authorized_fields,
        ["personal_administrative_number"]
    );
    assert_eq!(statement.check_content(), Ok(()));
}

#[test]
fn real_issuance_authorization_is_parsed() {
    let TrustStatement::IssuanceAuthorization(statement) = statement(ISSUANCE) else {
        panic!("expected an issuance authorization");
    };
    assert_eq!(statement.vct, "urn:vct:ch.admin.bcs-intg.betaid");
    assert_eq!(statement.vct_name.default, "Beta-ID");
    let reason = statement.reason.as_ref().unwrap();
    assert_eq!(
        reason.localized["en-GB"],
        "Official exhibitor at Beta-ID for testing purposes"
    );
    assert_eq!(statement.check_content(), Ok(()));
}

#[test]
fn real_statement_signatures_verify_with_the_issuer_key() {
    let log = DIDLog::from_str(ISSUER_LOG).unwrap();
    for fixture in [VERIFICATION, ISSUANCE] {
        let statement = statement(fixture);
        let envelope = statement.envelope();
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
        assert!(statement.status().is_some());
    }
}
