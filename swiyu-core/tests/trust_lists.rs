//! Checks the two trust lists against the real ones from the SWIYU Sandbox
//! (Public Beta) trust registry.
//!
//! Fixtures:
//! - `protected_issuance_trust_list.jwt` and `non_compliance_trust_list.jwt`,
//!   fetched on 2026-12-23. The latter lists no actor.
//! - `trust_statement_issuer_did.jsonl`: the DID log of the trust statement
//!   issuer, which signed both, fetched on 2026-12-10.
//!
//! Nothing is fetched. Validity period and revocation are not checked.

use std::str::FromStr;

use swiyu_core::didlog::DIDLog;
use swiyu_core::jws::VerifyingKey;
use swiyu_core::truststatement::{TrustList, TrustStatement, TrustStatementError};

const PROTECTED_ISSUANCE: &str = include_str!("fixtures/protected_issuance_trust_list.jwt");
const NON_COMPLIANCE: &str = include_str!("fixtures/non_compliance_trust_list.jwt");
const ISSUER_LOG: &str = include_str!("fixtures/trust_statement_issuer_did.jsonl");

fn list(fixture: &str) -> TrustList {
    fixture.trim().parse().expect("the fixture is a valid list")
}

#[test]
fn real_lists_are_parsed() {
    let TrustList::ProtectedIssuance(protected) = list(PROTECTED_ISSUANCE) else {
        panic!("expected the protected issuance trust list");
    };
    assert_eq!(
        protected.vct_values,
        [
            "https://trust-reg.trust-infra.swiyu-int.admin.ch/api/v1/vc-schema/betaid-sdjwt",
            "urn:vct:ch.admin.bcs.betaid"
        ]
    );

    let TrustList::NonCompliance(non_compliance) = list(NON_COMPLIANCE) else {
        panic!("expected the non-compliance trust list");
    };
    assert!(non_compliance.non_compliant_actors.is_empty());
}

#[test]
fn a_list_is_not_a_statement_about_a_did() {
    assert!(matches!(
        TrustStatement::from_str(NON_COMPLIANCE.trim()),
        Err(TrustStatementError::UnknownTyp(_))
    ));
}

#[test]
fn real_list_signatures_verify_with_the_issuer_key() {
    let log = DIDLog::from_str(ISSUER_LOG).unwrap();
    for fixture in [PROTECTED_ISSUANCE, NON_COMPLIANCE] {
        let list = list(fixture);
        let envelope = list.envelope();
        log.verify(envelope.issuer())
            .expect("the issuer's DID log verifies");
        let document = log.did_doc().unwrap().unwrap();
        let method = document
            .verification_method_by_id(&envelope.kid.to_string())
            .expect("the issuer's DID document lists the list's kid");

        VerifyingKey::try_from(method)
            .unwrap()
            .verify(envelope.signing_input.as_bytes(), &envelope.signature)
            .expect("the issuer signed the list");
    }
}
