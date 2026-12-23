use std::fs;
use std::path::PathBuf;

use clap::ValueEnum;
use swiyu_core::did::DID;
use swiyu_core::didlog::DIDLog;
use swiyu_core::truststatement::{
    PURPOSE_DESCRIPTION_MAX_CHARS, PURPOSE_NAME_MAX_CHARS, TrustStatement,
    VerificationQueryPublicStatement,
};
use swiyu_registries::trust::TrustRegistryClient;

use crate::cmd::block_on;
use crate::cmd::didlog::{DIDLogSource, LogError, PersistedDIDLog};
use crate::cmd::http;
use crate::keystore::{DIDTarget, KeyStore};
use crate::terminal;
use crate::unix_time;

use super::checks::{
    Check, VerifyContext, check_freshness, check_issuer, check_status, verify_signature,
};
use super::{StatementType, TrustError, parse_statements};

pub use super::TrustError as VerifyError;

pub struct VerifyArgs {
    pub did: Option<DIDTarget>,
    pub jwt: Option<String>,
    pub jwt_file: Option<PathBuf>,
    pub trust_registry_url: Option<String>,
    pub trust_issuer: Option<DID>,
    pub transparency_issuer: Option<DID>,
}

impl VerifyArgs {
    // The DID that must have signed the statements of this type.
    fn expected_issuer(&self, statement_type: StatementType) -> Result<&DID, VerifyError> {
        match statement_type {
            StatementType::Identity => self
                .trust_issuer
                .as_ref()
                .ok_or(TrustError::TrustIssuerMissing),
            StatementType::VerificationQuery => self
                .transparency_issuer
                .as_ref()
                .ok_or(TrustError::TransparencyIssuerMissing),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyOutcome {
    Trusted,
    Untrusted,
}

pub fn cmd_verify(store: &KeyStore, args: VerifyArgs) -> Result<VerifyOutcome, VerifyError> {
    let did = match &args.did {
        Some(target) => Some(store.resolve_did(target)?),
        None => None,
    };
    let jwt = match (&args.jwt, &args.jwt_file) {
        (Some(jwt), _) => Some(jwt.clone()),
        (None, Some(path)) => {
            let text = fs::read_to_string(path).map_err(|source| TrustError::ReadJwt {
                path: path.clone(),
                source,
            })?;
            Some(text)
        }
        (None, None) => None,
    };
    match (jwt, did) {
        (Some(jwt), did) => verify_jwt(jwt.trim(), did.as_ref(), &args),
        (None, Some(did)) => verify_did(&did, &args),
        (None, None) => Err(TrustError::NothingToVerify),
    }
}

// Verifies everything the trust registry says about `did`. Whether the entity is trusted depends on
// the identity trust statements only: a verification query is published on the verifier's request
// and says nothing about who the verifier is.
fn verify_did(did: &DID, args: &VerifyArgs) -> Result<VerifyOutcome, VerifyError> {
    let base_url = args
        .trust_registry_url
        .as_ref()
        .ok_or(TrustError::TrustRegistryUrlMissing)?;
    let trust_issuer = args.expected_issuer(StatementType::Identity)?;
    let transparency_issuer = args.expected_issuer(StatementType::VerificationQuery)?;

    let client = TrustRegistryClient::new(base_url.clone())?;
    let mut statements = Vec::new();
    for &statement_type in StatementType::value_variants() {
        let jwts = block_on(client.fetch_statements(statement_type.into(), did, false))?;
        statements.extend(parse_statements(statement_type, &jwts)?);
    }

    // Without a statement the entity is untrusted, whatever the status of its DID.
    let did_status_check = if statements.is_empty() {
        None
    } else {
        let subject_log = PersistedDIDLog::load(DIDLogSource::Did(did.clone()));
        Some(check_did_status(did, subject_log)?)
    };

    let mut context = VerifyContext::new(http::https_client()?);
    let now = unix_time::now();
    let mut reports = Vec::with_capacity(statements.len());
    for statement in &statements {
        let expected_issuer = args.expected_issuer(statement.into())?;
        reports.push(verify_one(
            statement,
            expected_issuer,
            Some(did),
            now,
            &mut context,
        )?);
    }

    println!("Trust registry statements for {did}");
    println!("Trust issuer:         {trust_issuer}");
    println!("Transparency issuer:  {transparency_issuer}");
    if let Some(check) = &did_status_check {
        terminal::print_line(&format!(
            "DID status:           {} {}",
            check.marker(),
            check.message()
        ));
    }
    print_sections(&reports);
    println!();

    let did_is_active = did_status_check.is_none_or(|check| check.passed());
    let (outcome, verdict) = entity_verdict(did_is_active, &reports);
    println!("Verdict: {verdict}");
    Ok(outcome)
}

// Verifies a single statement, whose type is taken from its `typ`.
fn verify_jwt(
    jwt: &str,
    subject: Option<&DID>,
    args: &VerifyArgs,
) -> Result<VerifyOutcome, VerifyError> {
    let statement: TrustStatement = jwt.parse().map_err(TrustError::Jwt)?;
    let expected_issuer = args.expected_issuer((&statement).into())?;
    let mut context = VerifyContext::new(http::https_client()?);
    let report = verify_one(
        &statement,
        expected_issuer,
        subject,
        unix_time::now(),
        &mut context,
    )?;

    println!("Expected issuer:      {expected_issuer}");
    println!();
    print_report(1, &report);
    println!();
    if report.passed() {
        println!("Verdict: the statement is valid.");
        Ok(VerifyOutcome::Trusted)
    } else {
        println!("Verdict: the statement is not valid.");
        Ok(VerifyOutcome::Untrusted)
    }
}

// ── Verification ─────────────────────────────────────────────────────────────

#[derive(Debug)]
struct Report<'s> {
    statement: &'s TrustStatement,
    issuer_check: Check,
    // `None` if the statement may be about any DID.
    subject_check: Option<Check>,
    signature_check: Check,
    freshness_check: Check,
    // `None` for a type without status list.
    status_check: Option<Check>,
    // `None` for a type without rules for its content.
    content_check: Option<Check>,
}

impl Report<'_> {
    // The checks that apply to the statement, with their labels.
    fn checks(&self) -> Vec<(&'static str, &Check)> {
        let mut checks = vec![("issuer:", &self.issuer_check)];
        if let Some(check) = &self.subject_check {
            checks.push(("subject:", check));
        }
        checks.push(("signature:", &self.signature_check));
        checks.push(("freshness:", &self.freshness_check));
        if let Some(check) = &self.status_check {
            checks.push(("status:", check));
        }
        if let Some(check) = &self.content_check {
            checks.push(("content:", check));
        }
        checks
    }

    fn passed(&self) -> bool {
        self.checks().iter().all(|(_, check)| check.passed())
    }
}

fn verify_one<'s>(
    statement: &'s TrustStatement,
    expected_issuer: &DID,
    subject: Option<&DID>,
    now: u64,
    context: &mut VerifyContext,
) -> Result<Report<'s>, VerifyError> {
    let envelope = statement.envelope();
    let issuer_check = check_issuer(envelope, expected_issuer);

    // The issuer's key is only fetched for an issuer that is trusted anyway.
    let signature_check = if issuer_check.passed() {
        verify_signature(envelope, context)?
    } else {
        Check::Skip("(issuer mismatch)".into())
    };

    // The status list is only meaningful if the signature is trusted.
    let status_check = match statement.status() {
        None => None,
        Some(pointer) if signature_check.passed() => {
            Some(check_status(pointer, expected_issuer, now, context)?)
        }
        Some(_) => Some(Check::Skip(
            "(would only matter if signature were trusted)".into(),
        )),
    };

    let content_check = match statement {
        TrustStatement::Identity(_) => None,
        TrustStatement::VerificationQuery(statement) => Some(check_content(statement)),
    };

    Ok(Report {
        statement,
        issuer_check,
        subject_check: subject.map(|subject| check_subject(statement, subject)),
        signature_check,
        freshness_check: check_freshness(&envelope.validity, now),
        status_check,
        content_check,
    })
}

// A log that was received but is invalid says something about the DID and fails the check. A log
// that could not be fetched says nothing about it, so that is an error instead of a verdict.
fn check_did_status(
    subject: &DID,
    subject_log: Result<PersistedDIDLog, LogError>,
) -> Result<Check, VerifyError> {
    match subject_log {
        Ok(persisted) => Ok(did_status(&persisted.log)),
        Err(error @ (LogError::LogParse(_) | LogError::Verification(_))) => {
            Ok(Check::Fail(error.to_string()))
        }
        Err(source) => Err(VerifyError::SubjectResolution {
            did: Box::new(subject.clone()),
            source: Box::new(source),
        }),
    }
}

fn did_status(log: &DIDLog) -> Check {
    match log.entries().last() {
        None => Check::Fail("the DID log is empty".into()),
        Some(latest) if latest.is_deactivation() => Check::Fail(format!(
            "deactivated (versionId {}, {})",
            latest.version_id(),
            latest.version_time()
        )),
        Some(latest) => Check::Ok(format!("active (latest versionId {})", latest.version_id())),
    }
}

fn check_subject(statement: &TrustStatement, subject: &DID) -> Check {
    if statement.subject() == subject {
        Check::Ok("matches the verified DID".into())
    } else {
        Check::Fail(format!("{} (not the verified DID)", statement.subject()))
    }
}

fn check_content(statement: &VerificationQueryPublicStatement) -> Check {
    match statement.check_content() {
        Ok(()) => Check::Ok(format!(
            "purpose {}/{PURPOSE_NAME_MAX_CHARS}, description \
             {}/{PURPOSE_DESCRIPTION_MAX_CHARS} characters; credential types named",
            statement.purpose_name.longest_text_chars(),
            statement.purpose_description.longest_text_chars(),
        )),
        Err(error) => Check::Fail(error.to_string()),
    }
}

fn entity_verdict(did_is_active: bool, reports: &[Report<'_>]) -> (VerifyOutcome, String) {
    let identity_reports: Vec<&Report<'_>> = reports
        .iter()
        .filter(|report| StatementType::from(report.statement) == StatementType::Identity)
        .collect();
    let total = identity_reports.len();
    let trusted = identity_reports
        .iter()
        .filter(|report| report.passed())
        .count();
    let count = format!(
        "{trusted} trusted identity trust statement{} out of {total}",
        if trusted == 1 { "" } else { "s" }
    );

    // A valid trust statement does not make a deactivated DID usable.
    if !did_is_active {
        return (
            VerifyOutcome::Untrusted,
            format!("{count}, but the DID is not active — entity is untrusted."),
        );
    }
    if trusted > 0 {
        (
            VerifyOutcome::Trusted,
            format!("{count} — entity is trusted."),
        )
    } else {
        (
            VerifyOutcome::Untrusted,
            format!("{count} — entity is untrusted."),
        )
    }
}

// ── Output ───────────────────────────────────────────────────────────────────

// One section per statement type that has statements; the numbers run on across the sections.
fn print_sections(reports: &[Report<'_>]) {
    let mut number = 0;
    for &statement_type in StatementType::value_variants() {
        let section: Vec<&Report<'_>> = reports
            .iter()
            .filter(|report| StatementType::from(report.statement) == statement_type)
            .collect();
        if section.is_empty() {
            continue;
        }
        println!();
        println!("{} ({})", statement_type.section_title(), section.len());
        for report in section {
            number += 1;
            println!();
            print_report(number, report);
        }
    }
}

fn print_report(number: usize, report: &Report<'_>) {
    let statement = report.statement;
    terminal::print_line(&format!(
        "#{number}  {} ({})",
        StatementType::from(statement).title(),
        statement.envelope().profile_version
    ));
    println!(
        "  iat (issued at):    {}",
        unix_time::iso8601(statement.envelope().validity.iat)
    );
    if report.subject_check.is_none() {
        terminal::print_line(&format!(
            "  subject:            {} (not checked without --did)",
            statement.subject()
        ));
    }
    for (label, check) in report.checks() {
        terminal::print_line(&format!(
            "  {label:<19} {} {}",
            check.marker(),
            check.message()
        ));
    }
    let (positive, negative) = match statement {
        TrustStatement::Identity(statement) => {
            terminal::print_line(&format!(
                "  entity name:        {}",
                statement.entity_name.default
            ));
            for (language_tag, name) in &statement.entity_name.localized {
                terminal::print_line(&format!("                      {language_tag}: {name}"));
            }
            println!(
                "  state actor:        {}",
                if statement.is_state_actor {
                    "yes"
                } else {
                    "no"
                }
            );
            ("trusted", "untrusted")
        }
        TrustStatement::VerificationQuery(statement) => {
            terminal::print_line(&format!(
                "  purpose:            {}",
                statement.purpose_name.default
            ));
            terminal::print_line(&format!(
                "  scope:              {}",
                statement.request.scope
            ));
            ("valid", "invalid")
        }
    };
    if report.passed() {
        println!("  verdict:            [ok]    {positive}");
    } else {
        println!("  verdict:            [fail]  {negative}");
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{
        ISSUER, NOW, SUBJECT, build_identity_statement_jwt, build_verification_query_jwt, did,
        log_line, serve, serve_status_list, signed_statement, statement, trusted_issuer,
    };
    use std::str::FromStr;

    use super::*;
    use crate::cmd::http::FetchError;
    use crate::crypto::generate_ecdsa_key_pair;
    use p256::ecdsa::SigningKey;
    use reqwest::blocking::Client;
    use serde_json::json;
    use swiyu_core::didlog::verify::DIDLogVerifyError;
    use swiyu_core::statuslist::StatusValue;
    use swiyu_registries::common::RegistryError;
    use wiremock::ResponseTemplate;

    // Bitstring slot-reading is exhaustively covered by `swiyu_core::statuslist`'s
    // unit tests; we don't duplicate that surface here.

    #[test]
    fn did_status_is_ok_while_the_latest_entry_does_not_deactivate() {
        let log = DIDLog::from_str(&log_line("1-QmGenesis", json!({}))).unwrap();

        let check = did_status(&log);

        assert!(check.passed(), "{check:?}");
        assert_eq!(check.message(), "active (latest versionId 1-QmGenesis)");
    }

    #[test]
    fn did_status_fails_for_a_deactivated_did() {
        let text = format!(
            "{}\n{}\n",
            log_line("1-QmGenesis", json!({})),
            log_line(
                "2-QmDeactivation",
                json!({ "deactivated": true, "updateKeys": [] })
            )
        );
        let log = DIDLog::from_str(&text).unwrap();

        let check = did_status(&log);

        assert!(!check.passed());
        assert_eq!(
            check.message(),
            "deactivated (versionId 2-QmDeactivation, 2026-12-17T11:01:51Z)"
        );
    }

    #[test]
    fn a_did_log_that_cannot_be_fetched_is_an_error_not_a_verdict() {
        let unavailable = LogError::Fetch(FetchError::HttpStatus {
            url: "https://actor.example.com/did.jsonl".into(),
            status: 503,
            body: String::new(),
        });

        let result = check_did_status(&did(SUBJECT), Err(unavailable));

        assert!(
            matches!(result, Err(VerifyError::SubjectResolution { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn a_did_log_that_does_not_verify_fails_the_check() {
        let invalid = LogError::Verification(DIDLogVerifyError::SignatureInvalid(0));

        let check = check_did_status(&did(SUBJECT), Err(invalid)).unwrap();

        assert!(!check.passed());
    }

    #[test]
    fn did_status_fails_for_an_empty_log() {
        let log = DIDLog::from_str("").unwrap();

        assert!(!did_status(&log).passed());
    }

    #[test]
    fn statement_about_another_did_fails_the_subject_check() {
        let statement = TrustStatement::Identity(statement(json!({})));
        assert!(check_subject(&statement, &did(SUBJECT)).passed());
        assert!(matches!(
            check_subject(&statement, &did("did:webvh:QmOther:actor.example.com")),
            Check::Fail(_)
        ));
    }

    // With a foreign issuer, no network access happens: the signature and
    // status checks are skipped, so the context's caches stay empty.
    #[test]
    fn foreign_issuer_is_untrusted_without_fetching_anything() {
        let statement = TrustStatement::Identity(statement(json!({ "exp": 4_000_000_000u64 })));
        let mut context = VerifyContext::new(Client::new());
        let report = verify_one(
            &statement,
            &did("did:webvh:QmOther:trust.example.com"),
            Some(&did(SUBJECT)),
            1_800_000_000,
            &mut context,
        )
        .unwrap();

        assert!(!report.passed());
        assert!(matches!(report.signature_check, Check::Skip(_)));
        assert!(matches!(report.status_check, Some(Check::Skip(_))));
        assert!(report.freshness_check.passed());
        assert!(context.issuer_docs.is_empty());
        assert!(context.status_lists.is_empty());
    }

    // Expects a statement of `ISSUER` about `SUBJECT`.
    fn verify<'s>(
        statement: &'s TrustStatement,
        context: &mut VerifyContext,
    ) -> Result<Report<'s>, VerifyError> {
        verify_one(statement, &did(ISSUER), Some(&did(SUBJECT)), NOW, context)
    }

    #[test]
    fn valid_statement_of_the_trusted_issuer_is_trusted() {
        let (key, mut context) = trusted_issuer();
        let server = serve_status_list(StatusValue::Valid, &key);
        let statement = TrustStatement::Identity(signed_statement(&server.uri(), &key));

        // The second statement must reuse the status list fetched for the first one.
        for _ in 0..2 {
            let report = verify(&statement, &mut context).unwrap();
            assert!(report.passed(), "{report:?}");
        }
    }

    #[test]
    fn revoked_or_suspended_statement_is_untrusted() {
        for status in [
            StatusValue::Revoked,
            StatusValue::Suspended,
            StatusValue::Reserved(3),
        ] {
            let (key, mut context) = trusted_issuer();
            let server = serve_status_list(status, &key);
            let statement = TrustStatement::Identity(signed_statement(&server.uri(), &key));

            let report = verify(&statement, &mut context).unwrap();

            assert!(report.signature_check.passed(), "{report:?}");
            assert!(
                matches!(report.status_check, Some(Check::Fail(_))),
                "{report:?}"
            );
            assert!(!report.passed());
        }
    }

    #[test]
    fn forged_statement_is_untrusted_and_its_status_list_is_not_fetched() {
        let (_key, mut context) = trusted_issuer();
        let server = serve(ResponseTemplate::new(200), 0);
        let forger = generate_ecdsa_key_pair().0;
        let statement = TrustStatement::Identity(signed_statement(&server.uri(), &forger));

        let report = verify(&statement, &mut context).unwrap();

        assert!(!report.passed());
        assert!(matches!(report.signature_check, Check::Fail(_)));
        assert!(matches!(report.status_check, Some(Check::Skip(_))));
    }

    #[test]
    fn missing_status_list_is_an_error_not_a_verdict() {
        let (key, mut context) = trusted_issuer();
        let server = serve(ResponseTemplate::new(404), 1);
        let statement = TrustStatement::Identity(signed_statement(&server.uri(), &key));
        assert!(matches!(
            verify(&statement, &mut context),
            Err(VerifyError::StatusListMalformed { .. })
        ));
    }

    fn verification_query(
        payload_overrides: serde_json::Value,
        key: &SigningKey,
    ) -> TrustStatement {
        build_verification_query_jwt("age", payload_overrides, key)
            .parse()
            .unwrap()
    }

    #[test]
    fn valid_verification_query_passes_without_a_status_list() {
        let (key, mut context) = trusted_issuer();
        let statement = verification_query(json!({}), &key);

        let report = verify(&statement, &mut context).unwrap();

        assert!(report.passed(), "{report:?}");
        assert!(report.status_check.is_none());
        assert!(context.status_lists.is_empty());
    }

    #[test]
    fn verification_query_with_a_too_long_purpose_is_invalid() {
        let (key, mut context) = trusted_issuer();
        let statement = verification_query(json!({ "purpose_name#en": "x".repeat(41) }), &key);

        let report = verify(&statement, &mut context).unwrap();

        assert!(report.signature_check.passed());
        assert!(!report.passed());
        assert_eq!(
            report.content_check.unwrap().message(),
            "purpose_name has 41 characters, more than the 40 allowed"
        );
    }

    #[test]
    fn subject_is_only_checked_against_an_expected_did() {
        let (key, mut context) = trusted_issuer();
        let other = "did:webvh:QmOther:actor.example.com";
        let statement = verification_query(json!({ "sub": other }), &key);

        assert!(!verify(&statement, &mut context).unwrap().passed());
        let report = verify_one(&statement, &did(ISSUER), None, NOW, &mut context).unwrap();
        assert!(report.passed());
        assert!(report.subject_check.is_none());
    }

    #[test]
    fn only_an_identity_trust_statement_of_an_active_did_makes_the_entity_trusted() {
        let (key, mut context) = trusted_issuer();
        let server = serve_status_list(StatusValue::Valid, &key);
        let query = verification_query(json!({}), &key);
        let forged_query = verification_query(json!({}), &generate_ecdsa_key_pair().0);
        let identity = TrustStatement::Identity(signed_statement(&server.uri(), &key));
        let mut report = |statement| verify(statement, &mut context).unwrap();

        let (outcome, verdict) = entity_verdict(true, &[report(&query)]);
        assert_eq!(outcome, VerifyOutcome::Untrusted);
        assert!(
            verdict.starts_with("0 trusted identity trust statements out of 0"),
            "{verdict}"
        );

        let reports = [report(&identity), report(&forged_query)];
        assert_eq!(entity_verdict(true, &reports).0, VerifyOutcome::Trusted);
        assert_eq!(entity_verdict(false, &reports).0, VerifyOutcome::Untrusted);
    }

    fn verify_args() -> VerifyArgs {
        VerifyArgs {
            did: Some(DIDTarget::Did(did(SUBJECT))),
            jwt: None,
            jwt_file: None,
            trust_registry_url: Some("https://trust-reg.invalid".into()),
            trust_issuer: Some(did(ISSUER)),
            transparency_issuer: Some(did(ISSUER)),
        }
    }

    fn run(args: VerifyArgs) -> Result<VerifyOutcome, VerifyError> {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(directory.path()).unwrap();
        cmd_verify(&store, args)
    }

    #[test]
    fn verifying_a_did_needs_a_trust_registry_and_both_issuers() {
        let mut args = verify_args();
        args.trust_registry_url = None;
        assert!(matches!(
            run(args),
            Err(TrustError::TrustRegistryUrlMissing)
        ));

        let mut args = verify_args();
        args.trust_issuer = None;
        assert!(matches!(run(args), Err(TrustError::TrustIssuerMissing)));

        let mut args = verify_args();
        args.transparency_issuer = None;
        assert!(matches!(
            run(args),
            Err(TrustError::TransparencyIssuerMissing)
        ));
    }

    #[test]
    fn a_did_or_a_jwt_is_required() {
        let mut args = verify_args();
        args.did = None;
        assert!(matches!(run(args), Err(TrustError::NothingToVerify)));
    }

    // The statements name another issuer than expected, so nothing is fetched.
    #[test]
    fn a_jwt_needs_only_the_issuer_of_its_type() {
        let other_issuer = Some(did("did:webvh:QmOther:trust.example.com"));
        let query = build_verification_query_jwt("age", json!({}), &generate_ecdsa_key_pair().0);
        let identity = build_identity_statement_jwt(SUBJECT, json!({}));
        let args = |jwt: &str, trust_issuer, transparency_issuer| VerifyArgs {
            did: None,
            jwt: Some(jwt.to_string()),
            jwt_file: None,
            trust_registry_url: None,
            trust_issuer,
            transparency_issuer,
        };

        assert_eq!(
            run(args(&query, None, other_issuer.clone())).unwrap(),
            VerifyOutcome::Untrusted
        );
        assert!(matches!(
            run(args(&query, other_issuer.clone(), None)),
            Err(TrustError::TransparencyIssuerMissing)
        ));
        assert_eq!(
            run(args(&identity, other_issuer.clone(), None)).unwrap(),
            VerifyOutcome::Untrusted
        );
        assert!(matches!(
            run(args(&identity, None, other_issuer)),
            Err(TrustError::TrustIssuerMissing)
        ));
    }

    #[test]
    fn a_jwt_is_read_from_a_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vqps.jwt");
        let mut args = verify_args();
        args.did = None;
        args.jwt_file = Some(path.clone());
        args.transparency_issuer = Some(did("did:webvh:QmOther:trust.example.com"));
        let jwt = build_verification_query_jwt("age", json!({}), &generate_ecdsa_key_pair().0);
        fs::write(&path, format!("{jwt}\n")).unwrap();

        assert_eq!(run(args).unwrap(), VerifyOutcome::Untrusted);

        let mut args = verify_args();
        args.jwt_file = Some(directory.path().join("missing.jwt"));
        assert!(matches!(run(args), Err(TrustError::ReadJwt { .. })));
    }

    #[test]
    fn trust_registry_without_https_is_not_contacted() {
        let server = serve(ResponseTemplate::new(200), 0);
        let mut args = verify_args();
        args.trust_registry_url = Some(server.uri());
        assert!(matches!(
            run(args),
            Err(TrustError::Registry(RegistryError::Transport(_)))
        ));
    }
}
