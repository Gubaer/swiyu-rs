use swiyu_core::did::DID;
use swiyu_core::didlog::DIDLog;
use swiyu_core::truststatement::IdentityTrustStatement;

use crate::cmd::didlog::{DIDLogSource, LogError, PersistedDIDLog};
use crate::cmd::http;
use crate::keystore::{DIDTarget, KeyStore};
use crate::terminal;
use crate::unix_time;

use super::TrustError;
use super::checks::{
    Check, VerifyContext, check_freshness, check_issuer, check_status, verify_signature,
};

pub use super::TrustError as VerifyError;

pub struct VerifyArgs {
    pub did: DIDTarget,
    pub trust_registry_url: Option<String>,
    pub trust_issuer: Option<DID>,
}

#[derive(Debug)]
pub enum VerifyOutcome {
    Trusted,
    Untrusted,
}

pub fn cmd_verify(store: &KeyStore, args: VerifyArgs) -> Result<VerifyOutcome, VerifyError> {
    let base_url = args
        .trust_registry_url
        .ok_or(TrustError::TrustRegistryUrlMissing)?;
    let expected_issuer = args.trust_issuer.ok_or(TrustError::TrustIssuerMissing)?;
    let did = store.resolve_did(&args.did)?;

    let jwts = super::fetch_statements(&base_url, &did)?;

    if jwts.is_empty() {
        print_header(&did, &expected_issuer);
        println!();
        println!("Verdict: 0 trusted statements out of 0 — entity is untrusted.");
        return Ok(VerifyOutcome::Untrusted);
    }

    let statements = super::parse_statements(&jwts)?;
    let subject_log = PersistedDIDLog::load(DIDLogSource::Did(did.clone()));
    let did_status_check = check_did_status(&did, subject_log)?;

    let mut context = VerifyContext::new(http::https_client()?, expected_issuer);
    let now = unix_time::now();

    let mut reports = Vec::with_capacity(statements.len());
    for statement in &statements {
        reports.push(verify_one(statement, &did, now, &mut context)?);
    }

    print_header(&did, &context.expected_issuer);
    terminal::print_line(&format!(
        "DID status:         {} {}",
        did_status_check.marker(),
        did_status_check.message()
    ));
    for (index, report) in reports.iter().enumerate() {
        println!();
        print_report(index + 1, report);
    }
    println!();
    let trusted_count = reports.iter().filter(|report| report.verdict).count();
    let total = reports.len();
    // A valid trust statement does not make a deactivated DID usable.
    if !did_status_check.passed() {
        println!(
            "Verdict: {trusted_count} trusted statement{} out of {total}, but the DID is not \
             active — entity is untrusted.",
            if trusted_count == 1 { "" } else { "s" }
        );
        return Ok(VerifyOutcome::Untrusted);
    }
    if trusted_count > 0 {
        println!(
            "Verdict: {trusted_count} trusted statement{} out of {total} — entity is trusted.",
            if trusted_count == 1 { "" } else { "s" }
        );
        Ok(VerifyOutcome::Trusted)
    } else {
        println!("Verdict: 0 trusted statements out of {total} — entity is untrusted.");
        Ok(VerifyOutcome::Untrusted)
    }
}

// ── Verification ─────────────────────────────────────────────────────────────

#[derive(Debug)]
struct Report<'s> {
    statement: &'s IdentityTrustStatement,
    issuer_check: Check,
    subject_check: Check,
    signature_check: Check,
    freshness_check: Check,
    status_check: Check,
    verdict: bool,
}

fn verify_one<'s>(
    statement: &'s IdentityTrustStatement,
    subject: &DID,
    now: u64,
    context: &mut VerifyContext,
) -> Result<Report<'s>, VerifyError> {
    let envelope = &statement.envelope;
    let issuer_check = check_issuer(envelope, &context.expected_issuer);
    let subject_check = check_subject(statement, subject);

    // The issuer's key is only fetched for an issuer that is trusted anyway.
    let signature_check = if issuer_check.passed() {
        verify_signature(envelope, context)?
    } else {
        Check::Skip("(issuer mismatch)".into())
    };

    let freshness_check = check_freshness(&envelope.validity, now);

    // The status list is only meaningful if the signature is trusted.
    let status_check = if signature_check.passed() {
        check_status(&statement.status, now, context)?
    } else {
        Check::Skip("(would only matter if signature were trusted)".into())
    };

    let verdict = issuer_check.passed()
        && subject_check.passed()
        && signature_check.passed()
        && freshness_check.passed()
        && status_check.passed();

    Ok(Report {
        statement,
        issuer_check,
        subject_check,
        signature_check,
        freshness_check,
        status_check,
        verdict,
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

fn check_subject(statement: &IdentityTrustStatement, subject: &DID) -> Check {
    if statement.sub == *subject {
        Check::Ok("matches the verified DID".into())
    } else {
        Check::Fail(format!("{} (not the verified DID)", statement.sub))
    }
}

// ── Output ───────────────────────────────────────────────────────────────────

fn print_header(did: &DID, expected_issuer: &DID) {
    println!("Trust statements for {did}");
    println!("Expected issuer:    {expected_issuer}");
}

fn print_report(number: usize, report: &Report<'_>) {
    let statement = report.statement;
    terminal::print_line(&format!(
        "#{number}  identity trust statement ({})",
        statement.envelope.profile_version
    ));
    println!(
        "  iat (issued at):    {}",
        unix_time::iso8601(statement.envelope.validity.iat)
    );
    print_check("issuer:", &report.issuer_check);
    print_check("subject:", &report.subject_check);
    print_check("signature:", &report.signature_check);
    print_check("freshness:", &report.freshness_check);
    print_check("status:", &report.status_check);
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
    println!(
        "  verdict:            {}  {}",
        if report.verdict { "[ok]  " } else { "[fail]" },
        if report.verdict {
            "trusted"
        } else {
            "untrusted"
        }
    );
}

fn print_check(label: &str, check: &Check) {
    terminal::print_line(&format!(
        "  {label:<19} {} {}",
        check.marker(),
        check.message()
    ));
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{
        ISSUER, NOW, SUBJECT, did, log_line, serve, serve_status_list, signed_statement, statement,
        trusted_issuer,
    };
    use std::str::FromStr;

    use super::*;
    use crate::cmd::http::FetchError;
    use crate::crypto::generate_ecdsa_key_pair;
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
        let statement = statement(json!({}));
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
        let statement = statement(json!({ "exp": 4_000_000_000u64 }));
        let mut context =
            VerifyContext::new(Client::new(), did("did:webvh:QmOther:trust.example.com"));
        let report = verify_one(&statement, &did(SUBJECT), 1_800_000_000, &mut context).unwrap();

        assert!(!report.verdict);
        assert!(matches!(report.signature_check, Check::Skip(_)));
        assert!(matches!(report.status_check, Check::Skip(_)));
        assert!(report.freshness_check.passed());
        assert!(context.issuer_docs.is_empty());
        assert!(context.status_lists.is_empty());
    }

    #[test]
    fn valid_statement_of_the_trusted_issuer_is_trusted() {
        let (key, mut context) = trusted_issuer();
        let server = serve_status_list(StatusValue::Valid, &key);
        let statement = signed_statement(&server.uri(), &key);

        // The second statement must reuse the status list fetched for the first one.
        for _ in 0..2 {
            let report = verify_one(&statement, &did(SUBJECT), NOW, &mut context).unwrap();
            assert!(report.verdict, "{report:?}");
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
            let statement = signed_statement(&server.uri(), &key);

            let report = verify_one(&statement, &did(SUBJECT), NOW, &mut context).unwrap();

            assert!(report.signature_check.passed(), "{report:?}");
            assert!(matches!(report.status_check, Check::Fail(_)), "{report:?}");
            assert!(!report.verdict);
        }
    }

    #[test]
    fn forged_statement_is_untrusted_and_its_status_list_is_not_fetched() {
        let (_key, mut context) = trusted_issuer();
        let server = serve(ResponseTemplate::new(200), 0);
        let forger = generate_ecdsa_key_pair().0;
        let statement = signed_statement(&server.uri(), &forger);

        let report = verify_one(&statement, &did(SUBJECT), NOW, &mut context).unwrap();

        assert!(!report.verdict);
        assert!(matches!(report.signature_check, Check::Fail(_)));
        assert!(matches!(report.status_check, Check::Skip(_)));
    }

    #[test]
    fn missing_status_list_is_an_error_not_a_verdict() {
        let (key, mut context) = trusted_issuer();
        let server = serve(ResponseTemplate::new(404), 1);
        let statement = signed_statement(&server.uri(), &key);
        assert!(matches!(
            verify_one(&statement, &did(SUBJECT), NOW, &mut context),
            Err(VerifyError::StatusListMalformed { .. })
        ));
    }

    fn verify_args(trust_registry_url: Option<String>, trust_issuer: Option<DID>) -> VerifyArgs {
        VerifyArgs {
            did: DIDTarget::Did(did(SUBJECT)),
            trust_registry_url,
            trust_issuer,
        }
    }

    #[test]
    fn verify_needs_a_trust_registry_and_a_trust_issuer() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(directory.path()).unwrap();
        assert!(matches!(
            cmd_verify(&store, verify_args(None, Some(did(ISSUER)))),
            Err(TrustError::TrustRegistryUrlMissing)
        ));
        let url = Some("https://trust-reg.invalid".to_string());
        assert!(matches!(
            cmd_verify(&store, verify_args(url, None)),
            Err(TrustError::TrustIssuerMissing)
        ));
    }

    #[test]
    fn trust_registry_without_https_is_not_contacted() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(directory.path()).unwrap();
        let server = serve(ResponseTemplate::new(200), 0);
        let args = verify_args(Some(server.uri()), Some(did(ISSUER)));
        assert!(matches!(
            cmd_verify(&store, args),
            Err(TrustError::Registry(RegistryError::Transport(_)))
        ));
    }
}
