use std::path::PathBuf;

use clap::ValueEnum;
use swiyu_core::did::DID;
use swiyu_core::didlog::VerifiedDIDLog;
use swiyu_core::truststatement::{
    NonComplianceTrustList, PURPOSE_DESCRIPTION_MAX_CHARS, PURPOSE_NAME_MAX_CHARS,
    StatementContentError, TrustList, TrustStatement, TrustStatementError,
};
use swiyu_registries::TrustRegistryClient;
use swiyu_registries::trust::StatementFilter;

use crate::cmd::block_on;
use crate::cmd::didlog::{DIDLogSource, LogError, PersistedDIDLog};
use crate::cmd::file;
use crate::cmd::http;
use crate::keystore::{DIDTarget, KeyStore};
use crate::terminal;
use crate::unix_time;

use super::checks::{Check, EnvelopeChecks, VerifyContext, check_envelope};
use super::describe::{describe_content, field};
use super::trust_list::{
    check_list, fetch_non_compliance_list, fetch_protected_issuance_list, print_list,
};
use super::{StatementType, TrustError, parse_statements};

pub use super::TrustError as VerifyError;

pub struct VerifyArgs {
    pub did: Option<DIDTarget>,
    pub jwt: Option<String>,
    pub jwt_file: Option<PathBuf>,
    // Limits the Transparent Verification marker to the vqPS with this scope.
    pub scope: Option<String>,
    pub trust_registry_url: Option<String>,
    pub trust_issuer: Option<DID>,
    pub transparency_issuer: Option<DID>,
}

impl VerifyArgs {
    // The DID that must have signed the statements of this type.
    fn expected_issuer(&self, statement_type: StatementType) -> Result<&DID, VerifyError> {
        match statement_type {
            StatementType::Identity
            | StatementType::VerificationAuthorization
            | StatementType::IssuanceAuthorization => self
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
        (None, Some(path)) => Some(file::read_input(path)?),
        (None, None) => None,
    };
    match (jwt, did) {
        (Some(jwt), did) => {
            let mut context = VerifyContext::new(http::https_client()?);
            let now = unix_time::now();
            verify_jwt(jwt.trim(), did.as_ref(), &args, now, &mut context)
        }
        (None, Some(did)) => verify_did(&did, &args),
        (None, None) => Err(TrustError::NothingToVerify),
    }
}

fn verify_did(did: &DID, args: &VerifyArgs) -> Result<VerifyOutcome, VerifyError> {
    let base_url = args
        .trust_registry_url
        .as_ref()
        .ok_or(TrustError::TrustRegistryUrlMissing)?;
    let client = TrustRegistryClient::new(base_url)?;
    let mut context = VerifyContext::new(http::https_client()?);
    let load_did_log = |did: &DID| PersistedDIDLog::load_verified(DIDLogSource::Did(did.clone()));
    verify_statements_about(
        did,
        args,
        &client,
        &mut context,
        unix_time::now(),
        load_did_log,
    )
}

// Verifies everything the trust registry says about `did`. Of the statements, only the identity
// trust statements decide whether the entity is trusted: the others say what it asks for or may do,
// not who it is.
//
// `load_did_log` loads the log of `did`. It is a parameter because the real one fetches the log
// over HTTPS, which tests cannot do.
fn verify_statements_about(
    did: &DID,
    args: &VerifyArgs,
    client: &TrustRegistryClient,
    context: &mut VerifyContext,
    now: u64,
    load_did_log: impl Fn(&DID) -> Result<VerifiedDIDLog, LogError>,
) -> Result<VerifyOutcome, VerifyError> {
    let trust_issuer = args.expected_issuer(StatementType::Identity)?;
    let transparency_issuer = args.expected_issuer(StatementType::VerificationQuery)?;

    let mut statements = Vec::new();
    for &statement_type in StatementType::value_variants() {
        let jwts = block_on(client.fetch_statements(
            statement_type.into(),
            did,
            StatementFilter::ActiveOnly,
        ))?;
        statements.extend(parse_statements(statement_type, &jwts)?);
    }

    // Without a statement the entity is untrusted, whatever the status of its DID.
    let did_status_check = if statements.is_empty() {
        None
    } else {
        Some(check_did_status(did, load_did_log(did))?)
    };

    let mut reports = Vec::with_capacity(statements.len());
    for statement in &statements {
        let expected_issuer = args.expected_issuer(statement.into())?;
        reports.push(verify_one(
            statement,
            expected_issuer,
            Some(did),
            now,
            context,
        )?);
    }

    let non_compliance_list = fetch_non_compliance_list(client)?;
    let compliance_check = check_compliance(did, &non_compliance_list, trust_issuer, now, context)?;
    let protected_types = protected_types(client, &reports, trust_issuer, now, context);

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
    terminal::print_line(&format!(
        "Non-compliance:       {} {}",
        compliance_check.marker(),
        compliance_check.message()
    ));
    print_sections(&reports);
    println!();

    let did_is_active = did_status_check.is_none_or(|check| check.passed());
    println!("Trust markers this DID is equipped for (a wallet decides per interaction):");
    for marker in trust_markers(
        did_is_active,
        &compliance_check,
        &reports,
        protected_types.as_deref(),
        args.scope.as_deref(),
    ) {
        for line in marker.lines() {
            terminal::print_line(&line);
        }
    }
    println!();
    let (outcome, verdict) = entity_verdict(did_is_active, compliance_check.passed(), &reports);
    println!("Verdict: {verdict}");
    Ok(outcome)
}

// Verifies a single statement or trust list, whose type is taken from its `typ`.
fn verify_jwt(
    jwt: &str,
    subject: Option<&DID>,
    args: &VerifyArgs,
    now: u64,
    context: &mut VerifyContext,
) -> Result<VerifyOutcome, VerifyError> {
    let statement: TrustStatement = match jwt.parse() {
        Ok(statement) => statement,
        // It may still be a trust list.
        Err(TrustStatementError::UnknownTyp(_)) => {
            let list: TrustList = jwt.parse().map_err(TrustError::Jwt)?;
            if subject.is_some() {
                return Err(TrustError::ListHasNoSubject);
            }
            return verify_list(&list, args, now, context);
        }
        Err(error) => return Err(TrustError::Jwt(error)),
    };
    let expected_issuer = args.expected_issuer((&statement).into())?;
    let report = verify_one(&statement, expected_issuer, subject, now, context)?;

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

fn verify_list(
    list: &TrustList,
    args: &VerifyArgs,
    now: u64,
    context: &mut VerifyContext,
) -> Result<VerifyOutcome, VerifyError> {
    let trust_issuer = args.expected_issuer(StatementType::Identity)?;
    let checks = check_list(list, trust_issuer, now, context)?;

    println!("Expected issuer:      {trust_issuer}");
    println!();
    print_list(list, &checks);
    println!();
    if checks.passed() {
        println!("Verdict: the trust list is valid.");
        Ok(VerifyOutcome::Trusted)
    } else {
        println!("Verdict: the trust list is not valid.");
        Ok(VerifyOutcome::Untrusted)
    }
}

// ── Verification ─────────────────────────────────────────────────────────────

#[derive(Debug)]
struct Report<'s> {
    statement: &'s TrustStatement,
    envelope_checks: EnvelopeChecks,
    // `None` if the statement may be about any DID.
    subject_check: Option<Check>,
    // `None` for a type without rules for its content.
    content_check: Option<Check>,
}

impl Report<'_> {
    // The checks that apply to the statement, with their labels.
    fn checks(&self) -> Vec<(&'static str, &Check)> {
        let mut checks = self.envelope_checks.labelled();
        if let Some(check) = &self.subject_check {
            // After the issuer.
            checks.insert(1, ("subject:", check));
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
    let content_check = match statement {
        TrustStatement::Identity(_) => None,
        TrustStatement::VerificationQuery(statement) => Some(content_check(
            statement.check_content_rules(),
            format!(
                "purpose {}/{PURPOSE_NAME_MAX_CHARS}, description \
                 {}/{PURPOSE_DESCRIPTION_MAX_CHARS} characters; credential types named",
                statement.purpose_name().longest_text_chars(),
                statement.purpose_description().longest_text_chars(),
            ),
        )),
        TrustStatement::VerificationAuthorization(statement) => Some(content_check(
            statement.check_content_rules(),
            "authorized fields named".to_string(),
        )),
        TrustStatement::IssuanceAuthorization(statement) => Some(content_check(
            statement.check_content_rules(),
            "length of the texts within the limits".to_string(),
        )),
    };

    Ok(Report {
        statement,
        envelope_checks: check_envelope(
            statement.envelope(),
            statement.status(),
            expected_issuer,
            now,
            context,
        )?,
        subject_check: subject.map(|subject| check_subject(statement, subject)),
        content_check,
    })
}

// A list that is not valid is an error, not a failed check: it says nothing about the DID, and
// without a valid list there is no verdict.
fn check_compliance(
    did: &DID,
    list: &NonComplianceTrustList,
    trust_issuer: &DID,
    now: u64,
    context: &mut VerifyContext,
) -> Result<Check, VerifyError> {
    let checks = check_envelope(
        list.envelope(),
        Some(list.status()),
        trust_issuer,
        now,
        context,
    )?;
    for (label, check) in checks.labelled() {
        if !check.passed() {
            return Err(TrustError::NonComplianceListInvalid(format!(
                "{label} {}",
                check.message()
            )));
        }
    }
    Ok(match list.entry_of(did) {
        None => Check::Ok("not on the non-compliance list".to_string()),
        Some(entry) => Check::Fail(format!(
            "on the non-compliance list since {}: {}",
            entry.flagged_at, entry.reason.default
        )),
    })
}

// A log that was received but is invalid says something about the DID and fails the check. A log
// that could not be fetched says nothing about it, so that is an error instead of a verdict.
fn check_did_status(
    subject: &DID,
    subject_log: Result<VerifiedDIDLog, LogError>,
) -> Result<Check, VerifyError> {
    match subject_log {
        Ok(log) => Ok(did_status(&log)),
        Err(error @ (LogError::Empty | LogError::LogParse(_) | LogError::Verification(_))) => {
            Ok(Check::Fail(error.to_string()))
        }
        Err(source) => Err(VerifyError::SubjectResolution {
            did: Box::new(subject.clone()),
            source: Box::new(source),
        }),
    }
}

fn did_status(log: &VerifiedDIDLog) -> Check {
    let latest = log.latest_entry();
    if log.is_deactivated() {
        Check::Fail(format!(
            "deactivated (versionId {}, {})",
            latest.version_id(),
            latest.version_time()
        ))
    } else {
        Check::Ok(format!("active (latest versionId {})", latest.version_id()))
    }
}

fn check_subject(statement: &TrustStatement, subject: &DID) -> Check {
    if statement.subject() == subject {
        Check::Ok("matches the verified DID".into())
    } else {
        Check::Fail(format!("{} (not the verified DID)", statement.subject()))
    }
}

fn content_check(result: Result<(), StatementContentError>, message: String) -> Check {
    match result {
        Ok(()) => Check::Ok(message),
        Err(error) => Check::Fail(error.to_string()),
    }
}

fn entity_verdict(
    did_is_active: bool,
    is_compliant: bool,
    reports: &[Report<'_>],
) -> (VerifyOutcome, String) {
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

    // A valid trust statement makes up for neither.
    let mut objections = Vec::new();
    if !did_is_active {
        objections.push("is not active");
    }
    if !is_compliant {
        objections.push("is on the non-compliance list");
    }
    if !objections.is_empty() {
        let objections = objections.join(" and ");
        return (
            VerifyOutcome::Untrusted,
            format!("{count}, but the DID {objections} — entity is untrusted."),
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

// ── Trust markers ────────────────────────────────────────────────────────────

// A trust marker of the Trust Protocol, as far as the statements about a DID support it. Whether an
// interaction earns it also depends on that interaction, which only the wallet sees.
struct TrustMarker {
    name: &'static str,
    // One of the markers of `Check`, or `NO_STATEMENT`.
    symbol: &'static str,
    message: String,
    details: Vec<String>,
}

const NO_STATEMENT: &str = "[—]   ";

impl TrustMarker {
    // `[ok]` if a statement is valid, `[fail]` if there are statements but none is valid.
    fn from_reports(name: &'static str, did_is_active: bool, reports: &[&Report<'_>]) -> Self {
        let valid = reports.iter().filter(|report| report.passed()).count();
        let (symbol, message) = if reports.is_empty() {
            (NO_STATEMENT, "no statement".to_string())
        } else {
            let count = format!("{valid} of {} statement(s) valid", reports.len());
            let check = if !did_is_active {
                Check::Fail(format!("{count}, but the DID is not active"))
            } else if valid == 0 {
                Check::Fail(count)
            } else {
                Check::Ok(count)
            };
            (check.marker(), check.message().to_string())
        };
        Self {
            name,
            symbol,
            message,
            details: Vec::new(),
        }
    }

    fn lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "  {:<32} {} {}",
            self.name, self.symbol, self.message
        )];
        for detail in &self.details {
            lines.push(format!("{:<42}{detail}", ""));
        }
        lines
    }
}

fn trust_markers(
    did_is_active: bool,
    compliance_check: &Check,
    reports: &[Report<'_>],
    protected_types: Option<&[String]>,
    scope: Option<&str>,
) -> Vec<TrustMarker> {
    let mut identity = Vec::new();
    let mut queries = Vec::new();
    let mut authorizations = Vec::new();
    for report in reports {
        match report.statement {
            TrustStatement::Identity(_) => identity.push(report),
            TrustStatement::VerificationQuery(statement) => {
                if scope.is_none_or(|scope| scope == statement.request().scope) {
                    queries.push(report);
                }
            }
            TrustStatement::VerificationAuthorization(_)
            | TrustStatement::IssuanceAuthorization(_) => authorizations.push(report),
        }
    }

    let mut transparent_verification =
        TrustMarker::from_reports("Transparent Verification", did_is_active, &queries);
    transparent_verification.details = valid_details(&queries, protected_types);
    let mut authorization = TrustMarker::from_reports(
        "Governed use case authorization",
        did_is_active,
        &authorizations,
    );
    authorization.details = valid_details(&authorizations, protected_types);

    vec![
        TrustMarker::from_reports("Verified Identity", did_is_active, &identity),
        TrustMarker {
            name: "Compliant Actor",
            symbol: compliance_check.marker(),
            message: compliance_check.message().to_string(),
            details: Vec::new(),
        },
        transparent_verification,
        authorization,
    ]
}

// The credential types that need an authorization to be issued. Only fetched if there is an
// authorization to compare them with. They only add a remark, so that a problem with the list is no
// reason to withhold the verdict: it gives a warning and `None`.
fn protected_types(
    client: &TrustRegistryClient,
    reports: &[Report<'_>],
    trust_issuer: &DID,
    now: u64,
    context: &mut VerifyContext,
) -> Option<Vec<String>> {
    let has_issuance_authorization = reports.iter().any(|report| {
        StatementType::from(report.statement) == StatementType::IssuanceAuthorization
    });
    if !has_issuance_authorization {
        return None;
    }
    let checked = fetch_protected_issuance_list(client).and_then(|list| {
        let checks = check_envelope(
            list.envelope(),
            Some(list.status()),
            trust_issuer,
            now,
            context,
        )?;
        Ok((list, checks))
    });
    let problem = match checked {
        Ok((list, checks)) if checks.passed() => return Some(list.vct_values().to_vec()),
        Ok(_) => "it is not valid; see 'swiyu-cli trust protected-issuance'".to_string(),
        Err(error) => error.to_string(),
    };
    let message = format!("warning: the protected issuance trust list is not used: {problem}");
    eprintln!("{}", terminal::escape(&message));
    None
}

// What the valid statements are good for, each thing once.
fn valid_details(reports: &[&Report<'_>], protected_types: Option<&[String]>) -> Vec<String> {
    let mut details = Vec::new();
    for report in reports.iter().filter(|report| report.passed()) {
        let statement_details = match report.statement {
            TrustStatement::Identity(_) => Vec::new(),
            TrustStatement::VerificationQuery(statement) => {
                vec![format!("scope {}", statement.request().scope)]
            }
            TrustStatement::VerificationAuthorization(statement) => statement
                .authorized_fields()
                .iter()
                .map(|field| format!("may request {field}"))
                .collect(),
            TrustStatement::IssuanceAuthorization(statement) => {
                let is_protected = protected_types
                    .is_none_or(|types| types.iter().any(|vct| vct == statement.vct()));
                let remark = if is_protected {
                    ""
                } else {
                    " (not a protected type, needs no authorization)"
                };
                vec![format!("may issue {}{remark}", statement.vct())]
            }
        };
        for detail in statement_details {
            if !details.contains(&detail) {
                details.push(detail);
            }
        }
    }
    details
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

// Returns separate lines, so that a line break in a claim cannot pass for a new line.
fn describe_report(number: usize, report: &Report<'_>) -> Vec<String> {
    let statement = report.statement;
    let statement_type = StatementType::from(statement);
    let envelope = statement.envelope();
    let mut lines = vec![
        format!(
            "#{number}  {} ({})",
            statement_type.title(),
            envelope.profile_version()
        ),
        field(
            "iat (issued at):",
            unix_time::iso8601(envelope.validity().iat),
        ),
    ];
    if report.subject_check.is_none() {
        lines.push(field(
            "subject:",
            format!("{} (not checked without --did)", statement.subject()),
        ));
    }
    for (label, check) in report.checks() {
        lines.push(field(
            label,
            format!("{} {}", check.marker(), check.message()),
        ));
    }
    lines.extend(describe_content(statement));
    let verdict = match (statement_type, report.passed()) {
        (StatementType::Identity, true) => "[ok]    trusted",
        (StatementType::Identity, false) => "[fail]  untrusted",
        (_, true) => "[ok]    valid",
        (_, false) => "[fail]  invalid",
    };
    lines.push(field("verdict:", verdict));
    lines
}

fn print_report(number: usize, report: &Report<'_>) {
    for line in describe_report(number, report) {
        terminal::print_line(&line);
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{
        ISSUER, NOW, OTHER_ISSUER, OTHER_SUBJECT, SUBJECT, build_identity_statement_jwt,
        build_issuance_authorization_jwt, build_non_compliance_list_jwt,
        build_signed_identity_statement_jwt, build_verification_authorization_jwt,
        build_verification_query_jwt, did, issuer_update_key, serve, serve_status_list,
        signed_statement, statement, trusted_issuer,
    };
    use super::*;
    use crate::cmd::http::FetchError;
    use crate::crypto::generate_ecdsa_key_pair;
    use p256::ecdsa::SigningKey;
    use reqwest::blocking::Client;
    use serde_json::json;
    use std::fs;
    use swiyu_core::didlog::DIDLogVerifyError;
    use swiyu_core::statuslist::StatusValue;
    use swiyu_registries::RegistryError;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Bitstring slot-reading is exhaustively covered by `swiyu_core::statuslist`'s
    // unit tests; we don't duplicate that surface here.

    #[test]
    fn did_status_fails_once_the_did_is_deactivated() {
        let (_key, context) = trusted_issuer();
        let mut log = context.issuer_logs[&did(ISSUER)].clone();
        let check = did_status(&log);
        assert!(check.passed(), "{check:?}");
        assert_eq!(
            check.message(),
            format!(
                "active (latest versionId {})",
                log.latest_entry().version_id()
            )
        );

        log.deactivate(&issuer_update_key()).unwrap();
        let check = did_status(&log);
        assert!(!check.passed());
        let latest = log.latest_entry();
        assert_eq!(
            check.message(),
            format!(
                "deactivated (versionId {}, {})",
                latest.version_id(),
                latest.version_time()
            )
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
        let check = check_did_status(&did(SUBJECT), Err(LogError::Empty)).unwrap();
        assert!(!check.passed());
        assert_eq!(check.message(), "the DID log is empty");
    }

    #[test]
    fn statement_about_another_did_fails_the_subject_check() {
        let statement = TrustStatement::Identity(statement(json!({})));
        assert!(check_subject(&statement, &did(SUBJECT)).passed());
        assert!(matches!(
            check_subject(&statement, &did(OTHER_SUBJECT)),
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
            &did(OTHER_ISSUER),
            Some(&did(SUBJECT)),
            1_800_000_000,
            &mut context,
        )
        .unwrap();

        assert!(!report.passed());
        assert!(matches!(report.envelope_checks.signature, Check::Skip(_)));
        assert!(matches!(
            report.envelope_checks.status,
            Some(Check::Skip(_))
        ));
        assert!(report.envelope_checks.freshness.passed());
        assert!(context.issuer_logs.is_empty());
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

            assert!(report.envelope_checks.signature.passed(), "{report:?}");
            assert!(
                matches!(report.envelope_checks.status, Some(Check::Fail(_))),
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
        assert!(matches!(report.envelope_checks.signature, Check::Fail(_)));
        assert!(matches!(
            report.envelope_checks.status,
            Some(Check::Skip(_))
        ));
    }

    #[test]
    fn missing_status_list_is_an_error_not_a_verdict() {
        let (key, mut context) = trusted_issuer();
        let server = serve(ResponseTemplate::new(404), 1);
        let statement = TrustStatement::Identity(signed_statement(&server.uri(), &key));
        assert!(matches!(
            verify(&statement, &mut context),
            Err(VerifyError::StatusListMissing { .. })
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
        assert!(report.envelope_checks.status.is_none());
        assert!(context.status_lists.is_empty());
    }

    #[test]
    fn verification_query_with_a_too_long_purpose_is_invalid() {
        let (key, mut context) = trusted_issuer();
        let statement = verification_query(json!({ "purpose_name#en": "x".repeat(41) }), &key);

        let report = verify(&statement, &mut context).unwrap();

        assert!(report.envelope_checks.signature.passed());
        assert!(!report.passed());
        assert_eq!(
            report.content_check.unwrap().message(),
            "purpose_name has 41 characters, more than the 40 allowed"
        );
    }

    #[test]
    fn subject_is_only_checked_against_an_expected_did() {
        let (key, mut context) = trusted_issuer();
        let statement = verification_query(json!({ "sub": OTHER_SUBJECT }), &key);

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

        let (outcome, verdict) = entity_verdict(true, true, &[report(&query)]);
        assert_eq!(outcome, VerifyOutcome::Untrusted);
        assert!(
            verdict.starts_with("0 trusted identity trust statements out of 0"),
            "{verdict}"
        );

        let reports = [report(&identity), report(&forged_query)];
        assert_eq!(
            entity_verdict(true, true, &reports).0,
            VerifyOutcome::Trusted
        );
        for (did_is_active, is_compliant, objection) in [
            (false, true, "but the DID is not active —"),
            (true, false, "but the DID is on the non-compliance list —"),
            (
                false,
                false,
                "but the DID is not active and is on the non-compliance list —",
            ),
        ] {
            let (outcome, verdict) = entity_verdict(did_is_active, is_compliant, &reports);
            assert_eq!(outcome, VerifyOutcome::Untrusted);
            assert!(verdict.contains(objection), "{verdict}");
        }
    }

    #[test]
    fn a_valid_authorization_passes_and_its_status_is_checked() {
        for (status, expected) in [(StatusValue::Valid, true), (StatusValue::Revoked, false)] {
            let (key, mut context) = trusted_issuer();
            // Both statements share the status list, which is fetched once.
            let server = serve_status_list(status, &key);
            for jwt in [
                build_verification_authorization_jwt(&["ahv"], &server.uri(), &key),
                build_issuance_authorization_jwt("urn:vct:example", &server.uri(), &key),
            ] {
                let statement = jwt.parse().unwrap();
                let report = verify(&statement, &mut context).unwrap();
                assert_eq!(report.passed(), expected, "{report:?}");
                assert!(report.content_check.unwrap().passed());
            }
        }
    }

    #[test]
    fn an_authorization_without_fields_is_invalid() {
        let (key, mut context) = trusted_issuer();
        let server = serve_status_list(StatusValue::Valid, &key);
        let jwt = build_verification_authorization_jwt(&[], &server.uri(), &key);
        let statement = jwt.parse().unwrap();

        let report = verify(&statement, &mut context).unwrap();

        assert!(report.envelope_checks.signature.passed());
        assert!(!report.passed());
    }

    #[test]
    fn a_report_shows_the_checks_the_whole_content_and_the_verdict() {
        let (key, mut context) = trusted_issuer();
        let statement = verification_query(json!({}), &key);

        let report = verify_one(&statement, &did(ISSUER), None, NOW, &mut context).unwrap();
        let text = describe_report(1, &report).join("\n");

        assert!(
            text.starts_with(
                "#1  verification query public statement (swiss-profile-trust:1.0.0)\n"
            ),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "\n  subject:            {SUBJECT} (not checked without --did)\n"
            )),
            "{text}"
        );
        assert!(
            text.contains("\n  issuer:             [ok]   matches expected issuer\n"),
            "{text}"
        );
        let expected = "
  purpose:            Age check
                      de-CH: Alterskontrolle
  description:        We check that you are over 18.
  scope:              age
  credential:         eid (dc+sd-jwt)
                      types: urn:vct:example, example-sdjwt
                      claims: age_over_18, address.town
  verdict:            [ok]    valid";
        assert!(text.ends_with(expected), "{text}");
    }

    fn marker_lines(
        did_is_active: bool,
        reports: &[Report<'_>],
        scope: Option<&str>,
    ) -> Vec<String> {
        let protected_types = ["urn:vct:example".to_string()];
        let compliance_check = Check::Ok("not on the non-compliance list".into());
        trust_markers(
            did_is_active,
            &compliance_check,
            reports,
            Some(&protected_types),
            scope,
        )
        .iter()
        .flat_map(TrustMarker::lines)
        .collect()
    }

    #[test]
    fn markers_follow_from_the_valid_statements() {
        let (key, mut context) = trusted_issuer();
        let server = serve_status_list(StatusValue::Valid, &key);
        let forger = generate_ecdsa_key_pair().0;
        let url = server.uri();
        let statements: Vec<TrustStatement> = [
            build_verification_query_jwt("age", json!({}), &key),
            build_verification_query_jwt("age", json!({}), &key),
            build_verification_query_jwt("forged", json!({}), &forger),
            build_verification_authorization_jwt(&["ahv"], &url, &key),
            build_issuance_authorization_jwt("urn:vct:example", &url, &key),
            build_issuance_authorization_jwt("urn:vct:unprotected", &url, &key),
            build_issuance_authorization_jwt("urn:vct:forged", &url, &forger),
        ]
        .iter()
        .map(|jwt| jwt.parse().unwrap())
        .collect();
        let reports: Vec<Report<'_>> = statements
            .iter()
            .map(|statement| verify(statement, &mut context).unwrap())
            .collect();

        assert_eq!(
            marker_lines(true, &reports, None),
            [
                "  Verified Identity                [—]    no statement",
                "  Compliant Actor                  [ok]   not on the non-compliance list",
                "  Transparent Verification         [ok]   2 of 3 statement(s) valid",
                "                                          scope age",
                "  Governed use case authorization  [ok]   3 of 4 statement(s) valid",
                "                                          may request ahv",
                "                                          may issue urn:vct:example",
                "                                          may issue urn:vct:unprotected (not a \
                 protected type, needs no authorization)",
            ]
        );

        let only_forged = marker_lines(true, &reports, Some("forged"));
        assert_eq!(
            only_forged[2],
            "  Transparent Verification         [fail] 0 of 1 statement(s) valid"
        );
        let unknown_scope = marker_lines(true, &reports, Some("unknown"));
        assert_eq!(
            unknown_scope[2],
            "  Transparent Verification         [—]    no statement"
        );
    }

    #[test]
    fn a_did_on_the_non_compliance_list_is_not_compliant() {
        let (key, mut context) = trusted_issuer();
        let server = serve_status_list(StatusValue::Valid, &key);
        let mut check = |actors: &[&str]| {
            let jwt = build_non_compliance_list_jwt(actors, &server.uri(), &key);
            let list = jwt.parse().unwrap();
            check_compliance(&did(SUBJECT), &list, &did(ISSUER), NOW, &mut context).unwrap()
        };

        assert!(check(&[OTHER_SUBJECT]).passed());
        let listed = check(&[OTHER_SUBJECT, SUBJECT]);
        assert!(!listed.passed());
        assert_eq!(
            listed.message(),
            "on the non-compliance list since 2026-12-01T08:00:00Z: Phishing"
        );
    }

    #[test]
    fn a_non_compliance_list_that_is_not_valid_is_an_error_not_a_verdict() {
        let (key, mut context) = trusted_issuer();
        let server = serve_status_list(StatusValue::Revoked, &key);
        let forger = generate_ecdsa_key_pair().0;
        for (signing_key, problem) in [(&forger, "signature:"), (&key, "status: revoked")] {
            let jwt = build_non_compliance_list_jwt(&[], &server.uri(), signing_key);
            let list = jwt.parse().unwrap();
            match check_compliance(&did(SUBJECT), &list, &did(ISSUER), NOW, &mut context) {
                Err(TrustError::NonComplianceListInvalid(message)) => {
                    assert!(message.starts_with(problem), "{message}");
                }
                other => panic!("expected NonComplianceListInvalid, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_trust_list_is_not_about_a_did() {
        let key = generate_ecdsa_key_pair().0;
        let mut args = verify_args();
        args.jwt = Some(build_non_compliance_list_jwt(
            &[],
            "https://status.example.com/1.jwt",
            &key,
        ));
        assert!(matches!(run(args), Err(TrustError::ListHasNoSubject)));
    }

    #[test]
    fn an_inactive_did_is_equipped_for_nothing() {
        let (key, mut context) = trusted_issuer();
        let statement = verification_query(json!({}), &key);
        let reports = [verify(&statement, &mut context).unwrap()];

        let lines = marker_lines(false, &reports, None);

        // Compliance does not depend on the DID being active.
        let supported: Vec<&String> = lines.iter().filter(|line| line.contains("[ok]")).collect();
        assert_eq!(supported.len(), 1);
        assert!(supported[0].contains("Compliant Actor"));
    }

    fn verify_args() -> VerifyArgs {
        VerifyArgs {
            did: Some(DIDTarget::Did(did(SUBJECT))),
            jwt: None,
            jwt_file: None,
            scope: None,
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
        let other_issuer = Some(did(OTHER_ISSUER));
        let query = build_verification_query_jwt("age", json!({}), &generate_ecdsa_key_pair().0);
        let identity = build_identity_statement_jwt(SUBJECT, json!({}));
        let args = |jwt: &str, trust_issuer, transparency_issuer| VerifyArgs {
            did: None,
            jwt: Some(jwt.to_string()),
            jwt_file: None,
            scope: None,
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
        args.transparency_issuer = Some(did(OTHER_ISSUER));
        let jwt = build_verification_query_jwt("age", json!({}), &generate_ecdsa_key_pair().0);
        fs::write(&path, format!("{jwt}\n")).unwrap();

        assert_eq!(run(args).unwrap(), VerifyOutcome::Untrusted);

        let mut args = verify_args();
        args.jwt_file = Some(directory.path().join("missing.jwt"));
        assert!(matches!(run(args), Err(TrustError::Input(_))));
    }

    #[test]
    fn trust_registry_without_https_is_not_contacted() {
        let server = serve(ResponseTemplate::new(200), 0);
        let mut args = verify_args();
        args.trust_registry_url = Some(server.uri());
        assert!(matches!(
            run(args),
            Err(TrustError::Registry(RegistryError::InvalidBaseUrl { .. }))
        ));
    }

    const IDENTITY_PATH: &str = "/api/v2/identity-trust-statement/";
    const QUERY_PATH: &str = "/api/v2/verification-query-public-statement/";

    // A trust registry that has this non-compliance trust list and, if given, the statement about
    // `SUBJECT` at the endpoint for its type.
    fn trust_registry(statement: Option<(&str, &str)>, non_compliance_list: &str) -> MockServer {
        let server = block_on(MockServer::start());
        for endpoint in [
            IDENTITY_PATH,
            QUERY_PATH,
            "/api/v2/protected-verification-authorization-trust-statement/",
            "/api/v2/protected-issuance-authorization-trust-statement/",
        ] {
            let jwts = match statement {
                Some((statement_endpoint, jwt)) if statement_endpoint == endpoint => vec![jwt],
                _ => vec![],
            };
            let page = json!({ "content": jwts, "page": { "number": 0, "totalPages": 1 } });
            let mock = Mock::given(method("GET"))
                .and(path(endpoint))
                .and(query_param("sub", SUBJECT))
                .respond_with(ResponseTemplate::new(200).set_body_json(page));
            block_on(mock.mount(&server));
        }
        let mock = Mock::given(method("GET"))
            .and(path("/api/v2/non-compliance-trust-list"))
            .respond_with(ResponseTemplate::new(200).set_body_string(non_compliance_list));
        block_on(mock.mount(&server));
        server
    }

    fn verify_subject(
        registry: &MockServer,
        context: &mut VerifyContext,
        load_did_log: impl Fn(&DID) -> Result<VerifiedDIDLog, LogError>,
    ) -> Result<VerifyOutcome, VerifyError> {
        let client =
            TrustRegistryClient::with_http(&registry.uri(), reqwest::Client::new()).unwrap();
        verify_statements_about(
            &did(SUBJECT),
            &verify_args(),
            &client,
            context,
            NOW,
            load_did_log,
        )
    }

    // `SUBJECT` has no DID log of its own. That of `ISSUER` stands in for it, because only its
    // status matters.
    fn subject_log(requested: &DID, is_deactivated: bool) -> Result<VerifiedDIDLog, LogError> {
        assert_eq!(*requested, did(SUBJECT));
        let (_key, context) = trusted_issuer();
        let mut log = context.issuer_logs[&did(ISSUER)].clone();
        if is_deactivated {
            log.deactivate(&issuer_update_key()).unwrap();
        }
        Ok(log)
    }

    // Each untrusted case differs from the trusted one in a single point.
    #[test]
    fn a_did_is_trusted_only_if_nothing_speaks_against_it() {
        let (key, mut context) = trusted_issuer();
        let status_list = serve_status_list(StatusValue::Valid, &key);
        let url = status_list.uri();
        let forger = generate_ecdsa_key_pair().0;

        let identity = build_signed_identity_statement_jwt(SUBJECT, &url, &key);
        let forged = build_signed_identity_statement_jwt(SUBJECT, &url, &forger);
        let about_another_did = build_signed_identity_statement_jwt(OTHER_SUBJECT, &url, &key);
        let query = build_verification_query_jwt("age", json!({}), &key);
        let other_did_listed = build_non_compliance_list_jwt(&[OTHER_SUBJECT], &url, &key);
        let subject_listed = build_non_compliance_list_jwt(&[SUBJECT], &url, &key);

        let mut outcome = |statement: (&str, &str), list: &str, is_deactivated: bool| {
            let registry = trust_registry(Some(statement), list);
            let load_did_log = |requested: &DID| subject_log(requested, is_deactivated);
            verify_subject(&registry, &mut context, load_did_log).unwrap()
        };

        assert_eq!(
            outcome((IDENTITY_PATH, &identity), &other_did_listed, false),
            VerifyOutcome::Trusted
        );
        assert_eq!(
            outcome((IDENTITY_PATH, &identity), &other_did_listed, true),
            VerifyOutcome::Untrusted
        );
        assert_eq!(
            outcome((IDENTITY_PATH, &identity), &subject_listed, false),
            VerifyOutcome::Untrusted
        );
        for (endpoint, jwt) in [
            (IDENTITY_PATH, &forged),
            (IDENTITY_PATH, &about_another_did),
            (QUERY_PATH, &query),
        ] {
            assert_eq!(
                outcome((endpoint, jwt), &other_did_listed, false),
                VerifyOutcome::Untrusted,
                "{jwt}"
            );
        }
    }

    #[test]
    fn a_did_without_statements_is_untrusted_and_its_log_is_not_loaded() {
        let (key, mut context) = trusted_issuer();
        let status_list = serve_status_list(StatusValue::Valid, &key);
        let list = build_non_compliance_list_jwt(&[], &status_list.uri(), &key);
        let registry = trust_registry(None, &list);

        let outcome = verify_subject(&registry, &mut context, |_| {
            panic!("the DID log is not needed")
        });

        assert_eq!(outcome.unwrap(), VerifyOutcome::Untrusted);
    }

    // "Untrusted" would be a statement about the DID, although the registry did not answer.
    #[test]
    fn missing_answers_are_errors_not_verdicts() {
        let (key, mut context) = trusted_issuer();
        let load_did_log = |requested: &DID| subject_log(requested, false);

        let unavailable = serve(ResponseTemplate::new(503), 1);
        assert!(matches!(
            verify_subject(&unavailable, &mut context, load_did_log),
            Err(TrustError::Registry(RegistryError::HttpStatus {
                status: 503,
                ..
            }))
        ));

        let status_list = serve_status_list(StatusValue::Valid, &key);
        let identity = build_signed_identity_statement_jwt(SUBJECT, &status_list.uri(), &key);
        let without_list = trust_registry(Some((IDENTITY_PATH, &identity)), "");
        assert!(matches!(
            verify_subject(&without_list, &mut context, load_did_log),
            Err(TrustError::List { .. })
        ));
    }

    fn verify_single_jwt(
        jwt: &str,
        subject: Option<&DID>,
        context: &mut VerifyContext,
    ) -> VerifyOutcome {
        verify_jwt(jwt, subject, &verify_args(), NOW, context).unwrap()
    }

    // Each untrusted case differs from a trusted one in a single point.
    #[test]
    fn a_single_statement_is_trusted_only_if_every_check_passes() {
        let (key, mut context) = trusted_issuer();
        let status_list = serve_status_list(StatusValue::Valid, &key);
        let revoked_list = serve_status_list(StatusValue::Revoked, &key);
        let forger = generate_ecdsa_key_pair().0;
        let url = status_list.uri();
        let identity = build_signed_identity_statement_jwt(SUBJECT, &url, &key);
        let query = build_verification_query_jwt("age", json!({}), &key);
        let forged = build_signed_identity_statement_jwt(SUBJECT, &url, &forger);
        let revoked = build_signed_identity_statement_jwt(SUBJECT, &revoked_list.uri(), &key);
        let expired = build_verification_query_jwt("age", json!({ "exp": NOW - 1 }), &key);
        let subject = did(SUBJECT);
        let other_subject = did(OTHER_SUBJECT);

        for (jwt, subject) in [
            (&identity, None),
            (&identity, Some(&subject)),
            (&query, None),
        ] {
            assert_eq!(
                verify_single_jwt(jwt, subject, &mut context),
                VerifyOutcome::Trusted,
                "{jwt}"
            );
        }
        for (jwt, subject) in [
            (&identity, Some(&other_subject)),
            (&forged, None),
            (&revoked, None),
            (&expired, None),
        ] {
            assert_eq!(
                verify_single_jwt(jwt, subject, &mut context),
                VerifyOutcome::Untrusted,
                "{jwt}"
            );
        }
    }

    #[test]
    fn a_single_trust_list_is_trusted_only_if_every_check_passes() {
        let (key, mut context) = trusted_issuer();
        let status_list = serve_status_list(StatusValue::Valid, &key);
        let revoked_list = serve_status_list(StatusValue::Revoked, &key);
        let forger = generate_ecdsa_key_pair().0;
        let url = status_list.uri();
        let valid = build_non_compliance_list_jwt(&[OTHER_SUBJECT], &url, &key);
        let forged = build_non_compliance_list_jwt(&[OTHER_SUBJECT], &url, &forger);
        let revoked = build_non_compliance_list_jwt(&[OTHER_SUBJECT], &revoked_list.uri(), &key);

        for (jwt, expected_outcome) in [
            (&valid, VerifyOutcome::Trusted),
            (&forged, VerifyOutcome::Untrusted),
            (&revoked, VerifyOutcome::Untrusted),
        ] {
            assert_eq!(
                verify_single_jwt(jwt, None, &mut context),
                expected_outcome,
                "{jwt}"
            );
        }
    }
}
