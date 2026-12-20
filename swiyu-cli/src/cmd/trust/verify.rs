use std::collections::HashMap;
use std::str::FromStr;

use reqwest::blocking::Client;
use serde_json::{Map, Value};
use swiyu_core::key_id::VerificationMethodId;

use swiyu_core::did::DID;
use swiyu_core::diddoc::{DIDDoc, VerificationRelationship};
use swiyu_core::didlog::DIDLog;
use swiyu_core::jws::{ALG_ES256, CompactJws, JwsVerifyError, VerifyingKey};
use swiyu_core::statuslist::{STATUSLIST_JWT_TYP, StatusList, StatusValue};
use swiyu_core::truststatement::IdentityTrustStatement;

use crate::cmd::didlog::{DIDLogSource, LogError, PersistedDIDLog};
use crate::cmd::http::{self, FetchOutcome};
use crate::keystore::{DIDTarget, KeyStore};
use crate::terminal;
use crate::unix_time;

use super::TrustError;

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

    let mut context = VerifyContext::new(http::https_client()?, expected_issuer, did);
    let now = unix_time::now();

    let mut reports = Vec::with_capacity(statements.len());
    for statement in &statements {
        reports.push(verify_one(statement, now, &mut context)?);
    }

    print_header(&context.subject, &context.expected_issuer);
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

// Caches make a run fetch each issuer DID and each status-list URL at most once,
// however many statements reference them.
struct VerifyContext {
    // Fetches the status lists.
    http_client: Client,
    // The DID in every statement's `kid` must equal this, and the status list a
    // statement points to must be signed by it.
    expected_issuer: DID,
    // Every statement's `sub` must equal this.
    subject: DID,
    issuer_docs: HashMap<DID, DIDDoc>,
    // Holds only lists whose signature has been verified.
    status_lists: HashMap<String, StatusList>,
}

impl VerifyContext {
    fn new(http_client: Client, expected_issuer: DID, subject: DID) -> Self {
        Self {
            http_client,
            expected_issuer,
            subject,
            issuer_docs: HashMap::new(),
            status_lists: HashMap::new(),
        }
    }
}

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

#[derive(Debug)]
enum Check {
    Ok(String),
    Fail(String),
    Skip(String),
}

impl Check {
    fn passed(&self) -> bool {
        matches!(self, Check::Ok(_))
    }

    fn marker(&self) -> &'static str {
        match self {
            Check::Ok(_) => "[ok]  ",
            Check::Fail(_) => "[fail]",
            Check::Skip(_) => "[skip]",
        }
    }

    fn message(&self) -> &str {
        match self {
            Check::Ok(message) | Check::Fail(message) | Check::Skip(message) => message,
        }
    }
}

fn verify_one<'s>(
    statement: &'s IdentityTrustStatement,
    now: u64,
    context: &mut VerifyContext,
) -> Result<Report<'s>, VerifyError> {
    let issuer_check = check_issuer(statement, &context.expected_issuer);
    let subject_check = check_subject(statement, &context.subject);

    // The issuer's key is only fetched for an issuer that is trusted anyway.
    let signature_check = if issuer_check.passed() {
        verify_signature(statement, context)?
    } else {
        Check::Skip("(issuer mismatch)".into())
    };

    let freshness_check = check_freshness(statement, now);

    // The status list is only meaningful if the signature is trusted.
    let status_check = if signature_check.passed() {
        check_status(statement, now, context)?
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

fn check_issuer(statement: &IdentityTrustStatement, expected_issuer: &DID) -> Check {
    if statement.issuer() == expected_issuer {
        Check::Ok("matches expected issuer".into())
    } else {
        Check::Fail(format!(
            "{} (does not match expected issuer)",
            statement.issuer()
        ))
    }
}

fn check_subject(statement: &IdentityTrustStatement, subject: &DID) -> Check {
    if statement.sub == *subject {
        Check::Ok("matches the verified DID".into())
    } else {
        Check::Fail(format!("{} (not the verified DID)", statement.sub))
    }
}

fn verify_signature(
    statement: &IdentityTrustStatement,
    context: &mut VerifyContext,
) -> Result<Check, VerifyError> {
    // Parsing guarantees ES256 and a kid of the form `<issuer DID>#<key id>`.
    let doc = load_issuer_doc(statement.issuer(), &mut context.issuer_docs)?;
    let key = match find_verifying_key(doc, &statement.kid) {
        Ok(key) => key,
        Err(error) => return Ok(Check::Fail(error.to_string())),
    };

    match key.verify(statement.signing_input.as_bytes(), &statement.signature) {
        Ok(()) => Ok(Check::Ok(format!("valid (kid: {})", statement.kid))),
        Err(JwsVerifyError::InvalidSignatureLength { .. }) => Ok(Check::Fail(
            "signature bytes are not a valid ES256 signature".into(),
        )),
        Err(_) => Ok(Check::Fail("signature does not verify".into())),
    }
}

fn check_freshness(statement: &IdentityTrustStatement, now: u64) -> Check {
    if let Some(not_before) = statement.nbf
        && now < not_before
    {
        return Check::Fail(format!(
            "now < nbf ({} < {})",
            unix_time::iso8601(now),
            unix_time::iso8601(not_before)
        ));
    }
    if now >= statement.exp {
        return Check::Fail(format!("expired at {}", unix_time::iso8601(statement.exp)));
    }
    let not_before = statement
        .nbf
        .map(unix_time::iso8601)
        .unwrap_or_else(|| "—".into());
    Check::Ok(format!(
        "now within nbf..exp ({not_before}..{})",
        unix_time::iso8601(statement.exp)
    ))
}

fn check_status(
    statement: &IdentityTrustStatement,
    now: u64,
    context: &mut VerifyContext,
) -> Result<Check, VerifyError> {
    let pointer = &statement.status;
    let list = load_status_list(pointer.uri(), now, context)?;
    let bits = list.bits();
    let idx = pointer.idx();
    Ok(match list.value_at(idx)? {
        StatusValue::Valid => Check::Ok(format!("valid (idx={idx}, bits={bits})")),
        StatusValue::Revoked => Check::Fail(format!("revoked (idx={idx}, bits={bits})")),
        StatusValue::Suspended => Check::Fail(format!("suspended (idx={idx}, bits={bits})")),
        StatusValue::Reserved(n) => Check::Fail(format!("reserved={n} (idx={idx}, bits={bits})")),
    })
}

fn load_issuer_doc<'a>(
    issuer: &DID,
    cache: &'a mut HashMap<DID, DIDDoc>,
) -> Result<&'a DIDDoc, VerifyError> {
    if !cache.contains_key(issuer) {
        // The issuer's DID document supplies the key the trust statement is
        // checked against, so its log must pass hash-chain and proof checks.
        let log = PersistedDIDLog::load(DIDLogSource::Did(issuer.clone()))
            .map_err(|source| VerifyError::IssuerResolution {
                issuer: Box::new(issuer.clone()),
                source: Box::new(source),
            })?
            .log;
        cache.insert(issuer.clone(), active_issuer_doc(issuer, &log)?);
    }
    // Inserted above if it was missing.
    Ok(cache.get(issuer).expect("the issuer is cached"))
}

// The document of a deactivated DID may still list keys, so it is not used.
fn active_issuer_doc(issuer: &DID, log: &DIDLog) -> Result<DIDDoc, VerifyError> {
    if log.is_deactivated() {
        return Err(VerifyError::IssuerDeactivated(Box::new(issuer.clone())));
    }
    log.did_doc()?
        .ok_or_else(|| VerifyError::IssuerLogEmpty(Box::new(issuer.clone())))
}

#[derive(Debug, thiserror::Error)]
pub enum IssuerKeyError {
    #[error("no verification method with id '{0}' in assertionMethod")]
    MethodMissing(Box<VerificationMethodId>),
    #[error("cannot read the key of verification method '{kid}': {source}")]
    Key {
        kid: Box<VerificationMethodId>,
        #[source]
        source: JwsVerifyError,
    },
    #[error("expected ES256 key, got {0}")]
    NotEs256(&'static str),
}

fn find_verifying_key(
    doc: &DIDDoc,
    kid: &VerificationMethodId,
) -> Result<VerifyingKey, IssuerKeyError> {
    let method = doc
        .method_for(VerificationRelationship::AssertionMethod, &kid.to_string())
        .ok_or_else(|| IssuerKeyError::MethodMissing(Box::new(kid.clone())))?;
    let key = VerifyingKey::try_from(method).map_err(|source| IssuerKeyError::Key {
        kid: Box::new(kid.clone()),
        source,
    })?;
    if key.alg() != ALG_ES256 {
        return Err(IssuerKeyError::NotEs256(key.alg()));
    }
    Ok(key)
}

fn load_status_list<'a>(
    url: &str,
    now: u64,
    context: &'a mut VerifyContext,
) -> Result<&'a StatusList, VerifyError> {
    if !context.status_lists.contains_key(url) {
        let text = match http::fetch_text(&context.http_client, url)? {
            FetchOutcome::Ok(t) => t,
            FetchOutcome::NotFound => {
                return Err(VerifyError::StatusListMalformed {
                    url: url.to_string(),
                    reason: "registry returned 404".into(),
                });
            }
        };
        let list = parse_and_verify_status_list(url, text.trim(), now, context)?;
        context.status_lists.insert(url.to_string(), list);
    }
    Ok(context.status_lists.get(url).expect("just inserted"))
}

fn parse_and_verify_status_list(
    url: &str,
    jwt: &str,
    now: u64,
    context: &mut VerifyContext,
) -> Result<StatusList, VerifyError> {
    let CompactJws {
        header,
        payload,
        signing_input,
        signature,
    } = CompactJws::from_str(jwt).map_err(|source| VerifyError::StatusListJws {
        url: url.to_string(),
        source,
    })?;

    let typ = header
        .get("typ")
        .and_then(Value::as_str)
        .unwrap_or("(missing)");
    if typ != STATUSLIST_JWT_TYP {
        return Err(VerifyError::StatusListMalformed {
            url: url.to_string(),
            reason: format!("unexpected typ '{typ}' (expected {STATUSLIST_JWT_TYP})"),
        });
    }

    // The status list must be signed by the statement's issuer. A status list
    // is only checked for a statement whose issuer is the expected one.
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or("(missing)");
    if alg != ALG_ES256 {
        return Err(VerifyError::StatusListMalformed {
            url: url.to_string(),
            reason: format!("unsupported alg '{alg}' (expected ES256)"),
        });
    }
    let kid = header.get("kid").and_then(Value::as_str).ok_or_else(|| {
        VerifyError::StatusListMalformed {
            url: url.to_string(),
            reason: "missing 'kid' in header".into(),
        }
    })?;
    let kid = VerificationMethodId::from_str(kid).map_err(|source| VerifyError::StatusListKid {
        url: url.to_string(),
        kid: kid.to_string(),
        source,
    })?;
    if kid.did != context.expected_issuer {
        return Err(VerifyError::StatusListMalformed {
            url: url.to_string(),
            reason: format!(
                "kid's DID '{}' does not match expected issuer '{}'",
                kid.did, context.expected_issuer
            ),
        });
    }

    // Verify signature.
    let doc = load_issuer_doc(&kid.did, &mut context.issuer_docs)?;
    let verifying_key =
        find_verifying_key(doc, &kid).map_err(|source| VerifyError::StatusListIssuerKey {
            url: url.to_string(),
            source,
        })?;
    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| VerifyError::StatusListSignatureInvalid)?;

    check_status_list_claims(url, &payload, now)?;

    // Decode + decompress + bit-width validate via core. Errors propagate as
    // TrustError::StatusList(StatusListError) through `?`.
    let inner = payload
        .get("status_list")
        .ok_or_else(|| VerifyError::StatusListMalformed {
            url: url.to_string(),
            reason: "payload is missing the `status_list` member".to_string(),
        })?;
    Ok(StatusList::try_from(inner)?)
}

// The signature alone would let a registry hide a revocation by serving an outdated list, or
// another list of the same issuer.
fn check_status_list_claims(
    url: &str,
    payload: &Map<String, Value>,
    now: u64,
) -> Result<(), VerifyError> {
    let not_usable = |reason: String| VerifyError::StatusListNotUsable {
        url: url.to_string(),
        reason,
    };

    let sub = payload
        .get("sub")
        .and_then(Value::as_str)
        .ok_or_else(|| not_usable("missing 'sub' in payload".into()))?;
    if sub != url {
        return Err(not_usable(format!("it was issued for '{sub}'")));
    }
    let expires = payload
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or_else(|| not_usable("missing or non-numeric 'exp' in payload".into()))?;
    if now >= expires {
        return Err(not_usable(format!(
            "expired at {}",
            unix_time::iso8601(expires)
        )));
    }
    if let Some(not_before) = payload.get("nbf") {
        let not_before = not_before
            .as_u64()
            .ok_or_else(|| not_usable("non-numeric 'nbf' in payload".into()))?;
        if now < not_before {
            return Err(not_usable(format!(
                "not valid before {}",
                unix_time::iso8601(not_before)
            )));
        }
    }
    Ok(())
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
        statement.profile_version
    ));
    println!(
        "  iat (issued at):    {}",
        unix_time::iso8601(statement.iat)
    );
    print_check("issuer:", &report.issuer_check);
    print_check("subject:", &report.subject_check);
    print_check("signature:", &report.signature_check);
    print_check("freshness:", &report.freshness_check);
    print_check("status:", &report.status_check);
    terminal::print_line(&format!("  entity name:        {}", statement.entity_name));
    for (language_tag, name) in &statement.entity_name_localized {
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
    use super::super::build_identity_statement_jwt;
    use super::*;
    use crate::cmd::block_on;
    use crate::cmd::http::FetchError;
    use crate::crypto::{generate_ecdsa_key_pair, generate_eddsa_key_pair};
    use crate::keystore::StagedKeys;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature, SigningKey};
    use serde_json::json;
    use swiyu_core::didlog::verify::DIDLogVerifyError;
    use swiyu_registries::common::RegistryError;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Bitstring slot-reading is exhaustively covered by `swiyu_core::statuslist`'s
    // unit tests; we don't duplicate that surface here.

    const SUBJECT: &str = "did:webvh:QmSubject:actor.example.com";
    const ISSUER: &str = "did:webvh:QmIssuer:trust.example.com";

    fn did(text: &str) -> DID {
        DID::from_str(text).unwrap()
    }

    fn statement(payload_overrides: serde_json::Value) -> IdentityTrustStatement {
        build_identity_statement_jwt(SUBJECT, payload_overrides)
            .parse()
            .unwrap()
    }

    // Only the fields `did_status` reads matter; proofs are not verified here.
    fn log_line(version_id: &str, parameters: serde_json::Value) -> String {
        json!({
            "versionId": version_id,
            "versionTime": "2026-12-17T11:01:51Z",
            "parameters": parameters,
            "state": { "id": SUBJECT },
            "proof": []
        })
        .to_string()
    }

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

    fn window(not_before: Option<u64>, expires: u64) -> IdentityTrustStatement {
        let mut overrides = json!({ "exp": expires });
        if let Some(not_before) = not_before {
            overrides["nbf"] = json!(not_before);
        }
        statement(overrides)
    }

    #[test]
    fn check_freshness_within_window() {
        assert!(check_freshness(&window(Some(1000), 2000), 1500).passed());
    }

    #[test]
    fn check_freshness_without_nbf() {
        assert!(check_freshness(&window(None, 2000), 1500).passed());
    }

    #[test]
    fn check_freshness_before_nbf() {
        let check = check_freshness(&window(Some(1000), 2000), 500);
        assert!(matches!(check, Check::Fail(_)));
    }

    #[test]
    fn check_freshness_after_exp() {
        let check = check_freshness(&window(Some(1000), 2000), 3000);
        assert!(matches!(check, Check::Fail(_)));
    }

    #[test]
    fn issuer_is_taken_from_the_kid() {
        let statement = statement(json!({}));
        assert!(check_issuer(&statement, &did(ISSUER)).passed());
        assert!(matches!(
            check_issuer(&statement, &did("did:webvh:QmOther:trust.example.com")),
            Check::Fail(_)
        ));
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
        let mut context = VerifyContext::new(
            Client::new(),
            did("did:webvh:QmOther:trust.example.com"),
            did(SUBJECT),
        );
        let report = verify_one(&statement, 1_800_000_000, &mut context).unwrap();

        assert!(!report.verdict);
        assert!(matches!(report.signature_check, Check::Skip(_)));
        assert!(matches!(report.status_check, Check::Skip(_)));
        assert!(report.freshness_check.passed());
        assert!(context.issuer_docs.is_empty());
        assert!(context.status_lists.is_empty());
    }

    #[test]
    fn authentication_key_of_the_issuer_is_not_accepted() {
        let (_key, context) = trusted_issuer();
        let document = &context.issuer_docs[&did(ISSUER)];
        let kid = format!("{ISSUER}#auth-key-01").parse().unwrap();

        assert!(
            document
                .verification_method_by_id(&format!("{ISSUER}#auth-key-01"))
                .is_some()
        );
        assert!(matches!(
            find_verifying_key(document, &kid),
            Err(IssuerKeyError::MethodMissing(_))
        ));
    }

    #[test]
    fn deactivated_issuer_is_rejected_even_if_its_document_lists_keys() {
        let (_key, context) = trusted_issuer();
        let document = Value::from(context.issuer_docs[&did(ISSUER)].clone());
        let log_with = |parameters: Value| {
            let mut entry: Value =
                serde_json::from_str(&log_line("1-QmGenesis", parameters)).unwrap();
            entry["state"] = document.clone();
            DIDLog::from_str(&entry.to_string()).unwrap()
        };

        assert!(active_issuer_doc(&did(ISSUER), &log_with(json!({}))).is_ok());
        assert!(matches!(
            active_issuer_doc(&did(ISSUER), &log_with(json!({ "deactivated": true }))),
            Err(VerifyError::IssuerDeactivated(_))
        ));
    }

    const NOW: u64 = 1_790_000_000;
    const ISSUER_KEY_ID: &str = "did:webvh:QmIssuer:trust.example.com#assert-key-01";
    // The slot of the status list that `build_identity_statement_jwt` points to.
    const STATUS_INDEX: u64 = 7;

    // A trusted issuer: its signing key, and a context that already holds its DID document, so
    // that no DID log is fetched.
    fn trusted_issuer() -> (SigningKey, VerifyContext) {
        let signing_key = generate_ecdsa_key_pair().0;
        let staged = StagedKeys::from_parts(
            generate_eddsa_key_pair().0,
            generate_ecdsa_key_pair().0,
            signing_key.clone(),
        );
        let document = DIDDoc::new_genesis(
            &did(ISSUER),
            &staged.authentication_key_coords(),
            &staged.assertion_key_coords(),
        );
        let mut context = VerifyContext::new(Client::new(), did(ISSUER), did(SUBJECT));
        context.issuer_docs.insert(did(ISSUER), document);
        (signing_key, context)
    }

    fn sign(signing_input: &str, key: &SigningKey) -> Vec<u8> {
        let signature: Signature = key.sign(signing_input.as_bytes());
        signature.to_bytes().to_vec()
    }

    fn signed_statement(status_list_url: &str, key: &SigningKey) -> IdentityTrustStatement {
        let mut statement = statement(json!({
            "status": { "status_list": { "idx": STATUS_INDEX, "uri": status_list_url } }
        }));
        statement.signature = sign(&statement.signing_input, key);
        statement
    }

    fn status_list_header() -> Value {
        json!({ "typ": "statuslist+jwt", "alg": "ES256", "kid": ISSUER_KEY_ID })
    }

    fn status_list_payload(url: &str, status: StatusValue) -> Value {
        let mut list = StatusList::new(2, 16).unwrap();
        list.set_at(STATUS_INDEX, status).unwrap();
        json!({
            "sub": url,
            "nbf": NOW - 3600,
            "exp": NOW + 3600,
            "status_list": Value::from(&list),
        })
    }

    fn signed_jwt(header: &Value, payload: &Value, key: &SigningKey) -> String {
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
    fn serve_status_list(status: StatusValue, key: &SigningKey) -> MockServer {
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
    fn serve(response: ResponseTemplate, expected_calls: u64) -> MockServer {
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

    #[test]
    fn valid_statement_of_the_trusted_issuer_is_trusted() {
        let (key, mut context) = trusted_issuer();
        let server = serve_status_list(StatusValue::Valid, &key);
        let statement = signed_statement(&server.uri(), &key);

        // The second statement must reuse the status list fetched for the first one.
        for _ in 0..2 {
            let report = verify_one(&statement, NOW, &mut context).unwrap();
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

            let report = verify_one(&statement, NOW, &mut context).unwrap();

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

        let report = verify_one(&statement, NOW, &mut context).unwrap();

        assert!(!report.verdict);
        assert!(matches!(report.signature_check, Check::Fail(_)));
        assert!(matches!(report.status_check, Check::Skip(_)));
    }

    #[test]
    fn signature_of_a_wrong_length_fails_the_check() {
        let (_key, mut context) = trusted_issuer();
        let check = verify_signature(&statement(json!({})), &mut context).unwrap();
        assert_eq!(
            check.message(),
            "signature bytes are not a valid ES256 signature"
        );
        assert!(!check.passed());
    }

    #[test]
    fn statement_signed_with_a_key_the_issuer_does_not_declare_fails_the_check() {
        let (key, mut context) = trusted_issuer();
        let mut statement = signed_statement("https://status.example.com", &key);
        statement.kid.fragment = "assert-key-02".into();

        let check = verify_signature(&statement, &mut context).unwrap();

        assert!(matches!(check, Check::Fail(_)), "{check:?}");
    }

    #[test]
    fn status_list_signed_by_another_key_is_rejected() {
        let (_key, mut context) = trusted_issuer();
        let jwt = signed_jwt(
            &status_list_header(),
            &status_list_payload("url", StatusValue::Valid),
            &generate_ecdsa_key_pair().0,
        );
        assert!(matches!(
            parse_and_verify_status_list("url", &jwt, NOW, &mut context),
            Err(VerifyError::StatusListSignatureInvalid)
        ));
    }

    #[test]
    fn status_list_with_an_unacceptable_header_is_rejected() {
        let (key, mut context) = trusted_issuer();
        for (field, value) in [
            ("typ", Value::Null),
            ("typ", json!("JWT")),
            ("alg", json!("none")),
            ("alg", json!("EdDSA")),
            ("kid", Value::Null),
            (
                "kid",
                json!("did:webvh:QmOther:trust.example.com#assert-key-01"),
            ),
        ] {
            let mut header = status_list_header();
            header[field] = value;
            let jwt = signed_jwt(
                &header,
                &status_list_payload("url", StatusValue::Valid),
                &key,
            );
            let result = parse_and_verify_status_list("url", &jwt, NOW, &mut context);
            assert!(
                matches!(result, Err(VerifyError::StatusListMalformed { .. })),
                "{header}"
            );
        }
    }

    #[test]
    fn status_list_signed_with_an_undeclared_key_id_is_rejected() {
        let (key, mut context) = trusted_issuer();
        let mut header = status_list_header();
        header["kid"] = json!("did:webvh:QmIssuer:trust.example.com#assert-key-02");
        let jwt = signed_jwt(
            &header,
            &status_list_payload("url", StatusValue::Valid),
            &key,
        );
        assert!(matches!(
            parse_and_verify_status_list("url", &jwt, NOW, &mut context),
            Err(VerifyError::StatusListIssuerKey { .. })
        ));
    }

    #[test]
    fn signed_status_list_without_the_list_is_rejected() {
        let (key, mut context) = trusted_issuer();
        let mut payload = status_list_payload("url", StatusValue::Valid);
        payload.as_object_mut().unwrap().remove("status_list");
        let jwt = signed_jwt(&status_list_header(), &payload, &key);
        assert!(matches!(
            parse_and_verify_status_list("url", &jwt, NOW, &mut context),
            Err(VerifyError::StatusListMalformed { .. })
        ));
    }

    #[test]
    fn outdated_or_swapped_status_list_is_rejected() {
        let (key, mut context) = trusted_issuer();
        for (claim, value) in [
            ("sub", Value::Null),
            ("sub", json!("https://status.example.com/another-list.jwt")),
            ("exp", Value::Null),
            ("exp", json!(NOW)),
            ("nbf", json!(NOW + 1)),
            ("nbf", json!("soon")),
        ] {
            let mut payload = status_list_payload("url", StatusValue::Valid);
            payload[claim] = value;
            let jwt = signed_jwt(&status_list_header(), &payload, &key);
            let result = parse_and_verify_status_list("url", &jwt, NOW, &mut context);
            assert!(
                matches!(result, Err(VerifyError::StatusListNotUsable { .. })),
                "{payload}"
            );
        }
    }

    #[test]
    fn missing_status_list_is_an_error_not_a_verdict() {
        let (key, mut context) = trusted_issuer();
        let server = serve(ResponseTemplate::new(404), 1);
        let statement = signed_statement(&server.uri(), &key);
        assert!(matches!(
            verify_one(&statement, NOW, &mut context),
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
