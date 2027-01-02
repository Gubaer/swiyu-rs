use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Value;
use swiyu_core::did::DID;
use swiyu_core::truststatement::{DcqlQuery, LocalizedText, VerificationQueryPublicStatement};
use swiyu_registries::trust::{
    StatementFilter, SubjectStatementType, VqpsSubmission, VqpsSubmissionRequest,
};
use swiyu_registries::{AccessToken, RegistryError, TrustRegistryApiClient, TrustRegistryClient};

use crate::cmd::{block_on, file};
use crate::keystore::{DIDTarget, KeyStore};
use crate::swiyu;
use crate::terminal;
use crate::unix_time;

use super::{
    POLL_INTERVAL, VqpsError, print_field, print_outcome, publication_result, wait_for_publication,
};

pub struct SubmitArgs {
    pub input: PathBuf,
    pub did: Option<DIDTarget>,
    pub out: Option<PathBuf>,
    pub force: bool,
    // `None`: do not wait for the publication.
    pub wait_timeout: Option<Duration>,
    pub dry_run: bool,
    pub trust_registry_api_url: Option<String>,
    pub trust_registry_url: Option<String>,
}

// The content of the input file. A subset of the request body of the trust registry API, so that an
// example from its documentation can be used.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VqpsDraft {
    sub: Option<String>,
    purpose_name: LocalizedText,
    purpose_description: LocalizedText,
    scope: String,
    query: DcqlQuery,
    // Part of the request body, but not up to the user. Read to give a helpful error message.
    #[serde(rename = "waitForPublication")]
    wait_for_publication: Option<IgnoredAny>,
}

impl VqpsDraft {
    // Checks the content and completes it with the DID given on the command line.
    fn into_request(self, did: Option<DID>) -> Result<VqpsSubmissionRequest, VqpsError> {
        if self.wait_for_publication.is_some() {
            return Err(VqpsError::WaitForPublicationInInput);
        }
        let sub = match self.sub {
            Some(sub) => match sub.parse::<DID>() {
                Ok(did) => Some(did),
                Err(source) => return Err(VqpsError::InvalidSubject { sub, source }),
            },
            None => None,
        };
        let subject = match (did, sub) {
            (Some(did), Some(sub)) if did != sub => {
                return Err(VqpsError::SubjectMismatch {
                    did: Box::new(did),
                    sub: Box::new(sub),
                });
            }
            (Some(did), _) => did,
            (None, Some(sub)) => sub,
            (None, None) => return Err(VqpsError::SubjectMissing),
        };
        // A space would make it two OpenID4VP scopes.
        if self.scope.is_empty() || self.scope.contains(char::is_whitespace) {
            return Err(VqpsError::InvalidScope(self.scope));
        }
        VerificationQueryPublicStatement::check_draft(
            &self.purpose_name,
            &self.purpose_description,
            &self.query,
        )?;
        Ok(VqpsSubmissionRequest {
            subject,
            purpose_name: self.purpose_name,
            purpose_description: self.purpose_description,
            scope: self.scope,
            query: self.query,
        })
    }
}

pub fn cmd_submit(store: &KeyStore, args: SubmitArgs) -> Result<(), VqpsError> {
    let did = match &args.did {
        Some(target) => Some(store.resolve_did(target)?),
        None => None,
    };
    let text = fs::read_to_string(&args.input).map_err(|source| VqpsError::ReadInput {
        path: args.input.clone(),
        source,
    })?;
    let draft: VqpsDraft = serde_json::from_str(&text).map_err(|source| VqpsError::ParseInput {
        path: args.input.clone(),
        source,
    })?;
    let request = draft.into_request(did)?;

    if args.dry_run {
        warn_about_same_scope(args.trust_registry_url, &request);
        let body = serde_json::to_string_pretty(&Value::from(&request))
            .expect("a JSON value is serialisable");
        println!("{}", terminal::escape_lines(&body));
        eprintln!("Dry run: nothing was submitted.");
        return Ok(());
    }

    let api_url = args
        .trust_registry_api_url
        .ok_or(VqpsError::ApiUrlMissing)?;
    // Checked before the submission, which cannot be undone.
    if let Some(path) = &args.out {
        file::check_output(path, args.force)?;
    }
    let (client, token) = swiyu::connect_trust_registry(&api_url)?;
    warn_about_same_scope(args.trust_registry_url, &request);

    let submission = submit(&client, &token, &request)?;
    let Some(timeout) = args.wait_timeout else {
        print_outcome(&submission);
        terminal::print_line(&format!(
            "Follow it with: swiyu-cli trust vqps status --id {}",
            submission.id
        ));
        return Ok(());
    };
    let submission = wait_for_publication(&client, &token, submission, timeout, POLL_INTERVAL)?;
    print_outcome(&submission);
    let jwt = published_jwt(&submission, &request)?;

    file::write_output(&format!("{jwt}\n"), args.out.as_deref(), args.force)?;
    if let Some(path) = &args.out {
        println!("JWT written to {}", path.display());
        println!(
            "Check it with: swiyu-cli trust verify --jwt-file {}",
            path.display()
        );
    }
    Ok(())
}

// Several active statements with the same scope are allowed, and replacing one is a good reason to
// submit again. So this only warns, and a failing check does not stop the submission.
fn warn_about_same_scope(trust_registry_url: Option<String>, request: &VqpsSubmissionRequest) {
    let Some(url) = trust_registry_url else {
        eprintln!(
            "warning: not checked for an active vqPS with the same scope: \
             --trust-registry-url or SWIYU_TRUST_REGISTRY_URL is not set"
        );
        return;
    };
    let same_scope =
        TrustRegistryClient::new(&url).and_then(|client| find_same_scope(&client, request));
    match same_scope {
        Ok(statements) => {
            for statement in statements {
                let message = format!(
                    "warning: there is already an active vqPS with the scope '{}': {} (expires {})",
                    request.scope,
                    statement.envelope().jti(),
                    unix_time::iso8601(statement.envelope().validity().exp)
                );
                eprintln!("{}", terminal::escape(&message));
            }
        }
        Err(error) => {
            let message =
                format!("warning: not checked for an active vqPS with the same scope: {error}");
            eprintln!("{}", terminal::escape(&message));
        }
    }
}

fn find_same_scope(
    client: &TrustRegistryClient,
    request: &VqpsSubmissionRequest,
) -> Result<Vec<VerificationQueryPublicStatement>, RegistryError> {
    let jwts = block_on(client.fetch_statements(
        SubjectStatementType::VerificationQuery,
        &request.subject,
        StatementFilter::ActiveOnly,
    ))?;
    let mut same_scope = Vec::new();
    for jwt in jwts {
        // A malformed statement does not matter here; `trust lookup` reports it.
        if let Ok(statement) = jwt.parse::<VerificationQueryPublicStatement>()
            && statement.request().scope == request.scope
        {
            same_scope.push(statement);
        }
    }
    Ok(same_scope)
}

// Prints the submission id at once, so that it is known whatever happens while waiting.
fn submit(
    client: &TrustRegistryApiClient,
    token: &AccessToken,
    request: &VqpsSubmissionRequest,
) -> Result<VqpsSubmission, VqpsError> {
    let submission = block_on(client.submit_vqps(token, request)).map_err(|error| match error {
        RegistryError::HttpStatus { status, .. } if status < 500 => VqpsError::Registry(error),
        _ => VqpsError::SubmissionUnclear(error),
    })?;
    println!("Submitted vqPS for {}", request.subject);
    print_field(
        "submission:",
        &format!("{} (version {})", submission.id, submission.version),
    );
    print_field("scope:", &request.scope);
    Ok(submission)
}

// Returns the published statement after checking that it says what was submitted. Other purpose
// texts only cause a warning.
fn published_jwt<'s>(
    submission: &'s VqpsSubmission,
    request: &VqpsSubmissionRequest,
) -> Result<&'s str, VqpsError> {
    let result = publication_result(submission)?;
    let statement: VerificationQueryPublicStatement =
        result
            .jwt
            .parse()
            .map_err(|source| VqpsError::PublishedStatement {
                id: submission.id.clone(),
                source,
            })?;
    for (claim, is_equal) in [
        ("sub", *statement.subject() == request.subject),
        ("scope", statement.request().scope == request.scope),
        ("query", statement.request().query.raw == request.query.raw),
    ] {
        if !is_equal {
            return Err(VqpsError::PublishedContentDiffers {
                id: submission.id.clone(),
                claim,
            });
        }
    }
    for claim in changed_purpose_texts(&statement, request) {
        let message = format!(
            "warning: submission {}: the {claim} of the published statement is not the submitted one",
            submission.id
        );
        eprintln!("{}", terminal::escape(&message));
    }
    Ok(&result.jwt)
}

// The purpose texts are shown to the holder, so the verifier should know if the registry changed
// them.
fn changed_purpose_texts(
    statement: &VerificationQueryPublicStatement,
    request: &VqpsSubmissionRequest,
) -> Vec<&'static str> {
    let mut changed = Vec::new();
    if *statement.purpose_name() != request.purpose_name {
        changed.push("purpose_name");
    }
    if *statement.purpose_description() != request.purpose_description {
        changed.push("purpose_description");
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{client, published_json, registry, submission_json, token};
    use super::*;
    use crate::cmd::trust::test_support::{SUBJECT, build_verification_query_jwt, did, serve};
    use crate::crypto::generate_ecdsa_key_pair;
    use serde_json::json;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const SCOPE: &str = "com.example.age_check";
    const OTHER_DID: &str =
        "did:webvh:Qmotherxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:other.example.com";

    // The same query as in the statements of `build_verification_query_jwt`.
    fn draft_json() -> Value {
        json!({
            "sub": SUBJECT,
            "purpose_name": { "default": "Age check", "de-CH": "Alterskontrolle" },
            "purpose_description": { "default": "We check that you are over 18." },
            "scope": SCOPE,
            "query": {
                "credentials": [{
                    "id": "eid",
                    "format": "dc+sd-jwt",
                    "meta": { "vct_values": ["urn:vct:example", "example-sdjwt"] },
                    "claims": [{ "path": ["age_over_18"] }, { "path": ["address", "town"] }]
                }]
            }
        })
    }

    fn request_from(draft: Value, did: Option<DID>) -> Result<VqpsSubmissionRequest, VqpsError> {
        serde_json::from_value::<VqpsDraft>(draft)
            .unwrap()
            .into_request(did)
    }

    fn request() -> VqpsSubmissionRequest {
        request_from(draft_json(), None).unwrap()
    }

    fn statement_jwt(scope: &str, payload_overrides: Value) -> String {
        build_verification_query_jwt(scope, payload_overrides, &generate_ecdsa_key_pair().0)
    }

    #[test]
    fn the_verifier_did_comes_from_the_file_or_the_command_line() {
        let mut without_sub = draft_json();
        without_sub.as_object_mut().unwrap().remove("sub");

        assert_eq!(request().subject, did(SUBJECT));
        assert_eq!(
            request_from(draft_json(), Some(did(SUBJECT)))
                .unwrap()
                .subject,
            did(SUBJECT)
        );
        assert_eq!(
            request_from(without_sub.clone(), Some(did(OTHER_DID)))
                .unwrap()
                .subject,
            did(OTHER_DID)
        );
        assert!(matches!(
            request_from(draft_json(), Some(did(OTHER_DID))),
            Err(VqpsError::SubjectMismatch { .. })
        ));
        assert!(matches!(
            request_from(without_sub, None),
            Err(VqpsError::SubjectMissing)
        ));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let mut draft = draft_json();
        draft["purpose_desciption"] = json!({ "default": "Typo" });
        let error = serde_json::from_value::<VqpsDraft>(draft).unwrap_err();
        assert!(error.to_string().contains("purpose_desciption"), "{error}");
    }

    #[test]
    fn content_breaking_a_rule_is_rejected() {
        let rejection = |field: &str, value: Value| {
            let mut draft = draft_json();
            draft[field] = value;
            request_from(draft, None).unwrap_err()
        };
        assert!(matches!(
            rejection("waitForPublication", json!(true)),
            VqpsError::WaitForPublicationInInput
        ));
        assert!(matches!(
            rejection("sub", json!("did:tdw:QmOld:example.com")),
            VqpsError::InvalidSubject { .. }
        ));
        for scope in ["", "two scopes"] {
            assert!(matches!(
                rejection("scope", json!(scope)),
                VqpsError::InvalidScope(_)
            ));
        }
        assert!(matches!(
            rejection("purpose_name", json!({ "default": "a".repeat(41) })),
            VqpsError::Content(_)
        ));
        assert!(matches!(
            rejection("query", json!({ "credentials": [] })),
            VqpsError::Content(_)
        ));
    }

    #[test]
    fn only_active_statements_with_the_same_scope_are_reported() {
        let page = json!({
            "content": [
                statement_jwt(SCOPE, json!({})),
                statement_jwt("com.example.other", json!({})),
                "malformed"
            ],
            "page": { "number": 0, "totalPages": 1 }
        });
        let server = serve(ResponseTemplate::new(200).set_body_json(page), 1);
        let public_client =
            TrustRegistryClient::with_http(&server.uri(), reqwest::Client::new()).unwrap();

        let same_scope = find_same_scope(&public_client, &request()).unwrap();

        assert_eq!(same_scope.len(), 1);
        assert_eq!(same_scope[0].request().scope, SCOPE);
    }

    // Submits and waits against a registry that answers the status requests with `status_answers`.
    fn submit_and_wait(
        status_answers: Vec<ResponseTemplate>,
        timeout: Duration,
    ) -> Result<String, VqpsError> {
        let server = registry(status_answers);
        let client = client(&server);
        let submission = submit(&client, &token(), &request())?;
        let submission =
            wait_for_publication(&client, &token(), submission, timeout, Duration::ZERO)?;
        published_jwt(&submission, &request()).map(String::from)
    }

    fn ok(body: Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(body)
    }

    const LONG: Duration = Duration::from_secs(60);

    #[test]
    fn the_jwt_is_returned_once_published() {
        let jwt = statement_jwt(SCOPE, json!({}));
        let answers = vec![
            ok(submission_json("ACCEPTED")),
            // A passing failure does not end the waiting.
            ResponseTemplate::new(503),
            ok(published_json(&jwt)),
        ];
        assert_eq!(submit_and_wait(answers, LONG).unwrap(), jwt);
    }

    #[test]
    fn a_failed_publication_reports_the_reason() {
        let mut failed = submission_json("PUBLICATION_FAILED");
        failed["publicationFailureReason"] = json!("UNKNOWN");
        match submit_and_wait(vec![ok(failed)], LONG) {
            Err(VqpsError::PublicationFailed { reason, .. }) => assert_eq!(reason, "UNKNOWN"),
            other => panic!("expected PublicationFailed, got {other:?}"),
        }
    }

    #[test]
    fn a_status_that_is_not_known_is_an_error() {
        assert!(matches!(
            submit_and_wait(vec![ok(submission_json("WITHDRAWN"))], LONG),
            Err(VqpsError::NotPublished { status, .. }) if status == "WITHDRAWN"
        ));
    }

    #[test]
    fn waiting_ends_at_the_timeout() {
        assert!(matches!(
            submit_and_wait(vec![], Duration::ZERO),
            Err(VqpsError::WaitTimeout { .. })
        ));
    }

    #[test]
    fn a_statement_that_is_not_the_submitted_one_is_an_error() {
        let query = json!({ "credentials": [] });
        for (jwt, expected_claim) in [
            (statement_jwt(SCOPE, json!({ "sub": OTHER_DID })), "sub"),
            (statement_jwt("com.example.other", json!({})), "scope"),
            (
                statement_jwt(
                    SCOPE,
                    json!({ "request": { "type": "DCQL", "scope": SCOPE, "query": query } }),
                ),
                "query",
            ),
        ] {
            match submit_and_wait(vec![ok(published_json(&jwt))], LONG) {
                Err(VqpsError::PublishedContentDiffers { claim, .. }) => {
                    assert_eq!(claim, expected_claim);
                }
                other => panic!("expected PublishedContentDiffers, got {other:?}"),
            }
        }
    }

    #[test]
    fn changed_purpose_texts_are_named() {
        let changed = |overrides: Value| {
            let statement = statement_jwt(SCOPE, overrides).parse().unwrap();
            changed_purpose_texts(&statement, &request())
        };
        let submitted = json!({
            "purpose_name": "Age check",
            "purpose_name#de-CH": "Alterskontrolle",
            "purpose_description": "We check that you are over 18.",
        });
        assert!(changed(submitted.clone()).is_empty());

        let mut other_translation = submitted.clone();
        other_translation["purpose_name#de-CH"] = json!("Andere Kontrolle");
        assert_eq!(changed(other_translation), ["purpose_name"]);

        let mut other_description = submitted;
        other_description["purpose_description"] = json!("We check something else.");
        assert_eq!(changed(other_description), ["purpose_description"]);
    }

    #[test]
    fn only_a_rejected_submission_certainly_does_not_exist() {
        let submit_to = |status: u16| {
            let server = block_on(async {
                let server = MockServer::start().await;
                Mock::given(method("POST"))
                    .respond_with(ResponseTemplate::new(status))
                    .mount(&server)
                    .await;
                server
            });
            submit(&client(&server), &token(), &request()).unwrap_err()
        };
        assert!(matches!(submit_to(400), VqpsError::Registry(_)));
        assert!(matches!(submit_to(504), VqpsError::SubmissionUnclear(_)));
    }
}
