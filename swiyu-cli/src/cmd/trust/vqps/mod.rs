// Publishing verification query public statements (vqPS) through the authenticated trust registry
// API.

pub mod status;
pub mod submit;

use std::io;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use swiyu_core::did::{DID, DIDError};
use swiyu_core::truststatement::{TrustStatementError, VerificationQueryContentError};
use swiyu_registries::common::{AccessToken, RegistryError};
use swiyu_registries::trust::{TrustRegistryClient, VqpsPublicationResult, VqpsSubmission};

use crate::cmd::block_on;
use crate::cmd::file::OutputError;
use crate::keystore::KeyStoreError;
use crate::swiyu::SwiyuError;
use crate::terminal;

const POLL_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, thiserror::Error)]
pub enum VqpsError {
    #[error("--trust-registry-api-url or SWIYU_TRUST_REGISTRY_API_URL is required")]
    ApiUrlMissing,
    #[error("cannot read '{}': {source}", path.display())]
    ReadInput {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("'{}' is not the content of a vqPS: {source}", path.display())]
    ParseInput {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error(
        "remove 'waitForPublication' from the input file; submit waits for the publication unless \
         --no-wait is given"
    )]
    WaitForPublicationInInput,
    #[error("no verifier DID; provide --did or 'sub' in the input file")]
    SubjectMissing,
    #[error("sub '{sub}' is invalid: {source}")]
    InvalidSubject {
        sub: String,
        #[source]
        source: DIDError,
    },
    #[error("--did is {did}, but 'sub' in the input file is {sub}")]
    SubjectMismatch { did: Box<DID>, sub: Box<DID> },
    #[error("scope '{0}' must not be empty or contain whitespace")]
    InvalidScope(String),
    #[error(transparent)]
    Content(#[from] VerificationQueryContentError),
    #[error(
        "{0}; the submission may exist nevertheless, so check with \
         'swiyu-cli trust vqps submissions' before submitting again"
    )]
    SubmissionUnclear(#[source] RegistryError),
    #[error(
        "submission {id} is not published after {} seconds; keep waiting with \
         'swiyu-cli trust vqps status --id {id} --wait'",
        waited.as_secs()
    )]
    WaitTimeout { id: String, waited: Duration },
    #[error("the publication of submission {id} failed: {reason}")]
    PublicationFailed { id: String, reason: String },
    #[error("submission {id} has no published statement; its status is {status}")]
    NotPublished { id: String, status: String },
    #[error("submission {id}: the published statement is malformed: {source}")]
    PublishedStatement {
        id: String,
        #[source]
        source: TrustStatementError,
    },
    #[error("submission {id}: the {claim} of the published statement is not the submitted one")]
    PublishedContentDiffers { id: String, claim: &'static str },
    #[error(transparent)]
    Output(#[from] OutputError),
    #[error(transparent)]
    Swiyu(#[from] SwiyuError),
    #[error(transparent)]
    Registry(#[from] RegistryError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
}

// Polls the submission until it is published or has failed. `poll_interval` is a parameter so that
// tests do not have to wait.
fn wait_for_publication(
    client: &TrustRegistryClient,
    token: &AccessToken,
    submission: VqpsSubmission,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<VqpsSubmission, VqpsError> {
    let started = Instant::now();
    let mut submission = submission;
    while submission.is_pending() {
        if started.elapsed() >= timeout {
            return Err(VqpsError::WaitTimeout {
                id: submission.id,
                waited: timeout,
            });
        }
        thread::sleep(poll_interval);
        match block_on(client.fetch_vqps_submission(token, &submission.id)) {
            Ok(current) => submission = current,
            Err(error) if error.is_retryable() => {
                let message = format!("warning: {error}; trying again");
                eprintln!("{}", terminal::escape(&message));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(submission)
}

fn publication_result(submission: &VqpsSubmission) -> Result<&VqpsPublicationResult, VqpsError> {
    if submission.is_failed() {
        let reason = submission.publication_failure_reason.as_deref();
        return Err(VqpsError::PublicationFailed {
            id: submission.id.clone(),
            reason: reason.unwrap_or("no reason given").to_string(),
        });
    }
    match &submission.publication_result {
        Some(result) if submission.is_published() => Ok(result),
        _ => Err(VqpsError::NotPublished {
            id: submission.id.clone(),
            status: submission.status.clone(),
        }),
    }
}

fn print_field(label: &str, value: &str) {
    terminal::print_line(&format!("  {label:<13} {value}"));
}

fn print_outcome(submission: &VqpsSubmission) {
    print_field("status:", &submission.status);
    if let Some(result) = &submission.publication_result {
        print_field("id (jti):", &result.jti);
        print_field("expires:", &result.expires_at);
    }
    if let Some(reason) = &submission.publication_failure_reason {
        print_field("reason:", reason);
    }
}

#[cfg(test)]
mod test_support {
    use serde_json::{Value, json};
    use swiyu_registries::common::AccessToken;
    use swiyu_registries::trust::TrustRegistryClient;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::cmd::block_on;

    pub(super) const ID: &str = "f8a8ced4-d11e-4a05-ac76-57f95eba36cd";

    pub(super) fn token() -> AccessToken {
        AccessToken::new("test-token".into())
    }

    pub(super) fn client(server: &MockServer) -> TrustRegistryClient {
        TrustRegistryClient::with_http(server.uri(), reqwest::Client::new())
    }

    pub(super) fn submission_json(status: &str) -> Value {
        json!({
            "id": ID,
            "version": 1,
            "status": status,
            "createdAt": "2026-12-23T10:15:00.809924Z",
            "updatedAt": "2026-12-23T10:15:02.809924Z"
        })
    }

    pub(super) fn published_json(jwt: &str) -> Value {
        let mut submission = submission_json("PUBLICATION_SUCCEEDED");
        submission["publicationResult"] = json!({
            "jti": "07f289d5-8b1f-4604-bf72-53bdcb71ee05",
            "jwt": jwt,
            "expiresAt": "2027-06-23T10:15:00Z"
        });
        submission
    }

    // A registry that accepts any submission and then answers the status requests with
    // `status_answers`, one after the other.
    pub(super) fn registry(status_answers: Vec<ResponseTemplate>) -> MockServer {
        block_on(async {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(201).set_body_json(submission_json("ACCEPTED")))
                .mount(&server)
                .await;
            for answer in status_answers {
                Mock::given(method("GET"))
                    .respond_with(answer)
                    .up_to_n_times(1)
                    .expect(1)
                    .mount(&server)
                    .await;
            }
            server
        })
    }
}
