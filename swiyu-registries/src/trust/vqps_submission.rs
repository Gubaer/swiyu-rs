use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use swiyu_core::did::DID;
use swiyu_core::truststatement::{DcqlQuery, LocalizedText};
use tracing::field;
use tracing::{Instrument, Span};

use crate::common::{
    AccessToken, ListPage, RegistryError, ensure_success, fetch_all_pages, read_json, read_text,
};
use crate::trust::TrustRegistryClient;

const VQPS_SUBMISSIONS_PATH: &str = "/api/v1/trust/vqps-submissions";

const STATUS_ACCEPTED: &str = "ACCEPTED";
const STATUS_PUBLICATION_SUCCEEDED: &str = "PUBLICATION_SUCCEEDED";
const STATUS_PUBLICATION_FAILED: &str = "PUBLICATION_FAILED";

/// The content of a verification query public statement (vqPS) to publish. The
/// registry signs it on the verifier's behalf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VqpsSubmissionRequest {
    /// The DID of the verifier.
    pub sub: DID,
    pub purpose_name: LocalizedText,
    pub purpose_description: LocalizedText,
    /// The OpenID4VP `scope` by which presentation requests refer to the query.
    pub scope: String,
    pub query: DcqlQuery,
}

/// The request body. It asks the registry not to wait for the publication: if
/// that takes too long, the registry answers without the submission id.
impl From<&VqpsSubmissionRequest> for Value {
    fn from(request: &VqpsSubmissionRequest) -> Self {
        json!({
            "waitForPublication": false,
            "sub": request.sub.to_string(),
            "purpose_name": Value::from(&request.purpose_name),
            "purpose_description": Value::from(&request.purpose_description),
            "scope": request.scope,
            "query": request.query.raw,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VqpsSubmission {
    pub id: String,
    pub version: u64,
    /// `ACCEPTED`, then `PUBLICATION_SUCCEEDED` or `PUBLICATION_FAILED`. Kept as
    /// a string so an unknown status does not break the call.
    pub status: String,
    /// Only present once the statement is published.
    pub publication_result: Option<VqpsPublicationResult>,
    /// Only present if the publication failed.
    pub publication_failure_reason: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VqpsPublicationResult {
    /// The id of the published statement.
    pub jti: String,
    /// The signed statement.
    pub jwt: String,
    pub expires_at: String,
}

impl VqpsSubmission {
    /// Whether the submission still waits for its publication.
    pub fn is_pending(&self) -> bool {
        self.status == STATUS_ACCEPTED
    }

    pub fn is_published(&self) -> bool {
        self.status == STATUS_PUBLICATION_SUCCEEDED
    }

    pub fn is_failed(&self) -> bool {
        self.status == STATUS_PUBLICATION_FAILED
    }
}

impl TrustRegistryClient {
    /// Submits a vqPS for publication and returns without waiting for the
    /// publication; follow it with
    /// [`fetch_vqps_submission`][Self::fetch_vqps_submission].
    ///
    /// **Not idempotent**: every call publishes another statement, also if one
    /// with the same scope exists. A statement cannot be revoked. After
    /// [`RegistryError::Transport`] or a 5xx, the submission may exist; see
    /// [`fetch_vqps_submissions`][Self::fetch_vqps_submissions].
    ///
    /// Errors:
    /// - [`RegistryError::Transport`] for network failures.
    /// - [`RegistryError::HttpStatus`] for any non-2xx response, except a 422
    ///   that carries the failed submission.
    /// - [`RegistryError::Json`] if the body is not a submission.
    pub async fn submit_vqps(
        &self,
        token: &AccessToken,
        request: &VqpsSubmissionRequest,
    ) -> Result<VqpsSubmission, RegistryError> {
        let span = tracing::debug_span!("submit_vqps", status = field::Empty);
        async move {
            let response = self
                .http
                .post(self.vqps_submissions_url())
                .bearer_auth(token.as_str())
                .header("Accept", "application/json")
                .json(&Value::from(request))
                .send()
                .await
                .map_err(RegistryError::Transport)?;
            read_submission(response).await
        }
        .instrument(span)
        .await
    }

    /// Fetches one submission of the business partner. Idempotent.
    ///
    /// Errors: as [`submit_vqps`][Self::submit_vqps]; an unknown `id` is a
    /// [`RegistryError::HttpStatus`].
    pub async fn fetch_vqps_submission(
        &self,
        token: &AccessToken,
        id: &str,
    ) -> Result<VqpsSubmission, RegistryError> {
        let span = tracing::debug_span!("fetch_vqps_submission", id, status = field::Empty);
        async move {
            let response = self
                .http
                .get(format!("{}/{id}", self.vqps_submissions_url()))
                .bearer_auth(token.as_str())
                .header("Accept", "application/json")
                .send()
                .await
                .map_err(RegistryError::Transport)?;
            read_submission(response).await
        }
        .instrument(span)
        .await
    }

    /// Fetches all submissions of the business partner, the last updated first,
    /// following the registry's pagination. Idempotent.
    ///
    /// Errors:
    /// - [`RegistryError::Transport`] for network failures.
    /// - [`RegistryError::HttpStatus`] for any non-2xx response.
    /// - [`RegistryError::Json`] if a page is not a list of submissions.
    /// - [`RegistryError::TooManyPages`] if the registry reports more than
    ///   50 pages.
    pub async fn fetch_vqps_submissions(
        &self,
        token: &AccessToken,
    ) -> Result<Vec<VqpsSubmission>, RegistryError> {
        let span = tracing::debug_span!("fetch_vqps_submissions", status = field::Empty);
        async move {
            fetch_all_pages("vqPS submissions", async |page_number| {
                let response = self
                    .http
                    .get(self.vqps_submissions_url())
                    .query(&[("page", page_number)])
                    .bearer_auth(token.as_str())
                    .header("Accept", "application/json")
                    .send()
                    .await
                    .map_err(RegistryError::Transport)?;
                let response = ensure_success(response).await?;
                read_json::<ListPage<VqpsSubmission>>(response, "vqPS submission list").await
            })
            .await
        }
        .instrument(span)
        .await
    }

    fn vqps_submissions_url(&self) -> String {
        format!("{}{VQPS_SUBMISSIONS_PATH}", self.base_url())
    }
}

// The registry answers 422 with the submission, not with an error object, when the publication
// failed.
async fn read_submission(response: reqwest::Response) -> Result<VqpsSubmission, RegistryError> {
    let status = response.status();
    if status == StatusCode::UNPROCESSABLE_ENTITY {
        Span::current().record("status", status.as_u16());
        let body = read_text(response).await?;
        return serde_json::from_str(&body).map_err(|_| RegistryError::HttpStatus {
            status: status.as_u16(),
            body,
        });
    }
    let response = ensure_success(response).await?;
    read_json(response, "vqPS submission").await
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_json, header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const ID: &str = "f8a8ced4-d11e-4a05-ac76-57f95eba36cd";

    fn client(server: &MockServer) -> TrustRegistryClient {
        TrustRegistryClient::with_http(server.uri(), reqwest::Client::new())
    }

    fn token() -> AccessToken {
        AccessToken::new("test-token".to_string())
    }

    fn query() -> Value {
        json!({
            "credentials": [{
                "id": "eid",
                "format": "dc+sd-jwt",
                "meta": { "vct_values": ["urn:vct:example"] },
                "require_cryptographic_holder_binding": true
            }]
        })
    }

    fn request() -> VqpsSubmissionRequest {
        VqpsSubmissionRequest {
            sub: "did:webvh:QmVerifierxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:verifier.example.com"
                .parse()
                .unwrap(),
            purpose_name: LocalizedText {
                default: "Age check".into(),
                localized: [("de-CH".to_string(), "Alterskontrolle".to_string())].into(),
            },
            purpose_description: LocalizedText {
                default: "We check your age.".into(),
                localized: Default::default(),
            },
            scope: "com.example.age_check".into(),
            query: query().try_into().unwrap(),
        }
    }

    fn submission_json(status: &str) -> Value {
        json!({
            "id": ID,
            "partnerId": "8432e1f3-8119-4fb9-a879-190ab2cb9deb",
            "version": 1,
            "status": status,
            "createdAt": "2026-12-23T10:15:00.809924Z",
            "updatedAt": "2026-12-23T10:15:02.809924Z"
        })
    }

    #[tokio::test]
    async fn the_content_is_submitted_without_waiting_for_the_publication() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(VQPS_SUBMISSIONS_PATH))
            .and(header("Authorization", "Bearer test-token"))
            .and(body_json(json!({
                "waitForPublication": false,
                "sub": "did:webvh:QmVerifierxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:verifier.example.com",
                "purpose_name": { "default": "Age check", "de-CH": "Alterskontrolle" },
                "purpose_description": { "default": "We check your age." },
                "scope": "com.example.age_check",
                "query": query(),
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(submission_json("ACCEPTED")))
            .expect(1)
            .mount(&server)
            .await;

        let submission = client(&server)
            .submit_vqps(&token(), &request())
            .await
            .unwrap();

        assert_eq!(submission.id, ID);
        assert!(submission.is_pending());
        assert_eq!(submission.publication_result, None);
    }

    #[tokio::test]
    async fn a_published_submission_carries_the_statement() {
        let server = MockServer::start().await;
        let mut body = submission_json("PUBLICATION_SUCCEEDED");
        body["publicationResult"] = json!({
            "jti": "07f289d5-8b1f-4604-bf72-53bdcb71ee05",
            "jwt": "header.payload.signature",
            "expiresAt": "2027-06-23T10:15:00Z"
        });
        Mock::given(method("GET"))
            .and(path(format!("{VQPS_SUBMISSIONS_PATH}/{ID}")))
            .and(header("Authorization", "Bearer test-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(1)
            .mount(&server)
            .await;

        let submission = client(&server)
            .fetch_vqps_submission(&token(), ID)
            .await
            .unwrap();

        assert!(submission.is_published());
        assert_eq!(
            submission.publication_result.unwrap().jwt,
            "header.payload.signature"
        );
    }

    async fn submit_answered_with(
        response: ResponseTemplate,
    ) -> Result<VqpsSubmission, RegistryError> {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(response)
            .mount(&server)
            .await;
        client(&server).submit_vqps(&token(), &request()).await
    }

    #[tokio::test]
    async fn a_failed_submission_in_a_422_is_returned() {
        let mut body = submission_json("PUBLICATION_FAILED");
        body["publicationFailureReason"] = json!("UNKNOWN");

        let submission = submit_answered_with(ResponseTemplate::new(422).set_body_json(body))
            .await
            .unwrap();

        assert!(submission.is_failed());
        assert_eq!(
            submission.publication_failure_reason.as_deref(),
            Some("UNKNOWN")
        );
    }

    #[tokio::test]
    async fn other_rejections_are_http_status() {
        for status in [400, 422] {
            let error = submit_answered_with(
                ResponseTemplate::new(status).set_body_string("{\"message\":\"invalid sub\"}"),
            )
            .await
            .unwrap_err();
            match error {
                RegistryError::HttpStatus {
                    status: actual,
                    body,
                } => {
                    assert_eq!(actual, status);
                    assert!(body.contains("invalid sub"));
                }
                other => panic!("expected HttpStatus, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn submissions_of_all_pages_are_returned() {
        let server = MockServer::start().await;
        for (page, status) in [("0", "ACCEPTED"), ("1", "PUBLICATION_FAILED")] {
            Mock::given(method("GET"))
                .and(path(VQPS_SUBMISSIONS_PATH))
                .and(query_param("page", page))
                .and(header("Authorization", "Bearer test-token"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "content": [submission_json(status)],
                    "page": {
                        "size": 1,
                        "number": page.parse::<u32>().unwrap(),
                        "totalElements": 2,
                        "totalPages": 2
                    }
                })))
                .expect(1)
                .mount(&server)
                .await;
        }

        let submissions = client(&server)
            .fetch_vqps_submissions(&token())
            .await
            .unwrap();

        assert_eq!(submissions.len(), 2);
        assert!(submissions[0].is_pending());
        assert!(submissions[1].is_failed());
    }
}
