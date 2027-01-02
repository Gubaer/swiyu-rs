use serde::Deserialize;
use tracing::Instrument;
use tracing::field;

use crate::common::{AccessToken, RegistryError, check_id, read_json, send_request};
use crate::identifier::{IdentifierEntry, IdentifierRegistryClient};

/// An identifier entry into which a DID log can be published.
///
/// Returned by [`allocate_identifier_entry`][IdentifierRegistryClient::allocate_identifier_entry].
/// An [`IdentifierEntry`] from the list can be converted into one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Allocation {
    /// The id of the entry, for [`publish_log`][IdentifierRegistryClient::publish_log].
    pub id: String,
    /// The public URL of the entry, from which the DID is derived. The DID log is served there, as
    /// `did.jsonl`.
    pub identifier_registry_url: String,
}

// An entry the registry created earlier is used like a freshly allocated one.
impl From<IdentifierEntry> for Allocation {
    fn from(entry: IdentifierEntry) -> Self {
        Allocation {
            id: entry.id,
            identifier_registry_url: entry.identifier_registry_url,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AllocationResponse {
    identifier_registry_url: String,
}

impl IdentifierRegistryClient {
    /// Creates a new identifier entry for the business partner. Entries count against the quota of
    /// the business partner.
    ///
    /// **Not idempotent**: every call creates another entry. After [`RegistryError::Transport`] or
    /// a 5xx, the entry may exist; look for it with
    /// [`list_identifier_entries`][Self::list_identifier_entries] before you try again.
    ///
    /// # Errors
    ///
    /// - [`RegistryError::InvalidId`] if `partner_id` contains characters that an id cannot have.
    /// - [`RegistryError::Transport`] if the request cannot be sent or the response not be read.
    /// - [`RegistryError::HttpStatus`] if the registry does not answer with a 2xx status.
    /// - [`RegistryError::ResponseTooLarge`] if the response exceeds 1 MiB.
    /// - [`RegistryError::Json`] if the response is not the expected JSON.
    /// - [`RegistryError::NoIdentifierInUrl`] if the response does not say the id of the new entry.
    pub async fn allocate_identifier_entry(
        &self,
        token: &AccessToken,
        partner_id: &str,
    ) -> Result<Allocation, RegistryError> {
        let span = tracing::debug_span!(
            "allocate_identifier_entry",
            partner_id = partner_id,
            status = field::Empty,
        );
        async move {
            check_id("partner id", partner_id)?;
            let endpoint = format!(
                "{}/api/v1/identifier/business-entities/{}/identifier-entries",
                self.base_url(),
                partner_id,
            );

            let request = self
                .http
                .post(&endpoint)
                .bearer_auth(token.as_str())
                .header("Accept", "application/json");
            let response = send_request(request).await?;

            let body: AllocationResponse =
                read_json(response, "identifier entry allocation").await?;
            let identifier_registry_url = body.identifier_registry_url;
            match extract_identifier(&identifier_registry_url) {
                Some(id) => Ok(Allocation {
                    id,
                    identifier_registry_url,
                }),
                None => Err(RegistryError::NoIdentifierInUrl(identifier_registry_url)),
            }
        }
        .instrument(span)
        .await
    }
}

fn extract_identifier(url: &str) -> Option<String> {
    let trimmed = url
        .strip_suffix("/did.jsonl")
        .unwrap_or(url)
        .trim_end_matches('/');
    let last = trimmed.rsplit('/').next()?;
    if last.is_empty() {
        None
    } else {
        Some(last.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const PARTNER: &str = "4e1a7d46-b6dc-48fe-a2fd-56cbb68e7eef";
    const ENDPOINT: &str = "/api/v1/identifier/business-entities/4e1a7d46-b6dc-48fe-a2fd-56cbb68e7eef/identifier-entries";
    const UUID: &str = "fce949f2-32c4-4915-8b60-0ee2f705231d";

    fn client(server: &MockServer) -> IdentifierRegistryClient {
        IdentifierRegistryClient::with_http(&server.uri(), reqwest::Client::new()).unwrap()
    }

    fn token() -> AccessToken {
        AccessToken::new("test-token".to_string())
    }

    #[tokio::test]
    async fn happy_path_returns_allocation() {
        let server = MockServer::start().await;
        let url = format!("https://identifier-reg.swiyu.admin.ch/api/v1/did/{UUID}/did.jsonl");
        Mock::given(method("POST"))
            .and(path(ENDPOINT))
            .and(header("Authorization", "Bearer test-token"))
            .and(header("Accept", "application/json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "identifierRegistryUrl": url,
            })))
            .expect(1)
            .mount(&server)
            .await;

        let allocation = client(&server)
            .allocate_identifier_entry(&token(), PARTNER)
            .await
            .unwrap();
        assert_eq!(allocation.identifier_registry_url, url);
        assert_eq!(allocation.id, UUID);
    }

    #[tokio::test]
    async fn an_id_that_would_change_the_path_is_not_sent() {
        let server = MockServer::start().await;

        let error = client(&server)
            .allocate_identifier_entry(&token(), "../../admin")
            .await
            .unwrap_err();

        assert!(matches!(error, RegistryError::InvalidId { .. }));
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn missing_field_yields_decode_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(ENDPOINT))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;

        let err = client(&server)
            .allocate_identifier_entry(&token(), PARTNER)
            .await
            .unwrap_err();
        match err {
            RegistryError::Json { source, .. } => assert!(
                source
                    .to_string()
                    .contains("missing field `identifierRegistryUrl`"),
                "{source}"
            ),
            other => panic!("expected Json, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn malformed_url_yields_decode_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(ENDPOINT))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "identifierRegistryUrl": "/",
            })))
            .mount(&server)
            .await;

        let err = client(&server)
            .allocate_identifier_entry(&token(), PARTNER)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RegistryError::NoIdentifierInUrl(_)),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn unauthorized_is_terminal() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(ENDPOINT))
            .respond_with(ResponseTemplate::new(401).set_body_string("unauthorized"))
            .mount(&server)
            .await;

        let err = client(&server)
            .allocate_identifier_entry(&token(), PARTNER)
            .await
            .unwrap_err();
        match &err {
            RegistryError::HttpStatus { status, body } => {
                assert_eq!(*status, 401);
                assert_eq!(body, "unauthorized");
            }
            other => panic!("expected HttpStatus(401), got {other:?}"),
        }
        assert!(!err.is_retryable());
    }

    #[tokio::test]
    async fn rate_limited_is_retryable() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(ENDPOINT))
            .respond_with(ResponseTemplate::new(429))
            .mount(&server)
            .await;

        let err = client(&server)
            .allocate_identifier_entry(&token(), PARTNER)
            .await
            .unwrap_err();
        assert!(matches!(err, RegistryError::HttpStatus { status: 429, .. }));
        assert!(err.is_retryable());
    }

    #[tokio::test]
    async fn server_error_is_retryable() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(ENDPOINT))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let err = client(&server)
            .allocate_identifier_entry(&token(), PARTNER)
            .await
            .unwrap_err();
        assert!(matches!(err, RegistryError::HttpStatus { status: 503, .. }));
        assert!(err.is_retryable());
    }

    #[test]
    fn extract_identifier_with_did_jsonl_suffix() {
        let url = "https://identifier-reg.swiyu.admin.ch/api/v1/did/fce949f2-32c4-4915-8b60-0ee2f705231d/did.jsonl";
        assert_eq!(
            extract_identifier(url).as_deref(),
            Some("fce949f2-32c4-4915-8b60-0ee2f705231d"),
        );
    }

    #[test]
    fn extract_identifier_without_did_jsonl_suffix() {
        let url =
            "https://identifier-reg.swiyu.admin.ch/api/v1/did/aff8f4ae-7fa7-4df2-ab0a-361174ce6ba9";
        assert_eq!(
            extract_identifier(url).as_deref(),
            Some("aff8f4ae-7fa7-4df2-ab0a-361174ce6ba9"),
        );
    }

    #[test]
    fn extract_identifier_returns_none_for_empty_url() {
        assert!(extract_identifier("").is_none());
    }
}
