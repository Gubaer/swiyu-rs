use tracing::Instrument;
use tracing::field;

use swiyu_core::did::DID;

use crate::common::{ListPage, RegistryError, ensure_success};
use crate::trust::TrustRegistryClient;

const IDENTITY_TRUST_STATEMENT_PATH: &str = "/api/v2/identity-trust-statement/";

/// Upper bound on pages fetched by
/// [`TrustRegistryClient::fetch_identity_trust_statements`]. A DID normally
/// has one active statement, so this only guards against a registry that
/// keeps reporting more pages.
const MAX_PAGES: u32 = 50;

impl TrustRegistryClient {
    /// Fetches the identity trust statements (Trust Protocol 2.0) the
    /// registry holds for `subject`, following the registry's pagination.
    /// They are returned as the raw JWT strings because callers need the
    /// original string: to print it as-is, and to verify the signature over
    /// its exact signing input.
    ///
    /// The registry only returns statements it deems active. A DID without
    /// statements yields an empty `Vec`.
    ///
    /// Idempotent and **unauthenticated**: any verifier may read this
    /// endpoint, and the client deliberately sends no `Authorization`
    /// header. Safe to retry.
    ///
    /// Errors:
    /// - [`RegistryError::Transport`] for network failures or
    ///   body-read failures.
    /// - [`RegistryError::HttpStatus`] for any non-2xx response, including
    ///   404; 429 and 5xx are retryable per [`RegistryError::is_retryable`].
    /// - [`RegistryError::Decode`] when a page is not a list of JWT strings,
    ///   or the registry reports more than 50 pages.
    pub async fn fetch_identity_trust_statements(
        &self,
        subject: &DID,
    ) -> Result<Vec<String>, RegistryError> {
        let subject = subject.to_string();
        let span = tracing::debug_span!(
            "fetch_identity_trust_statements",
            subject = subject,
            status = field::Empty,
        );
        async move {
            let mut statements = Vec::new();
            let mut page_number = 0;
            loop {
                let page = self.fetch_statement_page(&subject, page_number).await?;
                statements.extend(page.content);
                if page.page.is_last() {
                    return Ok(statements);
                }
                // Counted here, not taken from the response, so a registry that
                // keeps answering with the same page cannot loop forever.
                page_number += 1;
                if page_number >= MAX_PAGES {
                    return Err(RegistryError::Decode(format!(
                        "trust registry reports {} pages of trust statements, more than the {MAX_PAGES} supported",
                        page.page.total_pages
                    )));
                }
            }
        }
        .instrument(span)
        .await
    }

    async fn fetch_statement_page(
        &self,
        subject: &str,
        page_number: u32,
    ) -> Result<ListPage<String>, RegistryError> {
        let endpoint = format!(
            "{}{IDENTITY_TRUST_STATEMENT_PATH}",
            self.base_url.trim_end_matches('/')
        );
        let page_number = page_number.to_string();
        let response = self
            .http
            .get(&endpoint)
            .query(&[("sub", subject), ("page", page_number.as_str())])
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(RegistryError::Transport)?;
        let response = ensure_success(response).await?;

        let body = response.text().await.map_err(RegistryError::Transport)?;
        serde_json::from_str(&body).map_err(|error| {
            RegistryError::Decode(format!(
                "trust registry response is not a list of trust statements: {error}"
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const SUBJECT: &str = "did:webvh:Qm123:host.example.com:api:v1:did:abc";

    fn client(server: &MockServer) -> TrustRegistryClient {
        TrustRegistryClient::with_http(server.uri(), reqwest::Client::new())
    }

    fn subject() -> DID {
        SUBJECT.parse().unwrap()
    }

    fn page(statements: &[&str], number: u32, total_pages: u32) -> serde_json::Value {
        json!({
            "content": statements,
            "page": {
                "size": 20,
                "number": number,
                "totalPages": total_pages,
                "totalElements": statements.len(),
            }
        })
    }

    async fn mount_page(server: &MockServer, page_number: &str, body: serde_json::Value) {
        Mock::given(method("GET"))
            .and(path(IDENTITY_TRUST_STATEMENT_PATH))
            .and(query_param("sub", SUBJECT))
            .and(query_param("page", page_number))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn single_page_returns_the_jwts() {
        let server = MockServer::start().await;
        mount_page(&server, "0", page(&["jwt-one", "jwt-two"], 0, 1)).await;

        let statements = client(&server)
            .fetch_identity_trust_statements(&subject())
            .await
            .unwrap();
        assert_eq!(statements, vec!["jwt-one", "jwt-two"]);
    }

    #[tokio::test]
    async fn all_pages_are_followed() {
        let server = MockServer::start().await;
        mount_page(&server, "0", page(&["jwt-one"], 0, 2)).await;
        mount_page(&server, "1", page(&["jwt-two"], 1, 2)).await;

        let statements = client(&server)
            .fetch_identity_trust_statements(&subject())
            .await
            .unwrap();
        assert_eq!(statements, vec!["jwt-one", "jwt-two"]);
    }

    #[tokio::test]
    async fn empty_list_means_no_statements() {
        let server = MockServer::start().await;
        mount_page(&server, "0", page(&[], 0, 0)).await;

        let statements = client(&server)
            .fetch_identity_trust_statements(&subject())
            .await
            .unwrap();
        assert!(statements.is_empty());
    }

    // The removed v1 endpoint answered 404 for "no statements". A 404 from
    // v2 means the endpoint is wrong and must not read as an empty result.
    #[tokio::test]
    async fn not_found_is_an_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404).set_body_string("Not Found"))
            .mount(&server)
            .await;

        let error = client(&server)
            .fetch_identity_trust_statements(&subject())
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            RegistryError::HttpStatus { status: 404, .. }
        ));
    }

    #[tokio::test]
    async fn bare_array_body_is_decode_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(IDENTITY_TRUST_STATEMENT_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"["jwt-one"]"#))
            .mount(&server)
            .await;

        let error = client(&server)
            .fetch_identity_trust_statements(&subject())
            .await
            .unwrap_err();
        assert!(matches!(error, RegistryError::Decode(_)));
        assert!(!error.is_retryable());
    }

    #[tokio::test]
    async fn server_error_is_retryable_http_status() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(IDENTITY_TRUST_STATEMENT_PATH))
            .respond_with(ResponseTemplate::new(503).set_body_string("upstream down"))
            .mount(&server)
            .await;

        let error = client(&server)
            .fetch_identity_trust_statements(&subject())
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            RegistryError::HttpStatus { status: 503, .. }
        ));
        assert!(error.is_retryable());
    }

    #[tokio::test]
    async fn registry_reporting_too_many_pages_is_decode_error() {
        let server = MockServer::start().await;
        // Every response claims to be page 0 of 1000.
        Mock::given(method("GET"))
            .and(path(IDENTITY_TRUST_STATEMENT_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(page(&[], 0, 1000)))
            .expect(u64::from(MAX_PAGES))
            .mount(&server)
            .await;

        let error = client(&server)
            .fetch_identity_trust_statements(&subject())
            .await
            .unwrap_err();
        assert!(matches!(error, RegistryError::Decode(_)));
    }

    #[tokio::test]
    async fn no_authorization_header_sent() {
        let server = MockServer::start().await;
        mount_page(&server, "0", page(&[], 0, 0)).await;

        client(&server)
            .fetch_identity_trust_statements(&subject())
            .await
            .unwrap();

        let received = server
            .received_requests()
            .await
            .expect("request recording enabled");
        assert_eq!(received.len(), 1, "expected exactly one request");
        assert!(
            received[0].headers.get("authorization").is_none(),
            "fetch_identity_trust_statements must not send an Authorization header",
        );
    }
}
