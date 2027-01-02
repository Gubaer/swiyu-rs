use tracing::Instrument;
use tracing::field;

use crate::common::{AccessToken, RegistryError, check_id, ensure_success};
use crate::identifier::IdentifierRegistryClient;

impl IdentifierRegistryClient {
    /// Publishes a DID log in an identifier entry, replacing the log that is there.
    ///
    /// - `entry_id` is the id of an [`IdentifierEntry`] or [`Allocation`].
    /// - `log` is the **complete** log with one line per entry, also if only one entry is new. It
    ///   is sent as it is and not checked. Leave out the line break after the last entry.
    ///
    /// Idempotent.
    ///
    /// [`Allocation`]: crate::identifier::Allocation
    /// [`IdentifierEntry`]: crate::identifier::IdentifierEntry
    ///
    /// # Errors
    ///
    /// - [`RegistryError::InvalidId`] if `partner_id` or `entry_id` contains characters that
    ///   an id cannot have.
    /// - [`RegistryError::Transport`] if the request cannot be sent or the response not be read.
    /// - [`RegistryError::HttpStatus`] if the registry does not answer with a 2xx status.
    pub async fn publish_log(
        &self,
        token: &AccessToken,
        partner_id: &str,
        entry_id: &str,
        log: &str,
    ) -> Result<(), RegistryError> {
        let span = tracing::debug_span!(
            "publish_log",
            partner_id = partner_id,
            entry_id = entry_id,
            status = field::Empty,
        );
        async move {
            check_id("partner id", partner_id)?;
            check_id("identifier entry id", entry_id)?;
            let endpoint = format!(
                "{}/api/v1/identifier/business-entities/{}/identifier-entries/{}",
                self.base_url(),
                partner_id,
                entry_id,
            );

            let response = self
                .http
                .put(&endpoint)
                .bearer_auth(token.as_str())
                .header("Content-Type", "application/jsonl+json")
                .body(log.to_string())
                .send()
                .await
                .map_err(RegistryError::Transport)?;
            ensure_success(response).await?;

            Ok(())
        }
        .instrument(span)
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_string, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const PARTNER: &str = "4e1a7d46-b6dc-48fe-a2fd-56cbb68e7eef";
    const ENTRY_ID: &str = "fce949f2-32c4-4915-8b60-0ee2f705231d";
    const ENDPOINT: &str = "/api/v1/identifier/business-entities/4e1a7d46-b6dc-48fe-a2fd-56cbb68e7eef/identifier-entries/fce949f2-32c4-4915-8b60-0ee2f705231d";
    const LOG: &str = r#"{"versionId":"1-abc","versionTime":"2026-05-04T00:00:00Z","parameters":{"method":"did:webvh:1.0"},"state":{"id":"did:webvh:QmAbcxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com"}}"#;

    fn client(server: &MockServer) -> IdentifierRegistryClient {
        IdentifierRegistryClient::with_http(&server.uri(), reqwest::Client::new()).unwrap()
    }

    fn token() -> AccessToken {
        AccessToken::new("test-token".to_string())
    }

    #[tokio::test]
    async fn happy_path_sends_put_with_body_and_headers() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(ENDPOINT))
            .and(header("Authorization", "Bearer test-token"))
            .and(header("Content-Type", "application/jsonl+json"))
            .and(body_string(LOG))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;

        client(&server)
            .publish_log(&token(), PARTNER, ENTRY_ID, LOG)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn an_id_that_would_change_the_path_is_not_sent() {
        let server = MockServer::start().await;

        for (partner_id, entry_id) in [("../x", ENTRY_ID), (PARTNER, "x?y")] {
            let error = client(&server)
                .publish_log(&token(), partner_id, entry_id, LOG)
                .await
                .unwrap_err();
            assert!(matches!(error, RegistryError::InvalidId { .. }));
        }

        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn client_error_is_terminal() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(ENDPOINT))
            .respond_with(ResponseTemplate::new(400).set_body_string("bad entry"))
            .mount(&server)
            .await;

        let err = client(&server)
            .publish_log(&token(), PARTNER, ENTRY_ID, LOG)
            .await
            .unwrap_err();
        match &err {
            RegistryError::HttpStatus { status, body } => {
                assert_eq!(*status, 400);
                assert_eq!(body, "bad entry");
            }
            other => panic!("expected HttpStatus(400), got {other:?}"),
        }
        assert!(!err.is_retryable());
    }

    #[tokio::test]
    async fn server_error_is_retryable() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(ENDPOINT))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let err = client(&server)
            .publish_log(&token(), PARTNER, ENTRY_ID, LOG)
            .await
            .unwrap_err();
        assert!(matches!(err, RegistryError::HttpStatus { status: 503, .. }));
        assert!(err.is_retryable());
    }
}
