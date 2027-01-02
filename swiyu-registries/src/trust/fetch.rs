use tracing::Instrument;
use tracing::field;

use swiyu_core::did::DID;

use crate::common::{
    ListPage, RegistryError, ensure_success, fetch_all_pages, read_json, read_text,
};
use crate::trust::TrustRegistryClient;

const PROTECTED_ISSUANCE_TRUST_LIST_PATH: &str = "/api/v2/protected-issuance-trust-list";
const NON_COMPLIANCE_TRUST_LIST_PATH: &str = "/api/v2/non-compliance-trust-list";

/// The types of statements about a DID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SubjectStatementType {
    /// Who is behind the DID, see
    /// [`IdentityTrustStatement`][swiyu_core::truststatement::IdentityTrustStatement].
    Identity,
    /// What the verifier asks holders for, see [`VerificationQueryPublicStatement`][statement].
    ///
    /// [statement]: swiyu_core::truststatement::VerificationQueryPublicStatement
    VerificationQuery,
    /// That the verifier may request protected fields, see
    /// [`ProtectedVerificationAuthorization`][statement].
    ///
    /// [statement]: swiyu_core::truststatement::ProtectedVerificationAuthorization
    VerificationAuthorization,
    /// That the issuer may issue a protected credential type, see
    /// [`ProtectedIssuanceAuthorization`][statement].
    ///
    /// [statement]: swiyu_core::truststatement::ProtectedIssuanceAuthorization
    IssuanceAuthorization,
}

/// Which statements [`fetch_statements`][TrustRegistryClient::fetch_statements] returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatementFilter {
    /// Only the statements that are active according to the registry. This does not replace
    /// verifying them.
    ActiveOnly,
    /// Also the statements that are not active, such as expired ones.
    IncludeInactive,
}

impl SubjectStatementType {
    fn path(self) -> &'static str {
        match self {
            Self::Identity => "/api/v2/identity-trust-statement/",
            Self::VerificationQuery => "/api/v2/verification-query-public-statement/",
            Self::VerificationAuthorization => {
                "/api/v2/protected-verification-authorization-trust-statement/"
            }
            Self::IssuanceAuthorization => {
                "/api/v2/protected-issuance-authorization-trust-statement/"
            }
        }
    }
}

impl TrustRegistryClient {
    /// Fetches all statements of one type about `subject`, as signed JWTs. The result is empty if
    /// there are none. Idempotent.
    ///
    /// The statements are **not verified**, see
    /// [Verify trust statements][crate::trust#verify-trust-statements].
    ///
    /// # Errors
    ///
    /// - [`RegistryError::Transport`] if the request cannot be sent or the response not be read.
    /// - [`RegistryError::HttpStatus`] if the registry does not answer with a 2xx status.
    /// - [`RegistryError::ResponseTooLarge`] if a page exceeds 1 MiB.
    /// - [`RegistryError::Json`] if the response is not a list of JWTs.
    /// - [`RegistryError::TooManyPages`] if the registry reports more than 50 pages.
    pub async fn fetch_statements(
        &self,
        statement_type: SubjectStatementType,
        subject: &DID,
        filter: StatementFilter,
    ) -> Result<Vec<String>, RegistryError> {
        let subject = subject.to_string();
        let span = tracing::debug_span!(
            "fetch_statements",
            statement_type = ?statement_type,
            subject = subject,
            status = field::Empty,
        );
        async move {
            fetch_all_pages("trust statements", async |page_number| {
                self.fetch_statement_page(statement_type, &subject, filter, page_number)
                    .await
            })
            .await
        }
        .instrument(span)
        .await
    }

    /// Fetches the list of the credential types that need an authorization to be issued, as a
    /// signed JWT. Idempotent.
    ///
    /// The list is **not verified**. Parse it as a [`ProtectedIssuanceTrustList`][list] and
    /// verify it with [`TrustList::verify`][verify].
    ///
    /// [list]: swiyu_core::truststatement::ProtectedIssuanceTrustList
    /// [verify]: swiyu_core::truststatement::TrustList::verify
    ///
    /// # Errors
    ///
    /// - [`RegistryError::Transport`] if the request cannot be sent or the response not be read.
    /// - [`RegistryError::HttpStatus`] if the registry does not answer with a 2xx status.
    /// - [`RegistryError::ResponseTooLarge`] if the list exceeds 1 MiB.
    pub async fn fetch_protected_issuance_trust_list(&self) -> Result<String, RegistryError> {
        self.fetch_trust_list(PROTECTED_ISSUANCE_TRUST_LIST_PATH)
            .await
    }

    /// Fetches the list of the known bad actors, as a signed JWT. Idempotent.
    ///
    /// The list is **not verified**. Parse it as a [`NonComplianceTrustList`][list] and
    /// verify it with [`TrustList::verify`][verify].
    ///
    /// [list]: swiyu_core::truststatement::NonComplianceTrustList
    /// [verify]: swiyu_core::truststatement::TrustList::verify
    ///
    /// # Errors
    ///
    /// - [`RegistryError::Transport`] if the request cannot be sent or the response not be read.
    /// - [`RegistryError::HttpStatus`] if the registry does not answer with a 2xx status.
    /// - [`RegistryError::ResponseTooLarge`] if the list exceeds 1 MiB.
    pub async fn fetch_non_compliance_trust_list(&self) -> Result<String, RegistryError> {
        self.fetch_trust_list(NON_COMPLIANCE_TRUST_LIST_PATH).await
    }

    async fn fetch_trust_list(&self, path: &str) -> Result<String, RegistryError> {
        let span = tracing::debug_span!("fetch_trust_list", path, status = field::Empty);
        async move {
            let response = self
                .http
                .get(format!("{}{path}", self.base_url))
                .send()
                .await
                .map_err(RegistryError::Transport)?;
            let jwt = read_text(ensure_success(response).await?).await?;
            Ok(jwt.trim().to_string())
        }
        .instrument(span)
        .await
    }

    async fn fetch_statement_page(
        &self,
        statement_type: SubjectStatementType,
        subject: &str,
        filter: StatementFilter,
        page_number: u32,
    ) -> Result<ListPage<String>, RegistryError> {
        let endpoint = format!("{}{}", self.base_url, statement_type.path());
        let page_number = page_number.to_string();
        let mut query = vec![("sub", subject), ("page", page_number.as_str())];
        if filter == StatementFilter::IncludeInactive {
            query.push(("filterActive", "false"));
        }
        let response = self
            .http
            .get(&endpoint)
            .query(&query)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(RegistryError::Transport)?;
        let response = ensure_success(response).await?;

        read_json(response, "trust statement list").await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{method, path, query_param, query_param_is_missing};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const SUBJECT: &str =
        "did:webvh:Qm123xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:host.example.com:api:v1:did:abc";

    fn client(server: &MockServer) -> TrustRegistryClient {
        TrustRegistryClient::with_http(&server.uri(), reqwest::Client::new()).unwrap()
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
            .and(path(SubjectStatementType::Identity.path()))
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
            .fetch_statements(
                SubjectStatementType::Identity,
                &subject(),
                StatementFilter::ActiveOnly,
            )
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
            .fetch_statements(
                SubjectStatementType::Identity,
                &subject(),
                StatementFilter::ActiveOnly,
            )
            .await
            .unwrap();
        assert_eq!(statements, vec!["jwt-one", "jwt-two"]);
    }

    #[tokio::test]
    async fn every_other_type_has_its_own_endpoint() {
        for (statement_type, endpoint) in [
            (
                SubjectStatementType::VerificationQuery,
                "/api/v2/verification-query-public-statement/",
            ),
            (
                SubjectStatementType::VerificationAuthorization,
                "/api/v2/protected-verification-authorization-trust-statement/",
            ),
            (
                SubjectStatementType::IssuanceAuthorization,
                "/api/v2/protected-issuance-authorization-trust-statement/",
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(endpoint))
                .and(query_param("sub", SUBJECT))
                .respond_with(ResponseTemplate::new(200).set_body_json(page(&["jwt"], 0, 1)))
                .expect(1)
                .mount(&server)
                .await;

            let statements = client(&server)
                .fetch_statements(statement_type, &subject(), StatementFilter::ActiveOnly)
                .await
                .unwrap();
            assert_eq!(statements, vec!["jwt"]);
        }
    }

    #[tokio::test]
    async fn trust_lists_are_returned_as_text() {
        let server = MockServer::start().await;
        for (endpoint, body) in [
            ("/api/v2/protected-issuance-trust-list", "protected-jwt\n"),
            ("/api/v2/non-compliance-trust-list", "non-compliance-jwt"),
        ] {
            Mock::given(method("GET"))
                .and(path(endpoint))
                .respond_with(ResponseTemplate::new(200).set_body_string(body))
                .expect(1)
                .mount(&server)
                .await;
        }

        let client = client(&server);
        let protected = client.fetch_protected_issuance_trust_list().await.unwrap();
        let non_compliance = client.fetch_non_compliance_trust_list().await.unwrap();

        assert_eq!(protected, "protected-jwt");
        assert_eq!(non_compliance, "non-compliance-jwt");
    }

    #[tokio::test]
    async fn a_missing_trust_list_is_an_error() {
        let server = MockServer::start().await;
        let error = client(&server)
            .fetch_non_compliance_trust_list()
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            RegistryError::HttpStatus { status: 404, .. }
        ));
    }

    #[tokio::test]
    async fn inactive_statements_are_only_requested_on_demand() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(query_param("filterActive", "false"))
            .respond_with(ResponseTemplate::new(200).set_body_json(page(&["expired"], 0, 1)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(query_param_is_missing("filterActive"))
            .respond_with(ResponseTemplate::new(200).set_body_json(page(&[], 0, 0)))
            .mount(&server)
            .await;

        for (filter, expected) in [
            (StatementFilter::ActiveOnly, vec![]),
            (StatementFilter::IncludeInactive, vec!["expired"]),
        ] {
            let statements = client(&server)
                .fetch_statements(SubjectStatementType::Identity, &subject(), filter)
                .await
                .unwrap();
            assert_eq!(statements, expected);
        }
    }

    #[tokio::test]
    async fn empty_list_means_no_statements() {
        let server = MockServer::start().await;
        mount_page(&server, "0", page(&[], 0, 0)).await;

        let statements = client(&server)
            .fetch_statements(
                SubjectStatementType::Identity,
                &subject(),
                StatementFilter::ActiveOnly,
            )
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
            .fetch_statements(
                SubjectStatementType::Identity,
                &subject(),
                StatementFilter::ActiveOnly,
            )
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
            .and(path(SubjectStatementType::Identity.path()))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"["jwt-one"]"#))
            .mount(&server)
            .await;

        let error = client(&server)
            .fetch_statements(
                SubjectStatementType::Identity,
                &subject(),
                StatementFilter::ActiveOnly,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, RegistryError::Json { .. }));
        assert!(!error.is_retryable());
    }

    #[tokio::test]
    async fn server_error_is_retryable_http_status() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(SubjectStatementType::Identity.path()))
            .respond_with(ResponseTemplate::new(503).set_body_string("upstream down"))
            .mount(&server)
            .await;

        let error = client(&server)
            .fetch_statements(
                SubjectStatementType::Identity,
                &subject(),
                StatementFilter::ActiveOnly,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            RegistryError::HttpStatus { status: 503, .. }
        ));
        assert!(error.is_retryable());
    }

    #[tokio::test]
    async fn no_authorization_header_sent() {
        let server = MockServer::start().await;
        mount_page(&server, "0", page(&[], 0, 0)).await;

        client(&server)
            .fetch_statements(
                SubjectStatementType::Identity,
                &subject(),
                StatementFilter::ActiveOnly,
            )
            .await
            .unwrap();

        let received = server
            .received_requests()
            .await
            .expect("request recording enabled");
        assert_eq!(received.len(), 1, "expected exactly one request");
        assert!(
            received[0].headers.get("authorization").is_none(),
            "fetch_statements must not send an Authorization header",
        );
    }
}
