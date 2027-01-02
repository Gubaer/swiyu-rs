use std::cmp::Ordering;

use serde::Deserialize;
use tracing::Instrument;
use tracing::field;

use crate::common::{
    AccessToken, ListPage, RegistryError, check_id, ensure_success, fetch_all_pages, read_json,
};
use crate::identifier::IdentifierRegistryClient;

const STATUS_NOT_INITIALIZED: &str = "NOT_INITIALIZED";

/// An identifier entry of a business partner. It holds at most one DID.
///
/// See the [module][crate::identifier] for an example.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct IdentifierEntry {
    /// The id of the entry, for [`publish_log`][IdentifierRegistryClient::publish_log].
    pub id: String,
    /// The status, as sent by the registry. Known values:
    ///
    /// - `NOT_INITIALIZED`: no DID log has been published yet.
    /// - `INITIALIZED`: the entry holds a DID.
    /// - `USER_DEACTIVATED`: the DID is deactivated. The entry cannot take a new one.
    pub status: String,
    /// The DID in this entry, `None` before its log is published.
    pub did: Option<String>,
    /// The description of the entry.
    pub description: Option<String>,
    /// The public URL of the entry, from which the DID is derived. The DID log is served there, as
    /// `did.jsonl`.
    pub identifier_registry_url: String,
    /// When the entry was created, as ISO 8601 timestamp.
    pub created_at: Option<String>,
}

impl IdentifierEntry {
    /// Whether the entry is free: no DID log has been published in it yet.
    pub fn is_not_initialized(&self) -> bool {
        self.status == STATUS_NOT_INITIALIZED
    }

    /// Orders entries by creation time, the oldest first. Entries without a timestamp come last.
    pub fn cmp_by_creation(&self, other: &Self) -> Ordering {
        // ISO-8601 timestamps sort chronologically as strings.
        match (&self.created_at, &other.created_at) {
            (Some(left), Some(right)) => left.cmp(right),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        }
    }
}

impl IdentifierRegistryClient {
    /// Lists all identifier entries of the business partner. Idempotent.
    ///
    /// # Errors
    ///
    /// - [`RegistryError::InvalidId`] if `partner_id` contains characters that an id cannot have.
    /// - [`RegistryError::Transport`] if the request cannot be sent or the response not be read.
    /// - [`RegistryError::HttpStatus`] if the registry does not answer with a 2xx status.
    /// - [`RegistryError::ResponseTooLarge`] if a page exceeds 1 MiB.
    /// - [`RegistryError::Json`] if the response is not a list of entries.
    /// - [`RegistryError::TooManyPages`] if the registry reports more than 50 pages.
    pub async fn list_identifier_entries(
        &self,
        token: &AccessToken,
        partner_id: &str,
    ) -> Result<Vec<IdentifierEntry>, RegistryError> {
        let span = tracing::debug_span!(
            "list_identifier_entries",
            partner_id = partner_id,
            status = field::Empty,
        );
        async move {
            check_id("partner id", partner_id)?;
            fetch_all_pages("identifier entries", async |page_number| {
                self.fetch_entry_page(token, partner_id, page_number).await
            })
            .await
        }
        .instrument(span)
        .await
    }

    async fn fetch_entry_page(
        &self,
        token: &AccessToken,
        partner_id: &str,
        page_number: u32,
    ) -> Result<ListPage<IdentifierEntry>, RegistryError> {
        // The trailing slash is part of the path as the registry serves it.
        let endpoint = format!(
            "{}/api/v1/identifier/business-entities/{}/identifier/",
            self.base_url(),
            partner_id,
        );

        let response = self
            .http
            .get(&endpoint)
            .query(&[("page", page_number)])
            .bearer_auth(token.as_str())
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(RegistryError::Transport)?;
        let response = ensure_success(response).await?;

        read_json(response, "identifier entry list").await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const PARTNER: &str = "4e1a7d46-b6dc-48fe-a2fd-56cbb68e7eef";
    const ENDPOINT: &str =
        "/api/v1/identifier/business-entities/4e1a7d46-b6dc-48fe-a2fd-56cbb68e7eef/identifier/";

    fn client(server: &MockServer) -> IdentifierRegistryClient {
        IdentifierRegistryClient::with_http(&server.uri(), reqwest::Client::new()).unwrap()
    }

    fn token() -> AccessToken {
        AccessToken::new("test-token".to_string())
    }

    #[test]
    fn creation_order_puts_the_oldest_first_and_entries_without_timestamp_last() {
        let entry = |id: &str, created_at: Option<&str>| IdentifierEntry {
            id: id.to_string(),
            status: STATUS_NOT_INITIALIZED.to_string(),
            did: None,
            description: None,
            identifier_registry_url: String::new(),
            created_at: created_at.map(str::to_string),
        };
        let mut entries = [
            entry("undated", None),
            entry("newer", Some("2026-12-17T09:00:00Z")),
            entry("older", Some("2026-12-14T12:30:00Z")),
        ];

        entries.sort_by(IdentifierEntry::cmp_by_creation);

        let ids: Vec<&str> = entries.iter().map(|entry| entry.id.as_str()).collect();
        assert_eq!(ids, ["older", "newer", "undated"]);
    }

    fn entry_json(id: &str, status: &str, did: Option<&str>) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "createdAt": "2026-11-01T11:12:03.398539Z",
            "updatedAt": "2026-11-01T11:12:03.398539Z",
            "did": did,
            "description": null,
            "status": status,
            "identifierRegistryUrl": format!("https://identifier-reg.example/api/v1/did/{id}"),
        })
    }

    fn page_json(
        entries: Vec<serde_json::Value>,
        number: u32,
        total_pages: u32,
    ) -> serde_json::Value {
        serde_json::json!({
            "content": entries,
            "page": { "size": 20, "number": number, "totalElements": 0, "totalPages": total_pages },
        })
    }

    #[tokio::test]
    async fn single_page_is_returned_as_entries() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(ENDPOINT))
            .and(query_param("page", "0"))
            .and(header("Authorization", "Bearer test-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(page_json(
                vec![entry_json("entry-1", "NOT_INITIALIZED", None)],
                0,
                1,
            )))
            .expect(1)
            .mount(&server)
            .await;

        let entries = client(&server)
            .list_identifier_entries(&token(), PARTNER)
            .await
            .unwrap();

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, "entry-1");
        assert!(entries[0].is_not_initialized());
        assert_eq!(entries[0].did, None);
        assert_eq!(
            entries[0].identifier_registry_url,
            "https://identifier-reg.example/api/v1/did/entry-1"
        );
    }

    #[tokio::test]
    async fn all_pages_are_followed() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(ENDPOINT))
            .and(query_param("page", "0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(page_json(
                vec![entry_json("entry-1", "INITIALIZED", Some("did:webvh:abc"))],
                0,
                2,
            )))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(ENDPOINT))
            .and(query_param("page", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(page_json(
                vec![entry_json("entry-2", "NOT_INITIALIZED", None)],
                1,
                2,
            )))
            .mount(&server)
            .await;

        let entries = client(&server)
            .list_identifier_entries(&token(), PARTNER)
            .await
            .unwrap();

        let ids: Vec<&str> = entries.iter().map(|entry| entry.id.as_str()).collect();
        assert_eq!(ids, ["entry-1", "entry-2"]);
        assert!(!entries[0].is_not_initialized());
        assert_eq!(entries[0].did.as_deref(), Some("did:webvh:abc"));
    }

    #[tokio::test]
    async fn empty_list_is_ok() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(ENDPOINT))
            .respond_with(ResponseTemplate::new(200).set_body_json(page_json(vec![], 0, 0)))
            .mount(&server)
            .await;

        let entries = client(&server)
            .list_identifier_entries(&token(), PARTNER)
            .await
            .unwrap();
        assert!(entries.is_empty());
    }

    #[tokio::test]
    async fn unauthorized_is_http_status() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(ENDPOINT))
            .respond_with(ResponseTemplate::new(401).set_body_string("nope"))
            .mount(&server)
            .await;

        let error = client(&server)
            .list_identifier_entries(&token(), PARTNER)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            RegistryError::HttpStatus { status: 401, .. }
        ));
    }

    #[tokio::test]
    async fn unexpected_body_is_decode_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(ENDPOINT))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .mount(&server)
            .await;

        let error = client(&server)
            .list_identifier_entries(&token(), PARTNER)
            .await
            .unwrap_err();
        assert!(matches!(error, RegistryError::Json { .. }));
    }
}
