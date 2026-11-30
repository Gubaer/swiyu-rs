use serde::Deserialize;
use tracing::Instrument;

use crate::common::{AccessToken, RegistryError};
use crate::identifier::IdentifierRegistryClient;

/// Upper bound on pages fetched by [`IdentifierRegistryClient::list_identifier_entries`].
/// The registry allows 100 DIDs per business partner and serves 20 entries per
/// page, so this leaves ample headroom while guarding against a registry that
/// keeps reporting more pages.
const MAX_PAGES: u32 = 50;

const STATUS_NOT_INITIALIZED: &str = "NOT_INITIALIZED";

/// One identifier entry (DID space) of a business partner, as listed by the
/// registry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentifierEntry {
    /// The entry's UUID, used as the path segment for
    /// [`IdentifierRegistryClient::publish_log_entry`].
    pub id: String,
    /// `NOT_INITIALIZED` until a DID log is uploaded, then `INITIALIZED`.
    /// Kept as a string so an unknown future status does not break listing.
    pub status: String,
    /// The DID published in this entry; `None` while no log is uploaded.
    pub did: Option<String>,
    pub description: Option<String>,
    /// The public URL the DID log is served from (append `/did.jsonl`).
    pub identifier_registry_url: String,
    /// ISO-8601 creation timestamp.
    pub created_at: Option<String>,
}

impl IdentifierEntry {
    /// Whether no DID log has been uploaded to this entry yet.
    pub fn is_not_initialized(&self) -> bool {
        self.status == STATUS_NOT_INITIALIZED
    }
}

#[derive(Deserialize)]
struct EntryPage {
    content: Vec<IdentifierEntry>,
    page: PageInfo,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PageInfo {
    number: u32,
    total_pages: u32,
}

impl IdentifierRegistryClient {
    /// Lists all identifier entries of `partner_id`, following the
    /// registry's pagination.
    ///
    /// The registry creates one entry automatically when a business
    /// partner registers; further entries come from
    /// [`IdentifierRegistryClient::allocate_did`].
    ///
    /// Sends `Authorization: Bearer <token>` from the supplied
    /// [`AccessToken`](crate::common::AccessToken).
    ///
    /// Errors:
    /// - [`RegistryError::Transport`] for network failures before a
    ///   response is received.
    /// - [`RegistryError::HttpStatus`] for any non-2xx response.
    /// - [`RegistryError::Decode`] if a page is not the expected JSON
    ///   envelope, or the registry reports more than 50 pages.
    pub async fn list_identifier_entries(
        &self,
        token: &AccessToken,
        partner_id: &str,
    ) -> Result<Vec<IdentifierEntry>, RegistryError> {
        let span = tracing::debug_span!("list_identifier_entries", partner_id = partner_id);
        async move {
            let mut entries = Vec::new();
            let mut page_number = 0;
            loop {
                let page = self.fetch_entry_page(token, partner_id, page_number).await?;
                entries.extend(page.content);
                if page.page.number + 1 >= page.page.total_pages {
                    return Ok(entries);
                }
                page_number = page.page.number + 1;
                if page_number >= MAX_PAGES {
                    return Err(RegistryError::Decode(format!(
                        "registry reports {} pages of identifier entries, more than the {MAX_PAGES} supported",
                        page.page.total_pages
                    )));
                }
            }
        }
        .instrument(span)
        .await
    }

    async fn fetch_entry_page(
        &self,
        token: &AccessToken,
        partner_id: &str,
        page_number: u32,
    ) -> Result<EntryPage, RegistryError> {
        // The trailing slash is part of the path as the registry serves it.
        let endpoint = format!(
            "{}/api/v1/identifier/business-entities/{}/identifier/",
            self.base_url().trim_end_matches('/'),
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

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(RegistryError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }

        response.json().await.map_err(|error| {
            RegistryError::Decode(format!(
                "identifier entry list is not the expected JSON: {error}"
            ))
        })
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
        IdentifierRegistryClient::with_http(server.uri(), reqwest::Client::new())
    }

    fn token() -> AccessToken {
        AccessToken::new("test-token".to_string())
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
        assert!(matches!(error, RegistryError::Decode(_)));
    }
}
