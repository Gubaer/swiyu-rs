//! End-to-end happy-path tests for `IdentifierRegistryClient`,
//! driving the crate's public API against a mock server. Per-error
//! variants and edge cases are covered by the in-module unit tests;
//! these tests exist to catch breakage in the public re-exports and
//! the surface a downstream consumer would actually use.

use swiyu_registries::{AccessToken, IdentifierRegistryClient};
use wiremock::matchers::{body_string, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PARTNER: &str = "4e1a7d46-b6dc-48fe-a2fd-56cbb68e7eef";
const ENTRY_ID: &str = "fce949f2-32c4-4915-8b60-0ee2f705231d";
const TOKEN: &str = "test-token";

async fn fixture() -> (MockServer, IdentifierRegistryClient) {
    let server = MockServer::start().await;
    let client =
        IdentifierRegistryClient::with_http(&server.uri(), reqwest::Client::new()).unwrap();
    (server, client)
}

fn token() -> AccessToken {
    AccessToken::new(TOKEN.to_string())
}

#[tokio::test]
async fn allocate_identifier_entry_returns_allocation() {
    let (server, client) = fixture().await;
    let registry_url =
        format!("https://identifier-reg.swiyu.admin.ch/api/v1/did/{ENTRY_ID}/did.jsonl");

    Mock::given(method("POST"))
        .and(path(format!(
            "/api/v1/identifier/business-entities/{PARTNER}/identifier-entries"
        )))
        .and(header("Authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "identifierRegistryUrl": registry_url,
        })))
        .mount(&server)
        .await;

    let allocation = client
        .allocate_identifier_entry(&token(), PARTNER)
        .await
        .unwrap();
    assert_eq!(allocation.identifier_registry_url, registry_url);
    assert_eq!(allocation.id, ENTRY_ID);
}

#[tokio::test]
async fn publish_log_succeeds() {
    let (server, client) = fixture().await;
    let log = r#"{"versionId":"1-abc","versionTime":"2026-05-04T00:00:00Z","parameters":{"method":"did:webvh:1.0"},"state":{"id":"did:webvh:QmAbcxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:example.com"}}"#;

    Mock::given(method("PUT"))
        .and(path(format!(
            "/api/v1/identifier/business-entities/{PARTNER}/identifier-entries/{ENTRY_ID}"
        )))
        .and(header("Authorization", format!("Bearer {TOKEN}").as_str()))
        .and(header("Content-Type", "application/jsonl+json"))
        .and(body_string(log))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    client
        .publish_log(&token(), PARTNER, ENTRY_ID, log)
        .await
        .unwrap();
}
