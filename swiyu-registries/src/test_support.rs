use wiremock::MockServer;

use crate::{AccessToken, IdentifierRegistryClient, TrustRegistryApiClient};

pub(crate) const PARTNER: &str = "4e1a7d46-b6dc-48fe-a2fd-56cbb68e7eef";

pub(crate) fn token() -> AccessToken {
    AccessToken::new("test-token".to_string())
}

pub(crate) fn identifier_client(server: &MockServer) -> IdentifierRegistryClient {
    IdentifierRegistryClient::with_http(&server.uri(), reqwest::Client::new()).unwrap()
}

pub(crate) fn trust_api_client(server: &MockServer) -> TrustRegistryApiClient {
    TrustRegistryApiClient::with_http(&server.uri(), reqwest::Client::new()).unwrap()
}
