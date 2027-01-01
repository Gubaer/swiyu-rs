// Fixtures shared by the tests of the `did` commands.

use std::path::Path;

use reqwest::Client;
use swiyu_registries::common::AccessToken;
use swiyu_registries::identifier::IdentifierRegistryClient;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::{CreateArgs, DeactivateArgs, LogUpdateArgs, NextKeyArgs, cmd_create, cmd_deactivate};
use crate::cmd::block_on;
use crate::keystore::KeyStore;
use crate::oauth2::OAuth2Error;
use crate::swiyu::SwiyuError;

pub(crate) const PARTNER_ID: &str = "4e1a7d46-b6dc-48fe-a2fd-56cbb68e7eef";
// The identifier entry of the DIDs `create_did` creates.
pub(crate) const IDENTIFIER: &str = "2b8e9049-1505-49a7-bcc1-a2bc73a987b8";

// Creates a DID without contacting the registry.
pub(crate) fn create_did(store: &KeyStore, log_path: &Path) {
    create_did_with_next_keys(store, log_path, NextKeyArgs::default());
}

pub(crate) fn create_did_with_next_keys(store: &KeyStore, log_path: &Path, next_keys: NextKeyArgs) {
    cmd_create(
        store,
        CreateArgs {
            log_url: Some(format!(
                "https://identifier-reg.example/api/v1/did/{IDENTIFIER}"
            )),
            partner_id: None,
            registry_url: None,
            entry_id: None,
            allocate: false,
            no_publish: false,
            out: log_path.to_path_buf(),
            force: false,
            authorized_key: None,
            authentication_key: None,
            assertion_key: None,
            next_keys,
        },
    )
    .unwrap();
}

// Deactivates the DID in the log without contacting the registry.
pub(crate) fn deactivate_did(store: &KeyStore, log_path: &Path) {
    cmd_deactivate(
        store,
        DeactivateArgs {
            log: LogUpdateArgs {
                did: None,
                input: Some(log_path.to_path_buf()),
                out: None,
                force: false,
                no_publish: true,
                partner_id: None,
                registry_url: None,
            },
            authorized_key: None,
        },
    )
    .unwrap();
}

pub(crate) fn connect_mock(
    registry_url: &str,
) -> Result<(IdentifierRegistryClient, AccessToken), SwiyuError> {
    let client = IdentifierRegistryClient::with_http(registry_url.to_string(), Client::new());
    Ok((client, AccessToken::new("test-token".to_string())))
}

pub(crate) fn connect_without_credentials(
    _registry_url: &str,
) -> Result<(IdentifierRegistryClient, AccessToken), SwiyuError> {
    Err(OAuth2Error::MissingVariable("SWIYU_TOKEN_URL").into())
}

// An identifier registry that answers uploads to `IDENTIFIER` with `upload_status`.
pub(crate) fn mock_registry(upload_status: u16) -> MockServer {
    block_on(async {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(format!(
                "/api/v1/identifier/business-entities/{PARTNER_ID}/identifier-entries/{IDENTIFIER}"
            )))
            .respond_with(ResponseTemplate::new(upload_status))
            .mount(&server)
            .await;
        server
    })
}

// The HTTP methods of the requests the registry received, in order.
pub(crate) fn requested_methods(server: &MockServer) -> Vec<String> {
    let requests = block_on(server.received_requests()).unwrap();
    let mut methods = Vec::new();
    for request in requests {
        methods.push(request.method.to_string());
    }
    methods
}

// The body of the last request, which is the upload if there was one.
pub(crate) fn uploaded_log(server: &MockServer) -> String {
    let requests = block_on(server.received_requests()).unwrap();
    String::from_utf8(requests.last().unwrap().body.clone()).unwrap()
}
