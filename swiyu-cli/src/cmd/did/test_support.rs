// Fixtures shared by the tests of the `did` commands.

#[cfg(unix)]
use std::fs::{self, Permissions};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use reqwest::Client;
use swiyu_registries::{AccessToken, IdentifierRegistryClient};
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::{
    CreateArgs, DeactivateArgs, LogUpdateArgs, NextKeyArgs, RotateArgs, RotateRole, cmd_create,
    cmd_deactivate, cmd_rotate,
};
use crate::cmd::block_on;
use crate::keystore::{KeyStore, KeyStoreEntry};
use crate::oauth2::OAuth2Error;
use crate::swiyu::SwiyuError;

pub(crate) const PARTNER_ID: &str = "4e1a7d46-b6dc-48fe-a2fd-56cbb68e7eef";
// The identifier entry of the DIDs `create_did` creates.
pub(crate) const IDENTIFIER: &str = "2b8e9049-1505-49a7-bcc1-a2bc73a987b8";

// An empty key store in a temporary directory, and the path for a DID log next to it.
pub(crate) fn store_and_log_path() -> (TempDir, KeyStore, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
    let log_path = directory.path().join("did.jsonl");
    (directory, store, log_path)
}

// Like `store_and_log_path`, with a DID whose keys are in the key store.
pub(crate) fn store_with_did() -> (TempDir, KeyStore, PathBuf) {
    let (directory, store, log_path) = store_and_log_path();
    create_did(&store, &log_path);
    (directory, store, log_path)
}

// The entry of a key store that holds the keys of one DID.
pub(crate) fn only_entry(store: &KeyStore) -> KeyStoreEntry {
    let entries = store.list().unwrap();
    assert_eq!(entries.len(), 1);
    store.lookup_by_hash(&entries[0].hash).unwrap().unwrap()
}

// Makes a directory read-only as long as this value lives.
#[cfg(unix)]
pub(crate) struct ReadOnly(PathBuf);

#[cfg(unix)]
impl ReadOnly {
    pub(crate) fn new(directory: PathBuf) -> Self {
        fs::set_permissions(&directory, Permissions::from_mode(0o500)).unwrap();
        // Root may write everywhere, which would make the tests pass for the wrong reason.
        assert!(
            tempfile::tempfile_in(&directory).is_err(),
            "run the tests as an ordinary user"
        );
        Self(directory)
    }
}

#[cfg(unix)]
impl Drop for ReadOnly {
    fn drop(&mut self) {
        fs::set_permissions(&self.0, Permissions::from_mode(0o700)).unwrap();
    }
}

// Creates a DID without contacting the registry.
pub(crate) fn create_did(store: &KeyStore, log_path: &Path) {
    create_did_with_next_keys(store, log_path, NextKeyArgs::default());
}

pub(crate) fn create_did_with_next_keys(store: &KeyStore, log_path: &Path, next_keys: NextKeyArgs) {
    let args = CreateArgs {
        next_keys,
        ..offline_create_args(log_path)
    };
    cmd_create(store, args).unwrap();
}

pub(crate) fn offline_create_args(log_path: &Path) -> CreateArgs {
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
        next_keys: NextKeyArgs::default(),
    }
}

// Updates the log in place, without contacting the registry.
pub(crate) fn local_update_args(log_path: &Path) -> LogUpdateArgs {
    LogUpdateArgs {
        did: None,
        input: Some(log_path.to_path_buf()),
        out: None,
        force: false,
        no_publish: true,
        partner_id: None,
        registry_url: None,
    }
}

// Updates the log in place and publishes it to the registry at `registry_url`.
pub(crate) fn publishing_update_args(log_path: &Path, registry_url: String) -> LogUpdateArgs {
    LogUpdateArgs {
        no_publish: false,
        partner_id: Some(PARTNER_ID.into()),
        registry_url: Some(registry_url),
        ..local_update_args(log_path)
    }
}

pub(crate) fn local_rotate_args(log_path: &Path, roles: Vec<RotateRole>) -> RotateArgs {
    RotateArgs {
        log: local_update_args(log_path),
        rotate: roles,
        authorized_key: None,
        authentication_key: None,
        assertion_key: None,
        next_keys: NextKeyArgs::default(),
        end_pre_rotation: false,
    }
}

// Generates new keys for `roles` without contacting the registry.
pub(crate) fn rotate_did(store: &KeyStore, log_path: &Path, roles: Vec<RotateRole>) {
    cmd_rotate(store, local_rotate_args(log_path, roles)).unwrap();
}

// Deactivates the DID in the log without contacting the registry.
pub(crate) fn deactivate_did(store: &KeyStore, log_path: &Path) {
    let args = DeactivateArgs {
        log: local_update_args(log_path),
        authorized_key: None,
    };
    cmd_deactivate(store, args).unwrap();
}

pub(crate) fn connect_mock(
    registry_url: &str,
) -> Result<(IdentifierRegistryClient, AccessToken), SwiyuError> {
    let client = IdentifierRegistryClient::with_http(registry_url, Client::new())?;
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
