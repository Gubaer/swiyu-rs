use std::path::PathBuf;
use std::slice;
use std::str::FromStr;

use tracing::debug;

use swiyu_core::did::{DID, DIDError};
use swiyu_core::diddoc::public_keys::ed25519_verifying_key_to_multikey;
use swiyu_core::didlog::entry_edits::finish_genesis_entry;
use swiyu_core::didlog::verify::DIDLogVerifyError;
use swiyu_core::didlog::{DIDLog, DIDLogEntry, DIDLogError};

use swiyu_registries::common::{AccessToken, RegistryError};
use swiyu_registries::identifier::{Allocation, IdentifierEntry, IdentifierRegistryClient};

use super::next_keys::NextKeyError;
use super::{
    NextKeyArgs, RegistryArgsError, new_ecdsa_key, new_eddsa_key, require_registry_credentials,
    version_time,
};
use crate::cmd::block_on;
use crate::cmd::file::{self, OutputError};
use crate::crypto::CryptoError;
use crate::keystore::{KeyRole, KeyStore, KeyStoreError, StagedKeys};
use crate::swiyu::{self, ConnectIdentifierRegistry, SwiyuError};

pub struct CreateArgs {
    // A fixed DID log URL instead of an identifier entry of the SWIYU registry.
    // The CLI always uses the registry; tests set this to create DIDs offline.
    // Nothing is published for such a DID.
    pub log_url: Option<String>,
    pub partner_id: Option<String>,
    pub registry_url: Option<String>,
    // Use this identifier entry instead of the oldest `NOT_INITIALIZED` one.
    pub entry_id: Option<String>,
    pub allocate: bool,
    pub no_publish: bool,
    pub out: PathBuf,
    pub force: bool,
    pub authorized_key: Option<PathBuf>,
    pub authentication_key: Option<PathBuf>,
    pub assertion_key: Option<PathBuf>,
    pub next_keys: NextKeyArgs,
}

#[derive(Debug, thiserror::Error)]
pub enum CreateError {
    #[error("--authorized-key: {0}")]
    AuthorizedKey(#[source] CryptoError),
    #[error("--authentication-key: {0}")]
    AuthenticationKey(#[source] CryptoError),
    #[error("--assertion-key: {0}")]
    AssertionKey(#[source] CryptoError),
    #[error("--authentication-key and --assertion-key must differ")]
    IdenticalKeys,
    #[error(transparent)]
    NextKey(#[from] NextKeyError),
    #[error("the new DID log is malformed, nothing was written: {0}")]
    MalformedLog(#[from] DIDLogError),
    #[error("the new DID log is not valid, nothing was written: {0}")]
    InvalidLog(#[from] DIDLogVerifyError),
    #[error(transparent)]
    RegistryArgs(#[from] RegistryArgsError),
    #[error(
        "no NOT_INITIALIZED identifier entry: every entry of this business partner already holds a DID; \
         pass --allocate to create a new one (it counts against your DID quota)"
    )]
    NoUninitializedIdentifierEntry,
    #[error("identifier entry {0} not found for this business partner")]
    IdentifierEntryNotFound(String),
    #[error(
        "identifier entry {id} is {status}{}, not NOT_INITIALIZED",
        holds_did(did)
    )]
    IdentifierEntryInUse {
        id: String,
        status: String,
        did: Option<String>,
    },
    #[error(
        "DID created and saved locally, but registry upload failed: {source} — retry manually with the file at {path}"
    )]
    PublishFailed {
        #[source]
        source: RegistryError,
        path: PathBuf,
    },
    #[error(transparent)]
    Output(#[from] OutputError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    #[error(transparent)]
    Did(#[from] DIDError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Swiyu(#[from] SwiyuError),
    #[error(transparent)]
    Registry(#[from] RegistryError),
}

fn holds_did(did: &Option<String>) -> String {
    match did {
        Some(did) => format!(" (holds {did})"),
        None => String::new(),
    }
}

pub fn cmd_create(store: &KeyStore, args: CreateArgs) -> Result<(), CreateError> {
    create(store, args, swiyu::connect_identifier_registry)
}

fn create(
    store: &KeyStore,
    args: CreateArgs,
    connect: ConnectIdentifierRegistry,
) -> Result<(), CreateError> {
    // Everything that can fail locally comes first, because allocating an identifier entry counts
    // against the business partner's DID quota and cannot be undone.
    file::check_output(&args.out, args.force)?;
    let staged = prepare_keys(&args)?;
    let authorized_multikey = ed25519_verifying_key_to_multikey(staged.authorized_key_bytes());
    debug!("authorized multikey: {}", authorized_multikey);
    let next_keys = args
        .next_keys
        .prepare(slice::from_ref(&authorized_multikey), Some(&args.out))?;

    // --- the DID log URL: an identifier entry of the registry, or fixed ---
    let (url, registry_entry) = match &args.log_url {
        Some(log_url) => (log_url.clone(), None),
        None => {
            let (partner_id, registry_url) = require_registry_credentials(
                args.partner_id.clone(),
                args.registry_url.clone(),
                false,
            )?;
            let (client, token) = connect(&registry_url)?;
            let allocation = obtain_identifier_entry(&args, &partner_id, &client, &token)?;
            debug!(
                "using identifier entry {} at {}",
                allocation.identifier, allocation.url
            );
            let url = allocation.url.clone();
            let registry_entry = RegistryEntry {
                allocation,
                partner_id,
                client,
                token,
            };
            (url, Some(registry_entry))
        }
    };

    // --- placeholder DID (scid = None → displays as {SCID}) ---
    let did_placeholder = DID::from_log_url(&url)?;
    debug!("DID placeholder: {did_placeholder}");

    // --- genesis log entry (with {SCID} placeholders, no proof slot yet) ---
    let now = version_time(None);
    let entry_template = DIDLogEntry::new_genesis(
        &authorized_multikey,
        next_keys.hashes(),
        &did_placeholder,
        &staged.authentication_key_coords(),
        &staged.assertion_key_coords(),
        &now,
    );

    // --- SCID, entryHash and proof, signed by the new authorized key ---
    let (entry_value, scid) = finish_genesis_entry(entry_template, staged.authorized_signing());
    debug!("derived SCID: {}", scid);

    let real_did = did_placeholder.clone().with_scid(scid);
    let real_did_str = real_did.to_string();
    debug!("DID: {}", real_did_str);

    // --- write the next key, then the DID log that commits to it ---
    let line = serde_json::to_string(&entry_value)? + "\n";
    DIDLog::from_str(&line)?.verify(&real_did)?;
    next_keys.save()?;
    file::write_output(&line, Some(&args.out), args.force)?;
    debug!("wrote DID log to {}", args.out.display());

    // --- commit keys to key store ---
    let entry = store.commit(staged, &real_did)?;
    debug!("committed keys to key store (hash: {})", entry.hash());

    // --- publish to the registry entry, unless --no-publish ---
    let published_url = if let Some(registry_entry) = &registry_entry
        && !args.no_publish
    {
        let allocation = &registry_entry.allocation;
        debug!("publishing DID log entry to registry");
        block_on(registry_entry.client.publish_log_entry(
            &registry_entry.token,
            &registry_entry.partner_id,
            &allocation.identifier,
            line.trim_end(),
        ))
        .map_err(|source| CreateError::PublishFailed {
            source,
            path: args.out.clone(),
        })?;
        debug!("published to {}", allocation.url);
        Some(allocation.url.as_str())
    } else {
        None
    };

    // --- report ---
    println!("Generated DID: {real_did_str}");
    println!("Saved DID log entry: {}", args.out.display());
    println!("Keystore hash: {}", entry.hash());
    next_keys.print_summary();
    if let Some(url) = published_url {
        println!("Published to registry: {url}");
    }

    Ok(())
}

// --- helpers ---

// The identifier entry the new DID goes into, with the registry it belongs to.
struct RegistryEntry {
    allocation: Allocation,
    partner_id: String,
    client: IdentifierRegistryClient,
    token: AccessToken,
}

// Creates a new identifier entry with `--allocate`; otherwise picks an
// existing one, because every new entry is charged against the business
// partner's DID quota while the registry already creates one on registration.
fn obtain_identifier_entry(
    args: &CreateArgs,
    partner_id: &str,
    client: &IdentifierRegistryClient,
    token: &AccessToken,
) -> Result<Allocation, CreateError> {
    if args.allocate {
        debug!("allocating a new identifier entry via the SWIYU identifier registry");
        return Ok(block_on(client.allocate_did(token, partner_id))?);
    }
    debug!("listing identifier entries via the SWIYU identifier registry");
    let entries = block_on(client.list_identifier_entries(token, partner_id))?;
    choose_identifier_entry(entries, args.entry_id.as_deref())
}

fn choose_identifier_entry(
    entries: Vec<IdentifierEntry>,
    entry_id: Option<&str>,
) -> Result<Allocation, CreateError> {
    let chosen = match entry_id {
        Some(entry_id) => {
            let Some(entry) = entries.into_iter().find(|entry| entry.id == entry_id) else {
                return Err(CreateError::IdentifierEntryNotFound(entry_id.to_string()));
            };
            if !entry.is_not_initialized() {
                return Err(CreateError::IdentifierEntryInUse {
                    id: entry.id,
                    status: entry.status,
                    did: entry.did,
                });
            }
            entry
        }
        None => {
            let mut not_initialized: Vec<IdentifierEntry> = entries
                .into_iter()
                .filter(IdentifierEntry::is_not_initialized)
                .collect();
            not_initialized.sort_by(IdentifierEntry::cmp_by_creation);
            match not_initialized.into_iter().next() {
                Some(entry) => entry,
                None => return Err(CreateError::NoUninitializedIdentifierEntry),
            }
        }
    };
    Ok(Allocation::from(chosen))
}

fn prepare_keys(args: &CreateArgs) -> Result<StagedKeys, CreateError> {
    let authorized_signing = new_eddsa_key(KeyRole::Authorized, args.authorized_key.as_deref())
        .map_err(CreateError::AuthorizedKey)?;
    let authentication_signing =
        new_ecdsa_key(KeyRole::Authentication, args.authentication_key.as_deref())
            .map_err(CreateError::AuthenticationKey)?;
    let assertion_signing = new_ecdsa_key(KeyRole::Assertion, args.assertion_key.as_deref())
        .map_err(CreateError::AssertionKey)?;

    // authentication and assertion must be different keys
    if args.authentication_key.is_some()
        && args.assertion_key.is_some()
        && authentication_signing.verifying_key() == assertion_signing.verifying_key()
    {
        return Err(CreateError::IdenticalKeys);
    }

    Ok(StagedKeys::from_parts(
        authorized_signing,
        authentication_signing,
        assertion_signing,
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::cmd::did::test_support::{
        IDENTIFIER, PARTNER_ID, connect_mock, mock_registry, requested_methods, uploaded_log,
    };
    use crate::cmd::didlog::{DIDLogSource, PersistedDIDLog};
    use crate::crypto::{generate_ecdsa_key_pair, write_private_key_ecdsa};
    use serde_json::{Value, json};
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn entry(id: &str, status: &str, created_at: Option<&str>) -> IdentifierEntry {
        IdentifierEntry {
            id: id.to_string(),
            status: status.to_string(),
            did: None,
            description: None,
            identifier_registry_url: format!("https://identifier-reg.example/api/v1/did/{id}"),
            created_at: created_at.map(str::to_string),
        }
    }

    fn offline_args(out: PathBuf, force: bool) -> CreateArgs {
        CreateArgs {
            log_url: Some(
                "https://identifier-reg.example/api/v1/did/2b8e9049-1505-49a7-bcc1-a2bc73a987b8"
                    .into(),
            ),
            partner_id: None,
            registry_url: None,
            entry_id: None,
            allocate: false,
            no_publish: false,
            out,
            force,
            authorized_key: None,
            authentication_key: None,
            assertion_key: None,
            next_keys: NextKeyArgs::default(),
        }
    }

    // The registry URL cannot be reached: a test that gets a local error with these arguments
    // shows that the command stopped before it allocated an identifier entry.
    fn allocating_args(out: PathBuf) -> CreateArgs {
        CreateArgs {
            log_url: None,
            partner_id: Some("2b8e9049-1505-49a7-bcc1-a2bc73a987b8".into()),
            registry_url: Some("https://identifier-reg.invalid".into()),
            allocate: true,
            ..offline_args(out, false)
        }
    }

    #[test]
    fn unusable_key_file_is_refused_before_the_registry_is_contacted() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let args = CreateArgs {
            authorized_key: Some(directory.path().join("missing.pem")),
            ..allocating_args(directory.path().join("did.jsonl"))
        };

        let error = cmd_create(&store, args).unwrap_err();

        assert!(matches!(error, CreateError::AuthorizedKey(_)), "{error:?}");
    }

    #[test]
    fn unusable_next_key_is_refused_before_the_registry_is_contacted() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        let existing = directory.path().join("existing.pem");
        fs::write(&existing, "an older key").unwrap();

        for key_out in [
            existing.clone(),
            directory.path().join("not-mounted").join("next.pem"),
            log_path.clone(),
        ] {
            let args = CreateArgs {
                force: true,
                next_keys: NextKeyArgs {
                    key_outs: vec![key_out],
                    public_keys: vec![],
                },
                ..allocating_args(log_path.clone())
            };
            let error = cmd_create(&store, args).unwrap_err();
            assert!(matches!(error, CreateError::NextKey(_)), "{error:?}");
        }

        assert_eq!(fs::read_to_string(&existing).unwrap(), "an older key");
        assert!(!log_path.exists());
    }

    #[test]
    fn missing_output_directory_is_refused_before_the_registry_is_contacted() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("missing").join("did.jsonl");

        let error = cmd_create(&store, allocating_args(log_path)).unwrap_err();

        assert!(
            matches!(error, CreateError::Output(OutputError::WriteFile { .. })),
            "{error:?}"
        );
    }

    #[test]
    fn existing_log_file_is_refused_before_the_registry_is_contacted() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        fs::write(&log_path, "previous log\n").unwrap();

        let error = cmd_create(&store, allocating_args(log_path.clone())).unwrap_err();

        assert!(
            matches!(error, CreateError::Output(OutputError::FileExists { .. })),
            "{error:?}"
        );
        assert_eq!(fs::read_to_string(&log_path).unwrap(), "previous log\n");
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn force_overwrites_an_existing_log_file() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        fs::write(&log_path, "previous log\n").unwrap();

        cmd_create(&store, offline_args(log_path.clone(), true)).unwrap();

        let text = fs::read_to_string(&log_path).unwrap();
        assert!(text.contains("did:webvh:"), "{text}");
    }

    #[test]
    fn webvh_create_produces_a_swiss_profile_log_that_verifies() {
        use swiyu_core::diddoc::SWISS_PROFILE_ANCHOR;

        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        cmd_create(&store, offline_args(log_path.clone(), false)).unwrap();

        let text = fs::read_to_string(&log_path).unwrap();
        let entry: Value = serde_json::from_str(text.trim()).unwrap();
        assert!(entry["state"].get("value").is_none());
        assert!(entry["state"].get("@context").is_none());
        assert_eq!(entry["state"]["profile_version"], SWISS_PROFILE_ANCHOR);
        assert_eq!(entry["parameters"]["portable"], Value::Bool(false));
        assert!(entry["proof"][0].get("challenge").is_none());

        let did = DID::from_str(entry["state"]["id"].as_str().unwrap()).unwrap();
        let log = DIDLog::from_str(&text).unwrap();
        log.verify(&did)
            .expect("a log created by swiyu-cli verifies");
    }

    #[test]
    fn oldest_not_initialized_entry_is_chosen() {
        let entries = vec![
            entry("newer", "NOT_INITIALIZED", Some("2026-11-02T10:00:00Z")),
            entry("used", "INITIALIZED", Some("2026-10-01T10:00:00Z")),
            entry("older", "NOT_INITIALIZED", Some("2026-11-01T10:00:00Z")),
            entry("undated", "NOT_INITIALIZED", None),
        ];
        let allocation = choose_identifier_entry(entries, None).unwrap();
        assert_eq!(allocation.identifier, "older");
        assert_eq!(
            allocation.url,
            "https://identifier-reg.example/api/v1/did/older"
        );
    }

    #[test]
    fn no_not_initialized_entry_is_an_error() {
        let entries = vec![entry("used", "INITIALIZED", None)];
        assert!(matches!(
            choose_identifier_entry(entries, None),
            Err(CreateError::NoUninitializedIdentifierEntry)
        ));
    }

    #[test]
    fn named_not_initialized_entry_is_chosen() {
        let entries = vec![
            entry("first", "NOT_INITIALIZED", Some("2026-11-01T10:00:00Z")),
            entry("second", "NOT_INITIALIZED", Some("2026-11-02T10:00:00Z")),
        ];
        let allocation = choose_identifier_entry(entries, Some("second")).unwrap();
        assert_eq!(allocation.identifier, "second");
    }

    #[test]
    fn named_entry_in_use_is_an_error() {
        let mut used = entry("used", "INITIALIZED", None);
        used.did = Some("did:webvh:abc".to_string());
        let error = choose_identifier_entry(vec![used], Some("used")).unwrap_err();
        assert_eq!(
            error.to_string(),
            "identifier entry used is INITIALIZED (holds did:webvh:abc), not NOT_INITIALIZED"
        );
    }

    #[test]
    fn unknown_named_entry_is_an_error() {
        let entries = vec![entry("first", "NOT_INITIALIZED", None)];
        assert!(matches!(
            choose_identifier_entry(entries, Some("missing")),
            Err(CreateError::IdentifierEntryNotFound(_))
        ));
    }

    #[test]
    fn same_key_for_authentication_and_assertion_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let key_path = directory.path().join("key.pem");
        write_private_key_ecdsa(&generate_ecdsa_key_pair().0, &key_path).unwrap();
        let args = CreateArgs {
            authentication_key: Some(key_path.clone()),
            assertion_key: Some(key_path),
            ..allocating_args(directory.path().join("did.jsonl"))
        };
        assert!(matches!(
            cmd_create(&store, args),
            Err(CreateError::IdenticalKeys)
        ));
    }

    #[test]
    fn create_without_registry_settings_is_refused_and_writes_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        let args = CreateArgs {
            partner_id: None,
            ..allocating_args(log_path.clone())
        };
        assert!(matches!(
            cmd_create(&store, args),
            Err(CreateError::RegistryArgs(
                RegistryArgsError::PartnerIdMissing {
                    no_publish_possible: false
                }
            ))
        ));
        assert!(!log_path.exists());
        assert!(store.list().unwrap().is_empty());
    }

    // A registry that lists `entries` as (id, status), allocates `IDENTIFIER` on request, and
    // answers uploads with `upload_status`.
    fn registry_with_entries(entries: &[(&str, &str)], upload_status: u16) -> MockServer {
        let mut content = Vec::new();
        for (id, status) in entries {
            content.push(json!({
                "id": id,
                "status": status,
                "identifierRegistryUrl": format!("https://identifier-reg.example/api/v1/did/{id}")
            }));
        }
        let page = json!({
            "content": content,
            "page": { "size": 20, "number": 0, "totalPages": 1, "totalElements": entries.len() }
        });
        let allocation = json!({
            "identifierRegistryUrl":
                format!("https://identifier-reg.example/api/v1/did/{IDENTIFIER}/did.jsonl")
        });
        let server = mock_registry(upload_status);
        block_on(async {
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200).set_body_json(page))
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200).set_body_json(allocation))
                .mount(&server)
                .await;
        });
        server
    }

    fn registry_args(out: PathBuf, server: &MockServer) -> CreateArgs {
        CreateArgs {
            log_url: None,
            partner_id: Some(PARTNER_ID.into()),
            registry_url: Some(server.uri()),
            ..offline_args(out, false)
        }
    }

    // The DID in the log file, whose log must verify and whose keys must be in `store`.
    fn created_did(store: &KeyStore, log_path: PathBuf) -> DID {
        let log = PersistedDIDLog::load(DIDLogSource::File(log_path))
            .unwrap()
            .log;
        let did = log.did().unwrap().unwrap();
        assert!(store.lookup(&did).unwrap().is_some());
        did
    }

    #[test]
    fn did_is_published_to_a_free_entry_without_allocating_one() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        let server = registry_with_entries(
            &[("used", "INITIALIZED"), (IDENTIFIER, "NOT_INITIALIZED")],
            200,
        );

        create(
            &store,
            registry_args(log_path.clone(), &server),
            connect_mock,
        )
        .unwrap();

        assert_eq!(requested_methods(&server), ["GET", "PUT"]);
        let text = fs::read_to_string(&log_path).unwrap();
        assert_eq!(uploaded_log(&server), text.trim_end());
        let did = created_did(&store, log_path);
        assert_eq!(did.registry_identifier(), Some(IDENTIFIER));
    }

    #[test]
    fn new_entry_is_allocated_only_on_request() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        let server = registry_with_entries(&[("used", "INITIALIZED")], 200);

        assert!(matches!(
            create(
                &store,
                registry_args(log_path.clone(), &server),
                connect_mock
            ),
            Err(CreateError::NoUninitializedIdentifierEntry)
        ));
        assert_eq!(requested_methods(&server), ["GET"]);
        assert!(!log_path.exists());
        assert!(store.list().unwrap().is_empty());

        let args = CreateArgs {
            allocate: true,
            ..registry_args(log_path.clone(), &server)
        };
        create(&store, args, connect_mock).unwrap();
        assert_eq!(requested_methods(&server), ["GET", "POST", "PUT"]);
        created_did(&store, log_path);
    }

    #[test]
    fn no_publish_creates_the_did_without_uploading_it() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        let server = registry_with_entries(&[(IDENTIFIER, "NOT_INITIALIZED")], 200);
        let args = CreateArgs {
            no_publish: true,
            ..registry_args(log_path.clone(), &server)
        };

        create(&store, args, connect_mock).unwrap();

        assert_eq!(requested_methods(&server), ["GET"]);
        created_did(&store, log_path);
    }

    #[test]
    fn failed_upload_keeps_the_log_and_keys_and_names_the_file() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        let server = registry_with_entries(&[(IDENTIFIER, "NOT_INITIALIZED")], 503);

        match create(
            &store,
            registry_args(log_path.clone(), &server),
            connect_mock,
        ) {
            Err(CreateError::PublishFailed { path, .. }) => assert_eq!(path, log_path),
            other => panic!("expected PublishFailed, got {other:?}"),
        }

        created_did(&store, log_path);
    }
}
