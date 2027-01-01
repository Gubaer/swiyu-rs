use std::path::{Path, PathBuf};
use std::str::FromStr;

use clap::ValueEnum;
use tracing::debug;

use swiyu_core::diddoc::{
    DIDDoc, DIDDocError, DocumentKey, PublicKeyMultibase, VerificationRelationship,
};
use swiyu_core::didlog::DIDLogEntry;
use swiyu_core::key_id::{KeyIdError, VerificationMethodId};

use super::next_keys::NextKeyError;
use super::{
    LogUpdate, LogUpdateArgs, LogUpdateError, NextKeyArgs, new_ecdsa_key, new_eddsa_key,
    version_time,
};
use crate::crypto::CryptoError;
use crate::keystore::{KeyRole, KeyStore, KeyStoreEntry, KeyStoreError, StagedKeys};
use crate::swiyu::{self, ConnectIdentifierRegistry};

// The doc comments are the help texts of `did rotate --role`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum RotateRole {
    /// EdDSA signing key for log-entry signatures.
    Authorized,
    /// P-256 key for DID authentication.
    Authentication,
    /// P-256 key for verifiable-credential signatures.
    Assertion,
    /// Shortcut for all three roles.
    All,
}

pub struct RotateArgs {
    pub log: LogUpdateArgs,
    pub rotate: Vec<RotateRole>,
    pub authorized_key: Option<PathBuf>,
    pub authentication_key: Option<PathBuf>,
    pub assertion_key: Option<PathBuf>,
    pub next_keys: NextKeyArgs,
    pub end_pre_rotation: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum RotateError {
    #[error(
        "nothing to update — pass at least one --role <role>, --<role>-key, --next-key-out or --next-public-key flag"
    )]
    NoChange,
    #[error(
        "the DID uses key pre-rotation: prepare the key after this one with --next-key-out or --next-public-key, or pass --end-pre-rotation"
    )]
    NextKeyMissing,
    #[error("--end-pre-rotation: the DID does not use key pre-rotation")]
    PreRotationNotActive,
    #[error(transparent)]
    NextKey(#[from] NextKeyError),
    #[error("--role {role} and --{role}-key are mutually exclusive")]
    ConflictingRotation { role: KeyRole },
    #[error("the previous DID document is malformed: {0}")]
    PreviousDocument(#[source] DIDDocError),
    #[error("the previous DID document has no {0} key")]
    PreviousKeyMissing(&'static str),
    #[error("invalid verification method id in the previous DID document: {0}")]
    PreviousKeyId(#[source] KeyIdError),
    #[error("--{role}-key: {source}")]
    KeyImport {
        role: KeyRole,
        #[source]
        source: CryptoError,
    },
    #[error(transparent)]
    Update(#[from] LogUpdateError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
}

pub fn cmd_rotate(store: &KeyStore, args: RotateArgs) -> Result<(), RotateError> {
    rotate(store, args, swiyu::connect_identifier_registry)
}

fn rotate(
    store: &KeyStore,
    args: RotateArgs,
    connect: ConnectIdentifierRegistry,
) -> Result<(), RotateError> {
    let plan = plan_rotation(&args)?;
    let mut update = LogUpdate::prepare(store, args.log)?;
    let pre_rotation_active = update.is_pre_rotation_active();
    if pre_rotation_active {
        if !matches!(plan.authorized, Action::Import(_)) {
            return Err(LogUpdateError::PreparedKeyMissing.into());
        }
        if args.next_keys.is_empty() && !args.end_pre_rotation {
            return Err(RotateError::NextKeyMissing);
        }
    } else if args.end_pre_rotation {
        return Err(RotateError::PreRotationNotActive);
    }
    let key_store_entry = update.key_store_entry();
    let prev_version = key_store_entry.latest_version()?;
    debug!("key store version {}", prev_version);

    // --- previous authorized key (signs the new entry, unless pre-rotation is active) ---
    let prev_authorized = key_store_entry.load_eddsa(KeyRole::Authorized, Some(prev_version))?;
    let prev_authorized_multikey =
        PublicKeyMultibase::from_ed25519_bytes(prev_authorized.verifying_key().as_bytes())
            .to_string();

    // --- stage new key set ---
    let staged = stage_keys(key_store_entry, prev_version, &plan)?;
    let new_authorized_multikey =
        PublicKeyMultibase::from_ed25519_bytes(staged.authorized_key_bytes()).to_string();
    let authorized_rotated = prev_authorized_multikey != new_authorized_multikey;
    debug!("authorized rotated: {}", authorized_rotated);
    if pre_rotation_active {
        update.check_prepared_key(staged.authorized_signing())?;
    }

    // --- keys for the entry after this one ---
    let mut used_multikeys = update.used_multikeys();
    used_multikeys.push(new_authorized_multikey.clone());
    let next_keys = args.next_keys.prepare(&used_multikeys, update.out())?;

    // --- new DID document, with the rotated roles' key ids counted up ---
    let last = update.last_entry();
    let previous_document =
        DIDDoc::try_from(last.state()).map_err(RotateError::PreviousDocument)?;
    let key_ids = rotated_key_ids(&previous_document, &plan)?;
    let new_did_doc = DIDDoc::new_with_key_ids(
        update.did(),
        DocumentKey {
            key_id: key_ids.authentication,
            public_key: staged.authentication_key_coords(),
        },
        DocumentKey {
            key_id: key_ids.assertion,
            public_key: staged.assertion_key_coords(),
        },
    );

    // --- entry ---
    let new_update_key =
        (authorized_rotated || pre_rotation_active).then_some(new_authorized_multikey.as_str());
    let next_key_hashes =
        (pre_rotation_active || !args.next_keys.is_empty()).then_some(next_keys.hashes());
    let rotation_entry = DIDLogEntry::new_rotation(
        last.version_id(),
        new_did_doc,
        new_update_key,
        next_key_hashes,
        &version_time(Some(last.version_time())),
    );
    let signing_key = if pre_rotation_active {
        staged.authorized_signing()
    } else {
        &prev_authorized
    };
    update.append(rotation_entry, signing_key)?;
    next_keys.save()?;
    update.save()?;

    // The keys are committed after the log is written and before it is
    // published, so a failed upload leaves log and key store in step.
    let key_store_entry = update.key_store_entry();
    let new_version = key_store_entry.add_version(staged)?;
    debug!("committed key store version {}", new_version);
    let published_url = update.publish(connect)?;

    println!("Updated DID: {}", update.did());
    println!("New versionId: {}", update.last_entry().version_id());
    if let Some(path) = update.written_to() {
        println!("Saved DID log: {}", path.display());
    }
    println!("Keystore hash: {}", key_store_entry.hash());
    println!("Keystore version: {new_version}");
    if args.end_pre_rotation {
        println!("Key pre-rotation ended");
    }
    next_keys.print_summary();
    if let Some(url) = published_url {
        println!("Published to registry: {url}");
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// did:webvh key ids

#[derive(Debug, PartialEq)]
struct KeyIds {
    authentication: String,
    assertion: String,
}

// A rotated role gets its previous key id with the number counted up
// (`assert-key-01` → `assert-key-02`), so a `kid` never names two different
// keys over the DID's history; a role that is kept keeps its id.
fn rotated_key_ids(previous_document: &DIDDoc, plan: &Plan) -> Result<KeyIds, RotateError> {
    let previous_authentication =
        first_key_id(previous_document, VerificationRelationship::Authentication)?;
    let previous_assertion =
        first_key_id(previous_document, VerificationRelationship::AssertionMethod)?;

    let authentication = match plan.authentication {
        Action::Keep => previous_authentication,
        Action::Generate | Action::Import(_) => next_key_id(&previous_authentication),
    };
    let assertion = match plan.assertion {
        Action::Keep => previous_assertion,
        Action::Generate | Action::Import(_) => next_key_id(&previous_assertion),
    };
    Ok(KeyIds {
        authentication,
        assertion,
    })
}

// The fragment of the first verification method in `relationship`.
fn first_key_id(
    document: &DIDDoc,
    relationship: VerificationRelationship,
) -> Result<String, RotateError> {
    let methods = document.methods_for(relationship);
    let Some(method) = methods.first() else {
        return Err(RotateError::PreviousKeyMissing(relationship.name()));
    };
    let id = VerificationMethodId::from_str(method.id()).map_err(RotateError::PreviousKeyId)?;
    Ok(id.fragment)
}

// Counts up the number at the end of a key id, keeping its zero padding:
// `assert-key-01` → `assert-key-02`, `key-9` → `key-10`. An id without a
// trailing number gets `-02`, since it was the first key of its role.
fn next_key_id(key_id: &str) -> String {
    if let Some((stem, number)) = key_id.rsplit_once('-')
        && !number.is_empty()
        && number.chars().all(|character| character.is_ascii_digit())
        && let Ok(value) = number.parse::<u64>()
    {
        let width = number.len();
        return format!("{stem}-{:0width$}", value + 1);
    }
    format!("{key_id}-02")
}

// ---------------------------------------------------------------------------
// Rotation planning

#[derive(Debug, Clone, PartialEq)]
enum Action {
    Keep,
    Generate,
    Import(PathBuf),
}

impl Action {
    fn pem_file(&self) -> Option<&Path> {
        match self {
            Action::Import(path) => Some(path),
            Action::Keep | Action::Generate => None,
        }
    }
}

#[derive(Debug)]
struct Plan {
    authorized: Action,
    authentication: Action,
    assertion: Action,
}

fn plan_rotation(args: &RotateArgs) -> Result<Plan, RotateError> {
    let mut auth = Action::Keep;
    let mut authn = Action::Keep;
    let mut assert = Action::Keep;

    for role in &args.rotate {
        match role {
            RotateRole::Authorized => auth = Action::Generate,
            RotateRole::Authentication => authn = Action::Generate,
            RotateRole::Assertion => assert = Action::Generate,
            RotateRole::All => {
                auth = Action::Generate;
                authn = Action::Generate;
                assert = Action::Generate;
            }
        }
    }

    if let Some(path) = &args.authorized_key {
        if matches!(auth, Action::Generate) {
            return Err(RotateError::ConflictingRotation {
                role: KeyRole::Authorized,
            });
        }
        auth = Action::Import(path.clone());
    }
    if let Some(path) = &args.authentication_key {
        if matches!(authn, Action::Generate) {
            return Err(RotateError::ConflictingRotation {
                role: KeyRole::Authentication,
            });
        }
        authn = Action::Import(path.clone());
    }
    if let Some(path) = &args.assertion_key {
        if matches!(assert, Action::Generate) {
            return Err(RotateError::ConflictingRotation {
                role: KeyRole::Assertion,
            });
        }
        assert = Action::Import(path.clone());
    }

    if matches!(auth, Action::Keep)
        && matches!(authn, Action::Keep)
        && matches!(assert, Action::Keep)
        && args.next_keys.is_empty()
        && !args.end_pre_rotation
    {
        return Err(RotateError::NoChange);
    }

    Ok(Plan {
        authorized: auth,
        authentication: authn,
        assertion: assert,
    })
}

fn stage_keys(entry: &KeyStoreEntry, version: u32, plan: &Plan) -> Result<StagedKeys, RotateError> {
    let authorized = match &plan.authorized {
        Action::Keep => entry.load_eddsa(KeyRole::Authorized, Some(version))?,
        action => new_eddsa_key(KeyRole::Authorized, action.pem_file()).map_err(|source| {
            RotateError::KeyImport {
                role: KeyRole::Authorized,
                source,
            }
        })?,
    };
    let authentication = match &plan.authentication {
        Action::Keep => entry.load_ecdsa(KeyRole::Authentication, Some(version))?,
        action => new_ecdsa_key(KeyRole::Authentication, action.pem_file()).map_err(|source| {
            RotateError::KeyImport {
                role: KeyRole::Authentication,
                source,
            }
        })?,
    };
    let assertion = match &plan.assertion {
        Action::Keep => entry.load_ecdsa(KeyRole::Assertion, Some(version))?,
        action => new_ecdsa_key(KeyRole::Assertion, action.pem_file()).map_err(|source| {
            RotateError::KeyImport {
                role: KeyRole::Assertion,
                source,
            }
        })?,
    };
    Ok(StagedKeys::from_parts(
        authorized,
        authentication,
        assertion,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::did::RegistryArgsError;
    use crate::cmd::did::deactivate::{DeactivateArgs, DeactivateError, cmd_deactivate};
    use crate::cmd::did::test_support::{
        PARTNER_ID, connect_mock, connect_without_credentials, create_did,
        create_did_with_next_keys, mock_registry, requested_methods, uploaded_log,
    };
    use crate::cmd::didlog::{DIDLogSource, PersistedDIDLog};
    use crate::crypto::{
        generate_ecdsa_key_pair, generate_eddsa_key_pair, read_private_key_eddsa,
        write_private_key_ecdsa, write_private_key_eddsa, write_public_key_eddsa,
    };
    use serde_json::{Value, json};
    use std::fs;
    use std::str::FromStr;
    use swiyu_core::did::DID;
    use swiyu_core::didlog::scid::derive_key_hash;
    use tempfile::TempDir;

    fn args_with_rotate(roles: Vec<RotateRole>) -> RotateArgs {
        RotateArgs {
            log: LogUpdateArgs {
                did: None,
                input: None,
                out: None,
                force: false,
                no_publish: true,
                partner_id: None,
                registry_url: None,
            },
            rotate: roles,
            authorized_key: None,
            authentication_key: None,
            assertion_key: None,
            next_keys: NextKeyArgs::default(),
            end_pre_rotation: false,
        }
    }

    #[test]
    fn plan_rejects_nothing_to_do() {
        let args = args_with_rotate(vec![]);
        assert!(matches!(plan_rotation(&args), Err(RotateError::NoChange)));
    }

    #[test]
    fn plan_rotate_all_sets_all_three_to_generate() {
        let args = args_with_rotate(vec![RotateRole::All]);
        let plan = plan_rotation(&args).unwrap();
        assert_eq!(plan.authorized, Action::Generate);
        assert_eq!(plan.authentication, Action::Generate);
        assert_eq!(plan.assertion, Action::Generate);
    }

    #[test]
    fn plan_rotate_individual_roles() {
        let args = args_with_rotate(vec![RotateRole::Authentication, RotateRole::Assertion]);
        let plan = plan_rotation(&args).unwrap();
        assert_eq!(plan.authorized, Action::Keep);
        assert_eq!(plan.authentication, Action::Generate);
        assert_eq!(plan.assertion, Action::Generate);
    }

    #[test]
    fn plan_rejects_rotate_and_import_for_same_role() {
        let mut args = args_with_rotate(vec![RotateRole::Authorized]);
        args.authorized_key = Some(PathBuf::from("/dev/null"));
        assert!(matches!(
            plan_rotation(&args),
            Err(RotateError::ConflictingRotation {
                role: KeyRole::Authorized
            })
        ));
    }

    #[test]
    fn plan_imports_when_only_role_key_supplied() {
        let mut args = args_with_rotate(vec![]);
        args.authentication_key = Some(PathBuf::from("/some/path.pem"));
        let plan = plan_rotation(&args).unwrap();
        assert_eq!(plan.authorized, Action::Keep);
        match plan.authentication {
            Action::Import(p) => assert_eq!(p, PathBuf::from("/some/path.pem")),
            other => panic!("expected Import, got {other:?}"),
        }
    }

    #[test]
    fn next_key_id_counts_up_and_keeps_padding() {
        assert_eq!(next_key_id("assert-key-01"), "assert-key-02");
        assert_eq!(next_key_id("auth-key-09"), "auth-key-10");
        assert_eq!(next_key_id("key-9"), "key-10");
        assert_eq!(next_key_id("assert-key-099"), "assert-key-100");
    }

    #[test]
    fn next_key_id_appends_a_number_when_there_is_none() {
        assert_eq!(next_key_id("my-assert-key"), "my-assert-key-02");
        assert_eq!(next_key_id("signing"), "signing-02");
    }

    fn rotate_local(store: &KeyStore, log_path: &Path, roles: Vec<RotateRole>) {
        let mut args = args_with_rotate(roles);
        args.log.input = Some(log_path.to_path_buf());
        cmd_rotate(store, args).unwrap();
    }

    fn entry_lines(log_path: &Path) -> (String, Vec<Value>) {
        let text = fs::read_to_string(log_path).unwrap();
        let entries = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        (text, entries)
    }

    fn key_ids(entry: &Value) -> (String, String) {
        let fragment = |field: &str| {
            let id = entry["state"][field][0].as_str().unwrap();
            id.split_once('#').unwrap().1.to_string()
        };
        (fragment("authentication"), fragment("assertionMethod"))
    }

    #[test]
    fn webvh_rotation_counts_up_rotated_key_ids_and_verifies() {
        use swiyu_core::didlog::DIDLog;

        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);

        rotate_local(&store, &log_path, vec![RotateRole::Assertion]);
        rotate_local(&store, &log_path, vec![RotateRole::All]);

        let (text, entries) = entry_lines(&log_path);
        assert_eq!(entries.len(), 3);

        let second = &entries[1];
        assert!(second["versionId"].as_str().unwrap().starts_with("2-"));
        assert_eq!(second["parameters"], json!({}));
        assert_eq!(
            key_ids(second),
            ("auth-key-01".to_string(), "assert-key-02".to_string())
        );
        assert!(second["state"].get("value").is_none());
        assert_eq!(
            second["state"]["profile_version"],
            "swiss-profile-anchor:1.0.0"
        );
        assert!(second["proof"][0].get("challenge").is_none());
        assert_eq!(second["proof"][0]["proofPurpose"], "assertionMethod");

        let third = &entries[2];
        assert_eq!(
            key_ids(third),
            ("auth-key-02".to_string(), "assert-key-03".to_string())
        );
        let announced = third["parameters"]["updateKeys"].as_array().unwrap();
        assert_eq!(announced.len(), 1);
        assert_ne!(announced[0], entries[0]["parameters"]["updateKeys"][0]);

        // The verifier checks that each update is signed by the update key
        // active before it, so this also covers rotating the authorized key.
        let did = DID::from_str(entries[0]["state"]["id"].as_str().unwrap()).unwrap();
        let log = DIDLog::from_str(&text).unwrap();
        log.verify(&did).expect("rotated webvh log verifies");
    }

    #[test]
    fn deactivated_did_cannot_be_rotated() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);
        let args = || {
            let mut args = args_with_rotate(vec![RotateRole::All]);
            args.log.input = Some(log_path.clone());
            args
        };
        let deactivation = DeactivateArgs {
            log: args().log,
            authorized_key: None,
        };
        cmd_deactivate(&store, deactivation).unwrap();
        let before = fs::read_to_string(&log_path).unwrap();

        assert!(matches!(
            cmd_rotate(&store, args()),
            Err(RotateError::Update(LogUpdateError::AlreadyDeactivated))
        ));
        assert_eq!(fs::read_to_string(&log_path).unwrap(), before);
    }

    #[test]
    fn missing_partner_id_leaves_the_log_and_key_store_untouched() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);
        let (before, entries) = entry_lines(&log_path);
        let did = DID::from_str(entries[0]["state"]["id"].as_str().unwrap()).unwrap();

        let mut args = args_with_rotate(vec![RotateRole::All]);
        args.log.input = Some(log_path.to_path_buf());
        args.log.no_publish = false;
        args.log.registry_url = Some("https://identifier-reg.example".into());

        assert!(matches!(
            cmd_rotate(&store, args),
            Err(RotateError::Update(LogUpdateError::RegistryArgs(
                RegistryArgsError::PartnerIdMissing { .. }
            )))
        ));
        assert_eq!(fs::read_to_string(&log_path).unwrap(), before);
        let entry = store.lookup(&did).unwrap().unwrap();
        assert_eq!(entry.latest_version().unwrap(), 1);
    }

    #[test]
    fn imported_keys_are_stored_and_the_rotated_log_verifies() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);
        let authorized = generate_eddsa_key_pair().0;
        let authentication = generate_ecdsa_key_pair().0;
        let assertion = generate_ecdsa_key_pair().0;
        let authorized_path = directory.path().join("authorized.pem");
        let authentication_path = directory.path().join("authentication.pem");
        let assertion_path = directory.path().join("assertion.pem");
        write_private_key_eddsa(&authorized, &authorized_path).unwrap();
        write_private_key_ecdsa(&authentication, &authentication_path).unwrap();
        write_private_key_ecdsa(&assertion, &assertion_path).unwrap();

        let mut args = args_with_rotate(vec![]);
        args.log.input = Some(log_path.clone());
        args.authorized_key = Some(authorized_path);
        args.authentication_key = Some(authentication_path);
        args.assertion_key = Some(assertion_path);
        cmd_rotate(&store, args).unwrap();

        // Loading the log verifies it.
        let log = PersistedDIDLog::load(DIDLogSource::File(log_path))
            .unwrap()
            .log;
        let did = log.did().unwrap().unwrap();
        let entry = store.lookup(&did).unwrap().unwrap();
        assert_eq!(entry.latest_version().unwrap(), 2);
        let stored_authorized = entry.load_eddsa(KeyRole::Authorized, None).unwrap();
        assert_eq!(stored_authorized, authorized);
        let stored_authentication = entry.load_ecdsa(KeyRole::Authentication, None).unwrap();
        assert_eq!(stored_authentication, authentication);
        let stored_assertion = entry.load_ecdsa(KeyRole::Assertion, None).unwrap();
        assert_eq!(stored_assertion, assertion);
    }

    #[test]
    fn failed_rotation_leaves_the_log_and_key_store_untouched() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);
        let (before, entries) = entry_lines(&log_path);
        let did = DID::from_str(entries[0]["state"]["id"].as_str().unwrap()).unwrap();

        let mut missing_key_file = args_with_rotate(vec![]);
        missing_key_file.log.input = Some(log_path.clone());
        missing_key_file.assertion_key = Some(directory.path().join("missing.pem"));
        assert!(matches!(
            cmd_rotate(&store, missing_key_file),
            Err(RotateError::KeyImport {
                role: KeyRole::Assertion,
                ..
            })
        ));

        let existing_file = directory.path().join("existing.jsonl");
        fs::write(&existing_file, "existing").unwrap();
        let mut existing_out = args_with_rotate(vec![RotateRole::All]);
        existing_out.log.input = Some(log_path.clone());
        existing_out.log.out = Some(existing_file.clone());
        assert!(matches!(
            cmd_rotate(&store, existing_out),
            Err(RotateError::Update(LogUpdateError::WriteLog(_)))
        ));

        assert_eq!(fs::read_to_string(&existing_file).unwrap(), "existing");
        assert_eq!(fs::read_to_string(&log_path).unwrap(), before);
        let entry = store.lookup(&did).unwrap().unwrap();
        assert_eq!(entry.latest_version().unwrap(), 1);
    }

    fn publishing_args(log_path: &Path, registry_url: String) -> RotateArgs {
        let mut args = args_with_rotate(vec![RotateRole::All]);
        args.log.input = Some(log_path.to_path_buf());
        args.log.no_publish = false;
        args.log.partner_id = Some(PARTNER_ID.into());
        args.log.registry_url = Some(registry_url);
        args
    }

    #[test]
    fn rotation_uploads_the_whole_log() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);
        let server = mock_registry(200);

        rotate(
            &store,
            publishing_args(&log_path, server.uri()),
            connect_mock,
        )
        .unwrap();

        let (text, entries) = entry_lines(&log_path);
        assert_eq!(entries.len(), 2);
        assert_eq!(requested_methods(&server), ["PUT"]);
        assert_eq!(uploaded_log(&server), text.trim_end());
    }

    // The new keys must not be lost, and the log must not be ahead of the key store: otherwise the
    // DID could not be updated anymore.
    #[test]
    fn failed_upload_keeps_the_rotated_log_and_its_keys() {
        for connect in [
            connect_mock as ConnectIdentifierRegistry,
            connect_without_credentials,
        ] {
            let directory = tempfile::tempdir().unwrap();
            let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
            let log_path = directory.path().join("did.jsonl");
            create_did(&store, &log_path);
            let server = mock_registry(503);

            match rotate(&store, publishing_args(&log_path, server.uri()), connect) {
                Err(RotateError::Update(LogUpdateError::PublishFailed { path, .. })) => {
                    assert_eq!(path, log_path);
                }
                other => panic!("expected PublishFailed, got {other:?}"),
            }

            assert_eq!(entry_lines(&log_path).1.len(), 2);
            // Only works if the key store holds the keys of the rotated log.
            rotate_local(&store, &log_path, vec![RotateRole::All]);
            PersistedDIDLog::load(DIDLogSource::File(log_path)).unwrap();
        }
    }

    // A DID with key pre-rotation, whose first prepared key is in `next_key_path(1)`.
    struct PreRotationDid {
        directory: TempDir,
        store: KeyStore,
        log_path: PathBuf,
    }

    impl PreRotationDid {
        fn create() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let did = Self {
                store: KeyStore::open_or_create(&directory.path().join("keys")).unwrap(),
                log_path: directory.path().join("did.jsonl"),
                directory,
            };
            create_did_with_next_keys(&did.store, &did.log_path, did.next_keys(1));
            did
        }

        fn next_key_path(&self, number: u32) -> PathBuf {
            self.directory.path().join(format!("next-{number}.pem"))
        }

        fn next_keys(&self, number: u32) -> NextKeyArgs {
            NextKeyArgs {
                key_outs: vec![self.next_key_path(number)],
                public_keys: vec![],
            }
        }

        // Uses the prepared key `number` and prepares the one after it.
        fn rotate_args(&self, number: u32, roles: Vec<RotateRole>) -> RotateArgs {
            let mut args = args_with_rotate(roles);
            args.log.input = Some(self.log_path.clone());
            args.authorized_key = Some(self.next_key_path(number));
            args.next_keys = self.next_keys(number + 1);
            args
        }

        fn key_store_entry(&self) -> KeyStoreEntry {
            let hash = &self.store.list().unwrap()[0].hash;
            self.store.lookup_by_hash(hash).unwrap().unwrap()
        }

        // The log, after checking that it verifies.
        fn entries(&self) -> Vec<Value> {
            PersistedDIDLog::load(DIDLogSource::File(self.log_path.clone())).unwrap();
            entry_lines(&self.log_path).1
        }
    }

    fn key_hash(path: &Path) -> String {
        derive_key_hash(&multikey(path))
    }

    fn multikey(path: &Path) -> String {
        let key = read_private_key_eddsa(path).unwrap();
        PublicKeyMultibase::from_ed25519_bytes(key.verifying_key().as_bytes()).to_string()
    }

    #[test]
    fn pre_rotation_runs_from_creation_to_deactivation() {
        let did = PreRotationDid::create();
        let server = mock_registry(200);
        let mut rotation = did.rotate_args(1, vec![RotateRole::Assertion]);
        rotation.log = publishing_args(&did.log_path, server.uri()).log;
        rotate(&did.store, rotation, connect_mock).unwrap();
        // No role has to be rotated in addition.
        cmd_rotate(&did.store, did.rotate_args(2, vec![])).unwrap();

        let entries = did.entries();
        assert_eq!(
            entries[0]["parameters"]["nextKeyHashes"],
            json!([key_hash(&did.next_key_path(1))])
        );
        for number in [1, 2] {
            assert_eq!(
                entries[number as usize]["parameters"],
                json!({
                    "updateKeys": [multikey(&did.next_key_path(number))],
                    "nextKeyHashes": [key_hash(&did.next_key_path(number + 1))],
                })
            );
        }
        assert_eq!(key_ids(&entries[2]).1, "assert-key-02");
        assert_eq!(
            uploaded_log(&server),
            format!("{}\n{}", entries[0], entries[1])
        );

        let mut deactivation = DeactivateArgs {
            log: did.rotate_args(3, vec![]).log,
            authorized_key: None,
        };
        assert!(matches!(
            cmd_deactivate(&did.store, deactivation),
            Err(DeactivateError::Update(LogUpdateError::PreparedKeyMissing))
        ));
        deactivation = DeactivateArgs {
            log: did.rotate_args(3, vec![]).log,
            authorized_key: Some(did.next_key_path(3)),
        };
        cmd_deactivate(&did.store, deactivation).unwrap();

        let entries = did.entries();
        assert_eq!(entries.len(), 5);
        assert_eq!(
            entries[3]["parameters"],
            json!({ "updateKeys": [multikey(&did.next_key_path(3))], "nextKeyHashes": [] })
        );
        assert_eq!(entries[3]["state"], entries[2]["state"]);
        assert_eq!(
            entries[4]["parameters"],
            json!({ "deactivated": true, "updateKeys": [] })
        );
    }

    #[test]
    fn prepared_key_becomes_the_authorized_key_in_the_key_store() {
        let did = PreRotationDid::create();
        cmd_rotate(&did.store, did.rotate_args(1, vec![])).unwrap();
        assert_eq!(
            did.key_store_entry()
                .load_eddsa(KeyRole::Authorized, None)
                .unwrap(),
            read_private_key_eddsa(&did.next_key_path(1)).unwrap()
        );
    }

    #[test]
    fn any_of_several_prepared_keys_can_be_used() {
        let did = PreRotationDid::create();
        let mut prepare_two = did.rotate_args(1, vec![]);
        prepare_two.next_keys.key_outs.push(did.next_key_path(3));
        cmd_rotate(&did.store, prepare_two).unwrap();

        cmd_rotate(&did.store, did.rotate_args(3, vec![])).unwrap();

        let entries = did.entries();
        assert_eq!(
            entries[1]["parameters"]["nextKeyHashes"],
            json!([
                key_hash(&did.next_key_path(2)),
                key_hash(&did.next_key_path(3))
            ])
        );
        assert_eq!(
            entries[2]["parameters"]["updateKeys"],
            json!([multikey(&did.next_key_path(3))])
        );

        // The key that was not used has lapsed.
        let mut use_first = did.rotate_args(2, vec![]);
        use_first.next_keys = did.next_keys(5);
        assert!(matches!(
            cmd_rotate(&did.store, use_first),
            Err(RotateError::Update(
                LogUpdateError::PreparedKeyNotCommitted { .. }
            ))
        ));
    }

    #[test]
    fn pre_rotation_can_be_switched_on_and_ended() {
        let directory = tempfile::tempdir().unwrap();
        let did = PreRotationDid {
            store: KeyStore::open_or_create(&directory.path().join("keys")).unwrap(),
            log_path: directory.path().join("did.jsonl"),
            directory,
        };
        create_did(&did.store, &did.log_path);

        let mut switch_on = did.rotate_args(0, vec![]);
        switch_on.authorized_key = None;
        cmd_rotate(&did.store, switch_on).unwrap();
        let mut end = did.rotate_args(1, vec![]);
        end.next_keys = NextKeyArgs::default();
        end.end_pre_rotation = true;
        cmd_rotate(&did.store, end).unwrap();
        // The key store has the key that signs the next ordinary rotation.
        rotate_local(&did.store, &did.log_path, vec![RotateRole::All]);

        let entries = did.entries();
        assert_eq!(
            entries[1]["parameters"],
            json!({ "nextKeyHashes": [key_hash(&did.next_key_path(1))] })
        );
        assert_eq!(
            entries[2]["parameters"],
            json!({ "updateKeys": [multikey(&did.next_key_path(1))], "nextKeyHashes": [] })
        );
        assert_eq!(entries.len(), 4);
    }

    #[test]
    fn mistakes_with_pre_rotation_change_nothing() {
        let did = PreRotationDid::create();
        let before = fs::read_to_string(&did.log_path).unwrap();
        let wrong_key = did.directory.path().join("wrong.pem");
        write_private_key_eddsa(&generate_eddsa_key_pair().0, &wrong_key).unwrap();

        let mut generated_key = did.rotate_args(1, vec![RotateRole::All]);
        generated_key.authorized_key = None;
        assert!(matches!(
            cmd_rotate(&did.store, generated_key),
            Err(RotateError::Update(LogUpdateError::PreparedKeyMissing))
        ));

        let mut no_prepared_key = did.rotate_args(1, vec![RotateRole::Assertion]);
        no_prepared_key.authorized_key = None;
        assert!(matches!(
            cmd_rotate(&did.store, no_prepared_key),
            Err(RotateError::Update(LogUpdateError::PreparedKeyMissing))
        ));

        let mut no_next_key = did.rotate_args(1, vec![]);
        no_next_key.next_keys = NextKeyArgs::default();
        assert!(matches!(
            cmd_rotate(&did.store, no_next_key),
            Err(RotateError::NextKeyMissing)
        ));

        let mut uncommitted_key = did.rotate_args(1, vec![]);
        uncommitted_key.authorized_key = Some(wrong_key.clone());
        assert!(matches!(
            cmd_rotate(&did.store, uncommitted_key),
            Err(RotateError::Update(
                LogUpdateError::PreparedKeyNotCommitted { .. }
            ))
        ));

        let deactivation = DeactivateArgs {
            log: did.rotate_args(1, vec![]).log,
            authorized_key: Some(wrong_key),
        };
        assert!(matches!(
            cmd_deactivate(&did.store, deactivation),
            Err(DeactivateError::Update(
                LogUpdateError::PreparedKeyNotCommitted { .. }
            ))
        ));

        // Neither the key that becomes the authorized key now nor an earlier one can be the next.
        let prepared = read_private_key_eddsa(&did.next_key_path(1)).unwrap();
        let current = did
            .key_store_entry()
            .load_eddsa(KeyRole::Authorized, None)
            .unwrap();
        for used_key in [prepared, current] {
            let reused_path = did.directory.path().join("reused.pem");
            write_public_key_eddsa(&used_key.verifying_key(), &reused_path).unwrap();
            let mut reused_key = did.rotate_args(1, vec![]);
            reused_key.next_keys = NextKeyArgs {
                key_outs: vec![],
                public_keys: vec![reused_path],
            };
            assert!(matches!(
                cmd_rotate(&did.store, reused_key),
                Err(RotateError::NextKey(NextKeyError::NotNew { .. }))
            ));
        }

        let mut log_over_next_key = did.rotate_args(1, vec![]);
        log_over_next_key.log.out = Some(did.next_key_path(2));
        log_over_next_key.log.force = true;
        assert!(matches!(
            cmd_rotate(&did.store, log_over_next_key),
            Err(RotateError::NextKey(NextKeyError::SameFileAsLog { .. }))
        ));

        let existing = did.directory.path().join("existing.jsonl");
        fs::write(&existing, "another log").unwrap();
        let mut occupied_out = did.rotate_args(1, vec![]);
        occupied_out.log.out = Some(existing);
        assert!(matches!(
            cmd_rotate(&did.store, occupied_out),
            Err(RotateError::Update(LogUpdateError::WriteLog(_)))
        ));

        assert_eq!(fs::read_to_string(&did.log_path).unwrap(), before);
        assert!(!did.next_key_path(2).exists());
        assert_eq!(did.key_store_entry().latest_version().unwrap(), 1);
    }

    #[test]
    fn pre_rotation_flags_are_refused_for_a_did_without_it() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);
        let args = || {
            let mut args = args_with_rotate(vec![]);
            args.log.input = Some(log_path.clone());
            args.end_pre_rotation = true;
            args
        };
        assert!(matches!(
            cmd_rotate(&store, args()),
            Err(RotateError::PreRotationNotActive)
        ));
        let deactivation = DeactivateArgs {
            log: args().log,
            authorized_key: Some(directory.path().join("key.pem")),
        };
        assert!(matches!(
            cmd_deactivate(&store, deactivation),
            Err(DeactivateError::PreRotationNotActive)
        ));
        assert_eq!(entry_lines(&log_path).1.len(), 1);
    }

    // A key store that is behind the log signs with a key the log does not accept.
    #[test]
    fn rotation_that_would_not_verify_is_not_written() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);
        let genesis = fs::read_to_string(&log_path).unwrap();
        rotate_local(&store, &log_path, vec![RotateRole::Authorized]);
        fs::write(&log_path, &genesis).unwrap();

        let mut args = args_with_rotate(vec![RotateRole::All]);
        args.log.input = Some(log_path.clone());
        assert!(matches!(
            cmd_rotate(&store, args),
            Err(RotateError::Update(LogUpdateError::InvalidEntry(_)))
        ));
        assert_eq!(fs::read_to_string(&log_path).unwrap(), genesis);
    }
}
