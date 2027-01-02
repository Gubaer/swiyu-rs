use std::path::{Path, PathBuf};

use clap::ValueEnum;
use tracing::debug;

use swiyu_core::diddoc::PublicKeyMultibase;
use swiyu_core::didlog::KeyRotation;

use super::next_keys::NextKeyError;
use super::{
    KeyImportError, LogUpdate, LogUpdateArgs, LogUpdateError, NextKeyArgs, new_ecdsa_key,
    new_eddsa_key,
};
use crate::keystore::{
    KeyRole, KeyStore, KeyStoreEntry, KeyStoreError, PendingVersion, StagedKeys,
};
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
    #[error(transparent)]
    KeyImport(#[from] KeyImportError),
    #[error(transparent)]
    Update(#[from] LogUpdateError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    #[error(
        "the new keys are saved, but could not be made the latest key store version: {source} — the DID log in '{}' already names them and was not uploaded; do not delete '{}': the next 'did rotate' or 'did deactivate' with this log puts the keys in place", log_path.display(), directory.display()
    )]
    KeysNotInPlace {
        #[source]
        source: KeyStoreError,
        directory: PathBuf,
        log_path: PathBuf,
    },
    #[error(
        "the DID log was published, but the new keys could not be made the latest key store version: {source} — do not delete '{}': the next 'did rotate' or 'did deactivate' puts the keys in place", directory.display()
    )]
    PublishedKeysNotInPlace {
        #[source]
        source: KeyStoreError,
        directory: PathBuf,
    },
    #[error(
        "{publish_error} — in addition, the new keys could not be made the latest key store version: {source}; the DID log names them, so do not delete '{}': once the log is uploaded, the next 'did rotate' or 'did deactivate' puts the keys in place", directory.display()
    )]
    KeysNotInPlaceAfterFailedUpload {
        publish_error: Box<LogUpdateError>,
        #[source]
        source: KeyStoreError,
        directory: PathBuf,
    },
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

    // --- stage new key set ---
    let staged = stage_keys(key_store_entry, prev_version, &plan)?;
    let new_authorized = staged.authorized_public_key();
    let authorized_rotated = prev_authorized.verifying_key() != new_authorized;
    debug!("authorized rotated: {}", authorized_rotated);
    if plan.authentication == Action::Keep {
        update.check_kept_key(KeyRole::Authentication, &staged.authentication_public_key())?;
    }
    if plan.assertion == Action::Keep {
        update.check_kept_key(KeyRole::Assertion, &staged.assertion_public_key())?;
    }
    if pre_rotation_active {
        update.check_prepared_key(staged.authorized_signing())?;
    }

    // --- keys for the entry after this one ---
    let mut used_multikeys = update.used_multikeys();
    used_multikeys.push(PublicKeyMultibase::from(&new_authorized).to_string());
    let mut next_keys = args.next_keys.prepare(&used_multikeys, update.out())?;

    // --- entry ---
    let rotation = KeyRotation {
        authentication_key: (plan.authentication != Action::Keep)
            .then(|| staged.authentication_public_key()),
        assertion_key: (plan.assertion != Action::Keep).then(|| staged.assertion_public_key()),
        update_key: authorized_rotated.then_some(new_authorized),
        next_update_keys: (pre_rotation_active || !args.next_keys.is_empty())
            .then(|| next_keys.public_keys().to_vec()),
    };
    let signing_key = if pre_rotation_active {
        staged.authorized_signing()
    } else {
        &prev_authorized
    };
    update.rotate_keys(rotation, signing_key)?;

    // --- write the keys, then the log that names them ---
    let mut pending = update.key_store_entry().prepare_version(staged)?;
    let saved = next_keys
        .save()
        .map_err(RotateError::from)
        .and_then(|()| Ok(update.save()?));
    if let Err(error) = saved {
        next_keys.report_unused();
        return Err(error);
    }
    pending.keep();
    let (new_version, published_url) = put_in_place_and_publish(&pending, &update, connect)?;

    println!("Updated DID: {}", update.did());
    println!("New versionId: {}", update.latest_entry().version_id());
    if let Some(path) = update.written_to() {
        println!("Saved DID log: {}", path.display());
    }
    println!("Keystore hash: {}", update.key_store_entry().hash());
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

// Makes the new keys the latest key store version as soon as a log names them. That is the local
// log, or without one the log in the registry: if the upload is interrupted, the next command tells
// from the published log whether the new keys are in use.
fn put_in_place_and_publish(
    pending: &PendingVersion,
    update: &LogUpdate,
    connect: ConnectIdentifierRegistry,
) -> Result<(u32, Option<String>), RotateError> {
    if let Some(log_path) = update.written_to() {
        let version = pending
            .put_in_place()
            .map_err(|source| RotateError::KeysNotInPlace {
                source,
                directory: pending.directory().to_path_buf(),
                log_path: log_path.to_path_buf(),
            })?;
        return Ok((version, update.publish(connect)?));
    }

    // Also after a failed upload: the user has the log, in a fallback file, to upload it by hand.
    let published = update.publish(connect);
    match (pending.put_in_place(), published) {
        (Ok(version), published) => Ok((version, published?)),
        (Err(source), Ok(_)) => Err(RotateError::PublishedKeysNotInPlace {
            source,
            directory: pending.directory().to_path_buf(),
        }),
        (Err(source), Err(publish_error)) => Err(RotateError::KeysNotInPlaceAfterFailedUpload {
            publish_error: Box::new(publish_error),
            source,
            directory: pending.directory().to_path_buf(),
        }),
    }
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
    let generate =
        |role: RotateRole| args.rotate.contains(&role) || args.rotate.contains(&RotateRole::All);
    let plan = Plan {
        authorized: planned_action(
            KeyRole::Authorized,
            generate(RotateRole::Authorized),
            args.authorized_key.as_ref(),
        )?,
        authentication: planned_action(
            KeyRole::Authentication,
            generate(RotateRole::Authentication),
            args.authentication_key.as_ref(),
        )?,
        assertion: planned_action(
            KeyRole::Assertion,
            generate(RotateRole::Assertion),
            args.assertion_key.as_ref(),
        )?,
    };

    if plan.authorized == Action::Keep
        && plan.authentication == Action::Keep
        && plan.assertion == Action::Keep
        && args.next_keys.is_empty()
        && !args.end_pre_rotation
    {
        return Err(RotateError::NoChange);
    }
    Ok(plan)
}

fn planned_action(
    role: KeyRole,
    generate: bool,
    key_file: Option<&PathBuf>,
) -> Result<Action, RotateError> {
    match (generate, key_file) {
        (true, Some(_)) => Err(RotateError::ConflictingRotation { role }),
        (true, None) => Ok(Action::Generate),
        (false, Some(path)) => Ok(Action::Import(path.clone())),
        (false, None) => Ok(Action::Keep),
    }
}

fn stage_keys(entry: &KeyStoreEntry, version: u32, plan: &Plan) -> Result<StagedKeys, RotateError> {
    let authorized = match &plan.authorized {
        Action::Keep => entry.load_eddsa(KeyRole::Authorized, Some(version))?,
        action => new_eddsa_key(KeyRole::Authorized, action.pem_file())?,
    };
    let authentication = match &plan.authentication {
        Action::Keep => entry.load_ecdsa(KeyRole::Authentication, Some(version))?,
        action => new_ecdsa_key(KeyRole::Authentication, action.pem_file())?,
    };
    let assertion = match &plan.assertion {
        Action::Keep => entry.load_ecdsa(KeyRole::Assertion, Some(version))?,
        action => new_ecdsa_key(KeyRole::Assertion, action.pem_file())?,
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
    #[cfg(unix)]
    use crate::cmd::did::test_support::ReadOnly;
    use crate::cmd::did::test_support::{
        connect_mock, connect_without_credentials, create_did_with_next_keys, deactivate_did,
        local_rotate_args, local_update_args, mock_registry, only_entry, publishing_update_args,
        requested_methods, rotate_did, store_and_log_path, store_with_did, uploaded_log,
    };
    use crate::cmd::didlog::{DIDLogSource, PersistedDIDLog};
    use crate::crypto::{
        generate_ecdsa_key_pair, generate_eddsa_key_pair, read_private_key_eddsa,
        write_private_key_ecdsa, write_private_key_eddsa, write_public_key_eddsa,
    };
    use crate::swiyu::SwiyuError;
    use serde_json::{Value, json};
    use std::fs;
    use std::panic::{self, AssertUnwindSafe};
    use std::str::FromStr;
    use swiyu_core::did::DID;
    use swiyu_core::didlog::derive_key_hash;
    use swiyu_registries::{AccessToken, IdentifierRegistryClient};
    use tempfile::TempDir;

    #[test]
    fn plan_rejects_nothing_to_do() {
        let args = local_rotate_args(Path::new("did.jsonl"), vec![]);
        assert!(matches!(plan_rotation(&args), Err(RotateError::NoChange)));
    }

    #[test]
    fn plan_rotate_all_sets_all_three_to_generate() {
        let args = local_rotate_args(Path::new("did.jsonl"), vec![RotateRole::All]);
        let plan = plan_rotation(&args).unwrap();
        assert_eq!(plan.authorized, Action::Generate);
        assert_eq!(plan.authentication, Action::Generate);
        assert_eq!(plan.assertion, Action::Generate);
    }

    #[test]
    fn plan_rotate_individual_roles() {
        let args = local_rotate_args(
            Path::new("did.jsonl"),
            vec![RotateRole::Authentication, RotateRole::Assertion],
        );
        let plan = plan_rotation(&args).unwrap();
        assert_eq!(plan.authorized, Action::Keep);
        assert_eq!(plan.authentication, Action::Generate);
        assert_eq!(plan.assertion, Action::Generate);
    }

    #[test]
    fn plan_rejects_rotate_and_import_for_same_role() {
        let mut args = local_rotate_args(Path::new("did.jsonl"), vec![RotateRole::Authorized]);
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
        let mut args = local_rotate_args(Path::new("did.jsonl"), vec![]);
        args.authentication_key = Some(PathBuf::from("/some/path.pem"));
        let plan = plan_rotation(&args).unwrap();
        assert_eq!(plan.authorized, Action::Keep);
        match plan.authentication {
            Action::Import(p) => assert_eq!(p, PathBuf::from("/some/path.pem")),
            other => panic!("expected Import, got {other:?}"),
        }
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

        let (_directory, store, log_path) = store_with_did();

        rotate_did(&store, &log_path, vec![RotateRole::Assertion]);
        rotate_did(&store, &log_path, vec![RotateRole::All]);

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
        let (_directory, store, log_path) = store_with_did();
        deactivate_did(&store, &log_path);
        let before = fs::read_to_string(&log_path).unwrap();

        assert!(matches!(
            cmd_rotate(&store, local_rotate_args(&log_path, vec![RotateRole::All])),
            Err(RotateError::Update(LogUpdateError::AlreadyDeactivated))
        ));
        assert_eq!(fs::read_to_string(&log_path).unwrap(), before);
    }

    #[test]
    fn missing_partner_id_leaves_the_log_and_key_store_untouched() {
        let (_directory, store, log_path) = store_with_did();
        let (before, entries) = entry_lines(&log_path);
        let did = DID::from_str(entries[0]["state"]["id"].as_str().unwrap()).unwrap();

        let mut args = local_rotate_args(&log_path, vec![RotateRole::All]);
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
    fn one_key_for_authentication_and_assertion_is_rejected_and_nothing_is_written() {
        let (directory, store, log_path) = store_with_did();
        let text_before = fs::read_to_string(&log_path).unwrap();
        let key_path = directory.path().join("key.pem");
        write_private_key_ecdsa(&generate_ecdsa_key_pair().0, &key_path).unwrap();

        let mut args = local_rotate_args(&log_path, vec![]);
        args.authentication_key = Some(key_path.clone());
        args.assertion_key = Some(key_path);
        let error = cmd_rotate(&store, args).unwrap_err();

        assert_eq!(
            error.to_string(),
            "the authentication key and the assertion key must be different keys"
        );
        assert_eq!(fs::read_to_string(&log_path).unwrap(), text_before);
        let entry = only_entry(&store);
        assert_eq!(entry.latest_version().unwrap(), 1);
    }

    #[test]
    fn imported_keys_are_stored_and_the_rotated_log_verifies() {
        let (directory, store, log_path) = store_with_did();
        let authorized = generate_eddsa_key_pair().0;
        let authentication = generate_ecdsa_key_pair().0;
        let assertion = generate_ecdsa_key_pair().0;
        let authorized_path = directory.path().join("authorized.pem");
        let authentication_path = directory.path().join("authentication.pem");
        let assertion_path = directory.path().join("assertion.pem");
        write_private_key_eddsa(&authorized, &authorized_path).unwrap();
        write_private_key_ecdsa(&authentication, &authentication_path).unwrap();
        write_private_key_ecdsa(&assertion, &assertion_path).unwrap();

        let mut args = local_rotate_args(&log_path, vec![]);
        args.authorized_key = Some(authorized_path);
        args.authentication_key = Some(authentication_path);
        args.assertion_key = Some(assertion_path);
        cmd_rotate(&store, args).unwrap();

        // Loading the log verifies it.
        let log = PersistedDIDLog::load_verified(DIDLogSource::File(log_path)).unwrap();
        let entry = store.lookup(log.did()).unwrap().unwrap();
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
        let (directory, store, log_path) = store_with_did();
        let (before, entries) = entry_lines(&log_path);
        let did = DID::from_str(entries[0]["state"]["id"].as_str().unwrap()).unwrap();

        let mut missing_key_file = local_rotate_args(&log_path, vec![]);
        missing_key_file.assertion_key = Some(directory.path().join("missing.pem"));
        assert!(matches!(
            cmd_rotate(&store, missing_key_file),
            Err(RotateError::KeyImport(KeyImportError {
                role: KeyRole::Assertion,
                ..
            }))
        ));

        let existing_file = directory.path().join("existing.jsonl");
        fs::write(&existing_file, "existing").unwrap();
        let mut existing_out = local_rotate_args(&log_path, vec![RotateRole::All]);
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
        RotateArgs {
            log: publishing_update_args(log_path, registry_url),
            ..local_rotate_args(log_path, vec![RotateRole::All])
        }
    }

    #[test]
    fn rotation_uploads_the_whole_log() {
        let (_directory, store, log_path) = store_with_did();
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
            let (_directory, store, log_path) = store_with_did();
            let server = mock_registry(503);

            match rotate(&store, publishing_args(&log_path, server.uri()), connect) {
                Err(RotateError::Update(LogUpdateError::PublishFailed { path, .. })) => {
                    assert_eq!(path, log_path);
                }
                other => panic!("expected PublishFailed, got {other:?}"),
            }

            assert_eq!(entry_lines(&log_path).1.len(), 2);
            // Only works if the key store holds the keys of the rotated log.
            rotate_did(&store, &log_path, vec![RotateRole::All]);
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
            let (directory, store, log_path) = store_and_log_path();
            let did = Self {
                directory,
                store,
                log_path,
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
            let mut args = local_rotate_args(&self.log_path, roles);
            args.authorized_key = Some(self.next_key_path(number));
            args.next_keys = self.next_keys(number + 1);
            args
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
        PublicKeyMultibase::from(&key.verifying_key()).to_string()
    }

    #[test]
    fn pre_rotation_runs_from_creation_to_deactivation() {
        let did = PreRotationDid::create();
        let server = mock_registry(200);
        let mut rotation = did.rotate_args(1, vec![RotateRole::Assertion]);
        rotation.log = publishing_update_args(&did.log_path, server.uri());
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
            log: local_update_args(&did.log_path),
            authorized_key: None,
        };
        assert!(matches!(
            cmd_deactivate(&did.store, deactivation),
            Err(DeactivateError::Update(LogUpdateError::PreparedKeyMissing))
        ));
        deactivation = DeactivateArgs {
            log: local_update_args(&did.log_path),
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
            only_entry(&did.store)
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
        let (directory, store, log_path) = store_with_did();
        let did = PreRotationDid {
            directory,
            store,
            log_path,
        };

        let mut switch_on = did.rotate_args(0, vec![]);
        switch_on.authorized_key = None;
        cmd_rotate(&did.store, switch_on).unwrap();
        let mut end = did.rotate_args(1, vec![]);
        end.next_keys = NextKeyArgs::default();
        end.end_pre_rotation = true;
        cmd_rotate(&did.store, end).unwrap();
        // The key store has the key that signs the next ordinary rotation.
        rotate_did(&did.store, &did.log_path, vec![RotateRole::All]);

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
            log: local_update_args(&did.log_path),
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
        let current = only_entry(&did.store)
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
        assert_eq!(only_entry(&did.store).latest_version().unwrap(), 1);
    }

    #[test]
    fn pre_rotation_flags_are_refused_for_a_did_without_it() {
        let (directory, store, log_path) = store_with_did();
        let mut args = local_rotate_args(&log_path, vec![]);
        args.end_pre_rotation = true;
        assert!(matches!(
            cmd_rotate(&store, args),
            Err(RotateError::PreRotationNotActive)
        ));
        let deactivation = DeactivateArgs {
            log: local_update_args(&log_path),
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
        let (_directory, store, log_path) = store_with_did();
        let genesis = fs::read_to_string(&log_path).unwrap();
        rotate_did(&store, &log_path, vec![RotateRole::Authorized]);
        fs::write(&log_path, &genesis).unwrap();

        let args = local_rotate_args(&log_path, vec![RotateRole::All]);
        assert!(matches!(
            cmd_rotate(&store, args),
            Err(RotateError::Update(LogUpdateError::InvalidEntry(_)))
        ));
        assert_eq!(fs::read_to_string(&log_path).unwrap(), genesis);
    }

    #[test]
    fn incomplete_key_version_does_not_block_the_rotation() {
        let (directory, store, log_path) = store_with_did();
        let entry_directory = directory
            .path()
            .join("keys")
            .join(only_entry(&store).hash());
        fs::create_dir(entry_directory.join("0002")).unwrap();

        rotate_did(&store, &log_path, vec![RotateRole::All]);
        // Only works if the key store holds the keys of the rotated log.
        rotate_did(&store, &log_path, vec![RotateRole::All]);

        assert_eq!(only_entry(&store).all_versions().unwrap(), [1, 3, 4]);
        assert!(entry_directory.join("0002").exists());
    }

    // The log names an assertion key that the key store has lost. To keep the older one would
    // leave the key store with a key that the DID document does not list.
    #[test]
    fn key_that_the_log_does_not_name_is_not_kept() {
        let (directory, store, log_path) = store_with_did();
        rotate_did(&store, &log_path, vec![RotateRole::Assertion]);
        let before = fs::read_to_string(&log_path).unwrap();
        let entry = only_entry(&store);
        let version = directory
            .path()
            .join("keys")
            .join(entry.hash())
            .join("0002");
        fs::remove_file(version.join("assertion-private.pem")).unwrap();

        let args = local_rotate_args(&log_path, vec![RotateRole::Authentication]);
        let error = cmd_rotate(&store, args).unwrap_err();
        assert!(error.to_string().contains("--role assertion"), "{error}");
        assert_eq!(fs::read_to_string(&log_path).unwrap(), before);
        assert_eq!(entry.all_versions().unwrap(), [1]);

        let roles = vec![RotateRole::Authentication, RotateRole::Assertion];
        rotate_did(&store, &log_path, roles);
        assert_eq!(entry.latest_version().unwrap(), 3);
    }

    // The directory of the only DID in the key store of `store_with_did`.
    fn entry_directory(directory: &TempDir, store: &KeyStore) -> PathBuf {
        let keys = directory.path().join("keys");
        keys.join(only_entry(store).hash())
    }

    fn file_names(directory: &Path) -> Vec<String> {
        let mut names = Vec::new();
        for entry in fs::read_dir(directory).unwrap() {
            names.push(entry.unwrap().file_name().into_string().unwrap());
        }
        names.sort();
        names
    }

    #[cfg(unix)]
    #[test]
    fn failing_key_store_leaves_the_log_unchanged() {
        let (directory, store, log_path) = store_with_did();
        let before = fs::read_to_string(&log_path).unwrap();
        let read_only = ReadOnly::new(entry_directory(&directory, &store));
        let args = local_rotate_args(&log_path, vec![RotateRole::All]);

        let error = cmd_rotate(&store, args).unwrap_err();

        assert!(matches!(error, RotateError::KeyStore(_)), "{error:?}");
        assert_eq!(fs::read_to_string(&log_path).unwrap(), before);
        drop(read_only);
        rotate_did(&store, &log_path, vec![RotateRole::All]);
    }

    #[cfg(unix)]
    #[test]
    fn failing_log_leaves_the_key_store_unchanged() {
        let (directory, store, log_path) = store_with_did();
        let log_directory = directory.path().join("logs");
        fs::create_dir(&log_directory).unwrap();
        let read_only_log = log_directory.join("did.jsonl");
        fs::rename(&log_path, &read_only_log).unwrap();
        let read_only = ReadOnly::new(log_directory);
        let args = local_rotate_args(&read_only_log, vec![RotateRole::All]);

        let error = cmd_rotate(&store, args).unwrap_err();

        assert!(
            matches!(error, RotateError::Update(LogUpdateError::WriteLog(_))),
            "{error:?}"
        );
        assert_eq!(
            file_names(&entry_directory(&directory, &store)),
            ["0001", "did.txt"]
        );
        drop(read_only);
        rotate_did(&store, &read_only_log, vec![RotateRole::All]);
    }

    // Turns the latest key store version back into what it was before the last step.
    fn interrupt_last_rotation(directory: &TempDir, store: &KeyStore) -> PathBuf {
        let entry_directory = entry_directory(directory, store);
        let pending = entry_directory.join("0002.pending-Ab12Cd");
        fs::rename(entry_directory.join("0002"), &pending).unwrap();
        pending
    }

    #[test]
    fn rotation_interrupted_after_the_log_was_written_is_finished_by_the_next_command() {
        let (directory, store, log_path) = store_with_did();
        rotate_did(&store, &log_path, vec![RotateRole::All]);
        let expected = only_entry(&store).load_eddsa(KeyRole::Authorized, None);
        let pending = interrupt_last_rotation(&directory, &store);

        rotate_did(&store, &log_path, vec![RotateRole::Assertion]);

        assert!(!pending.exists());
        let entry = only_entry(&store);
        assert_eq!(entry.all_versions().unwrap(), [1, 2, 3]);
        assert_eq!(
            entry.load_eddsa(KeyRole::Authorized, Some(2)).unwrap(),
            expected.unwrap()
        );
    }

    // Only the assertion key tells that the log already names the new keys.
    #[test]
    fn interrupted_rotation_of_one_key_is_finished_by_a_deactivation() {
        let (directory, store, log_path) = store_with_did();
        rotate_did(&store, &log_path, vec![RotateRole::Assertion]);
        interrupt_last_rotation(&directory, &store);

        deactivate_did(&store, &log_path);

        assert_eq!(only_entry(&store).all_versions().unwrap(), [1, 2]);
    }

    // Every role, because the keys that were not replaced are in the log anyway.
    #[test]
    fn rotation_interrupted_before_the_log_was_written_does_not_block_the_next_one() {
        for role in RotateRole::value_variants() {
            let (directory, store, log_path) = store_with_did();
            let before = fs::read_to_string(&log_path).unwrap();
            rotate_did(&store, &log_path, vec![*role]);
            let pending = interrupt_last_rotation(&directory, &store);
            fs::write(&log_path, before).unwrap();

            rotate_did(&store, &log_path, vec![RotateRole::All]);
            rotate_did(&store, &log_path, vec![RotateRole::All]);

            assert!(pending.exists(), "keys are never deleted silently");
            assert_eq!(only_entry(&store).all_versions().unwrap(), [1, 2, 3]);
        }
    }

    // As with `--did` and without `--out`: the registry gets the only copy of the new log.
    fn prepared_update_without_a_local_file(
        store: &KeyStore,
        log_path: &Path,
        registry_url: String,
    ) -> (LogUpdate, PendingVersion) {
        let args = publishing_update_args(log_path, registry_url);
        let mut update = LogUpdate::prepare(store, args).unwrap();
        update.source_path = None;
        let keys = StagedKeys::generate();
        let rotation = KeyRotation {
            authentication_key: Some(keys.authentication_public_key()),
            assertion_key: Some(keys.assertion_public_key()),
            update_key: Some(keys.authorized_public_key()),
            next_update_keys: None,
        };
        let signing_key = update
            .key_store_entry()
            .load_eddsa(KeyRole::Authorized, None)
            .unwrap();
        update.rotate_keys(rotation, &signing_key).unwrap();
        let mut pending = update.key_store_entry().prepare_version(keys).unwrap();
        update.save().unwrap();
        pending.keep();
        (update, pending)
    }

    #[test]
    fn keys_of_a_published_log_are_put_in_place() {
        let (_directory, store, log_path) = store_with_did();
        let server = mock_registry(200);
        let (update, pending) =
            prepared_update_without_a_local_file(&store, &log_path, server.uri());

        let (version, url) = put_in_place_and_publish(&pending, &update, connect_mock).unwrap();

        assert_eq!(version, 2);
        assert!(url.is_some());
        fs::write(&log_path, uploaded_log(&server)).unwrap();
        rotate_did(&store, &log_path, vec![RotateRole::All]);
    }

    fn connect_and_crash(
        _registry_url: &str,
    ) -> Result<(IdentifierRegistryClient, AccessToken), SwiyuError> {
        panic!("the program stops during the upload");
    }

    // Nobody knows whether the registry got the log, so both must work: to go on with the old one
    // and to go on with the new one.
    #[test]
    fn interrupted_upload_keeps_the_keys_and_does_not_block_the_did() {
        for is_published in [false, true] {
            let (_directory, store, log_path) = store_with_did();
            let (update, pending) = prepared_update_without_a_local_file(
                &store,
                &log_path,
                "https://identifier-reg.example".into(),
            );
            let crash = panic::catch_unwind(AssertUnwindSafe(|| {
                put_in_place_and_publish(&pending, &update, connect_and_crash)
            }));
            assert!(crash.is_err());
            drop(pending);
            if is_published {
                fs::write(&log_path, update.text()).unwrap();
            }

            rotate_did(&store, &log_path, vec![RotateRole::Assertion]);

            let entry = only_entry(&store);
            let latest = if is_published { 3 } else { 2 };
            assert_eq!(entry.latest_version().unwrap(), latest);
            let is_kept = !entry.unfinished_versions().unwrap().is_empty();
            assert_eq!(is_kept, !is_published);
        }
    }

    #[cfg(unix)]
    #[test]
    fn keys_that_cannot_be_put_in_place_are_kept_and_named() {
        let (directory, store, log_path) = store_with_did();
        let server = mock_registry(200);
        let (update, pending) =
            prepared_update_without_a_local_file(&store, &log_path, server.uri());
        let read_only = ReadOnly::new(entry_directory(&directory, &store));

        let error = put_in_place_and_publish(&pending, &update, connect_mock).unwrap_err();

        let pending_directory = pending.directory().to_path_buf();
        drop(pending);
        drop(read_only);
        let message = error.to_string();
        assert!(
            message.contains(&pending_directory.display().to_string()),
            "{message}"
        );
        fs::write(&log_path, uploaded_log(&server)).unwrap();
        rotate_did(&store, &log_path, vec![RotateRole::All]);
        assert_eq!(only_entry(&store).all_versions().unwrap(), [1, 2, 3]);
    }
}
