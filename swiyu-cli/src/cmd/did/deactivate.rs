use swiyu_core::didlog::DIDLogEntry;

use super::{LogUpdate, LogUpdateArgs, LogUpdateError, version_time};
use crate::keystore::{KeyRole, KeyStore, KeyStoreError};
use crate::swiyu::{self, ConnectIdentifierRegistry};

#[derive(Debug, thiserror::Error)]
pub enum DeactivateError {
    #[error("DID is already deactivated (latest entry's parameters.deactivated == true)")]
    AlreadyDeactivated,
    #[error(transparent)]
    Update(#[from] LogUpdateError),
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
}

pub fn cmd_deactivate(store: &KeyStore, args: LogUpdateArgs) -> Result<(), DeactivateError> {
    deactivate(store, args, swiyu::connect_identifier_registry)
}

fn deactivate(
    store: &KeyStore,
    args: LogUpdateArgs,
    connect: ConnectIdentifierRegistry,
) -> Result<(), DeactivateError> {
    let update = LogUpdate::prepare(store, args)?;
    let last = update.last_entry();
    if last.is_deactivation() {
        return Err(DeactivateError::AlreadyDeactivated);
    }

    // The deactivation entry keeps the previous DID document and is signed by
    // the current authorized key.
    let key_store_entry = update.key_store_entry();
    let authorized =
        key_store_entry.load_eddsa(KeyRole::Authorized, Some(key_store_entry.latest_version()?))?;
    let deactivation_entry = DIDLogEntry::new_deactivation(
        last.version_id(),
        last.did_doc().clone(),
        &version_time(Some(last.version_time())),
    );
    let appended = update.append(deactivation_entry, &authorized)?;
    let published_url = update.publish(&appended, connect)?;

    println!("Deactivated DID: {}", update.did());
    println!("New versionId: {}", appended.version_id);
    if let Some(path) = &appended.written_to {
        println!("Saved DID log: {}", path.display());
    }
    if let Some(url) = published_url {
        println!("Published to registry: {url}");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::did::RegistryArgsError;
    use crate::cmd::did::test_support::{
        PARTNER_ID, connect_mock, create_did, mock_registry, uploaded_log,
    };
    use serde_json::{Value, json};
    use std::fs;
    use std::path::Path;
    use std::str::FromStr;
    use swiyu_core::did::DID;
    use swiyu_core::didlog::DIDLog;

    fn deactivate_args(log_path: &Path) -> LogUpdateArgs {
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

    #[test]
    fn deactivation_verifies_and_cannot_be_repeated() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);

        cmd_deactivate(&store, deactivate_args(&log_path)).unwrap();

        let text = fs::read_to_string(&log_path).unwrap();
        let entries: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(entries.len(), 2);
        let genesis_document = &entries[0]["state"];
        assert_eq!(
            &entries[1]["parameters"],
            &json!({ "deactivated": true, "updateKeys": [] })
        );
        assert_eq!(
            &entries[1]["state"],
            &json!({
                "id": genesis_document["id"],
                "profile_version": "swiss-profile-anchor:1.0.0",
            })
        );

        let did = DID::from_str(genesis_document["id"].as_str().unwrap()).unwrap();
        let log = DIDLog::from_str(&text).unwrap();
        log.verify(&did).expect("deactivated log verifies");

        assert!(matches!(
            cmd_deactivate(&store, deactivate_args(&log_path)),
            Err(DeactivateError::AlreadyDeactivated)
        ));
    }

    #[test]
    fn missing_partner_id_leaves_the_log_untouched() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);
        let before = fs::read_to_string(&log_path).unwrap();

        let mut args = deactivate_args(&log_path);
        args.no_publish = false;
        args.registry_url = Some("https://identifier-reg.example".into());

        assert!(matches!(
            cmd_deactivate(&store, args),
            Err(DeactivateError::Update(LogUpdateError::RegistryArgs(
                RegistryArgsError::PartnerIdMissing { .. }
            )))
        ));
        assert_eq!(fs::read_to_string(&log_path).unwrap(), before);
    }

    fn publishing_args(log_path: &Path, registry_url: String) -> LogUpdateArgs {
        LogUpdateArgs {
            no_publish: false,
            partner_id: Some(PARTNER_ID.into()),
            registry_url: Some(registry_url),
            ..deactivate_args(log_path)
        }
    }

    #[test]
    fn deactivation_uploads_the_whole_log() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);
        let server = mock_registry(200);

        deactivate(
            &store,
            publishing_args(&log_path, server.uri()),
            connect_mock,
        )
        .unwrap();

        let text = fs::read_to_string(&log_path).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert_eq!(uploaded_log(&server), text.trim_end());
    }

    #[test]
    fn failed_upload_names_the_file_with_the_deactivated_log() {
        let directory = tempfile::tempdir().unwrap();
        let store = KeyStore::open_or_create(&directory.path().join("keys")).unwrap();
        let log_path = directory.path().join("did.jsonl");
        create_did(&store, &log_path);
        let server = mock_registry(503);

        match deactivate(
            &store,
            publishing_args(&log_path, server.uri()),
            connect_mock,
        ) {
            Err(DeactivateError::Update(LogUpdateError::PublishFailed { path, .. })) => {
                assert_eq!(path, log_path);
            }
            other => panic!("expected PublishFailed, got {other:?}"),
        }

        let log = DIDLog::from_str(&fs::read_to_string(&log_path).unwrap()).unwrap();
        assert!(log.entries().last().unwrap().is_deactivation());
    }
}
